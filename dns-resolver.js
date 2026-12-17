const fs = require('fs');
const path = require('path');
const { execFile } = require('child_process');

// macOS only: `ziti-edge-tunnel run` does not configure system DNS there
// (tunnel_status reports "AddDns": false), so intercepted hostnames only
// resolve if a per-domain file exists under /etc/resolver pointing at the
// tunnel's own DNS server. This module keeps those files in sync with the
// names the connected tunnels intercept. All the decision logic here is pure
// (and unit-tested without root); the only privileged step is one elevated
// command per change set, run through the caller-supplied elevate().

const RESOLVER_DIR = '/etc/resolver';
const MARKER = '# managed by crossian-zt-client';
const STATUS_TIMEOUT_MS = 5000;
const STATUS_MAX_BUFFER = 16 * 1024 * 1024;
const MAX_FILE_BYTES = 4096;

// Strict DNS name: lowercase labels of [a-z0-9-], 1-63 chars, no leading or
// trailing hyphen, at least one dot, 253 chars total. Every name must pass
// this BEFORE it can become a path under /etc/resolver or part of a command.
const LABEL_RE = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/;
const NUMERIC_RE = /^[0-9.]+$/;
const MIN_WILDCARD_PARENT_LABELS = 3;

function isValidDnsName(name) {
  if (typeof name !== 'string' || name.length === 0 || name.length > 253) {
    return false;
  }
  if (NUMERIC_RE.test(name)) {
    return false;
  }
  const labels = name.split('.');
  if (labels.length < 2) {
    return false;
  }
  return labels.every((label) => LABEL_RE.test(label));
}

// Maps a service HostName to its resolver file name: lowercased, exact host
// as is, "*.x.y" -> "x.y". A wildcard's parent needs at least three labels,
// so "*.com" or "*.amazonaws.com" never become resolver files (the tunnel
// refuses names it has no upstream for, which would break all resolution
// under that suffix). Returns null if the result is not a valid name.
function resolverNameFor(hostName) {
  if (typeof hostName !== 'string') {
    return null;
  }
  let host = hostName.trim().toLowerCase();
  if (host.startsWith('*.')) {
    host = host.slice(2);
    if (host.split('.').length < MIN_WILDCARD_PARENT_LABELS) {
      return null;
    }
  }
  return isValidDnsName(host) ? host : null;
}

// The tunnel's DNS server is only trusted if it is an IPv4 address inside
// 100.64.0.0/10 (the CGNAT range the tunnel's own intercept subnet lives in).
function validateNameserver(value) {
  if (typeof value !== 'string') {
    return null;
  }
  const m = /^(0|[1-9]\d{0,2})\.(0|[1-9]\d{0,2})\.(0|[1-9]\d{0,2})\.(0|[1-9]\d{0,2})$/.exec(value);
  if (!m) {
    return null;
  }
  const octets = m.slice(1).map(Number);
  if (octets.some((o) => o > 255)) {
    return null;
  }
  if (octets[0] !== 100 || octets[1] < 64 || octets[1] > 127) {
    return null;
  }
  return value;
}

// Parses `ziti-edge-tunnel tunnel_status` stdout. Throws on anything that is
// not a successful status document.
function parseTunnelStatus(stdout) {
  const text = String(stdout || '');
  const start = text.indexOf('{');
  if (start < 0) {
    throw new Error('tunnel_status returned no JSON');
  }
  let parsed;
  try {
    parsed = JSON.parse(text.slice(start));
  } catch (e) {
    throw new Error(`tunnel_status returned invalid JSON: ${e.message}`);
  }
  if (!parsed || parsed.Success !== true || !parsed.Data || typeof parsed.Data !== 'object') {
    throw new Error('tunnel_status did not report success');
  }
  return parsed.Data;
}

// Extracts the desired resolver names from one tunnel's status Data: every
// HostName of every accessible service of every active identity. IP and CIDR
// addresses (entries without a HostName) are skipped. Names that fail
// validation are dropped and reported via dropped[].
function extractNames(data) {
  const names = new Set();
  const dropped = [];
  const identities = Array.isArray(data && data.Identities) ? data.Identities : [];
  for (const identity of identities) {
    if (!identity || identity.Active !== true) {
      continue;
    }
    const services = Array.isArray(identity.Services) ? identity.Services : [];
    for (const service of services) {
      if (!service || service.IsAccessible !== true) {
        continue;
      }
      const addresses = Array.isArray(service.Addresses) ? service.Addresses : [];
      for (const address of addresses) {
        if (!address || typeof address.HostName !== 'string' || address.HostName === '') {
          continue;
        }
        const name = resolverNameFor(address.HostName);
        if (name) {
          names.add(name);
        } else {
          dropped.push(address.HostName);
        }
      }
    }
  }
  return { names: [...names].sort(), dropped };
}

function renderFile(nameserver) {
  return `${MARKER}\nnameserver ${nameserver}\n`;
}

function isManagedContent(content) {
  return typeof content === 'string' && content.split('\n', 1)[0] === MARKER;
}

// Reads the resolver dir as the unprivileged user. Throws if the directory
// is a symlink or not a directory. macOS filesystems are case-insensitive, so
// entries are keyed by LOWERCASE name (desired names are lowercase) and keep
// the real on-disk name in realName. A case-variant of a desired name (real
// name differs from the key) or two entries colliding on one key is never
// treated as managed. An unreadable entry is unmanaged too.
// Entries: key -> { realName, symlink, managed, content }.
function inspectResolverDir(dir = RESOLVER_DIR) {
  let st;
  try {
    st = fs.lstatSync(dir);
  } catch (e) {
    if (e.code === 'ENOENT') {
      return { exists: false, entries: new Map() };
    }
    throw e;
  }
  if (st.isSymbolicLink() || !st.isDirectory()) {
    throw new Error(`Refusing to manage DNS: ${dir} is a symlink or not a directory.`);
  }
  const entries = new Map();
  for (const realName of fs.readdirSync(dir)) {
    const key = realName.toLowerCase();
    let entry = { realName, symlink: false, managed: false, content: '' };
    try {
      const p = path.join(dir, realName);
      const est = fs.lstatSync(p);
      if (est.isSymbolicLink()) {
        entry.symlink = true;
      } else if (est.isFile() && est.size <= MAX_FILE_BYTES) {
        const content = fs.readFileSync(p, 'utf8');
        entry = { realName, symlink: false, managed: isManagedContent(content), content };
      }
    } catch (e) {
      // unreadable or vanished entry: stays unmanaged
    }
    if (entries.has(key) || realName !== key) {
      entry.managed = false;
    }
    if (entries.has(key)) {
      entries.get(key).managed = false;
    }
    entries.set(key, entries.has(key) ? entries.get(key) : entry);
  }
  return { exists: true, entries };
}

// desired: Map(name -> nameserver). Returns what has to change:
// writes (create or rewrite managed files), removes (managed files no longer
// desired) and skipped (desired names whose existing file is not ours).
function planChanges(desired, inspected) {
  const writes = [];
  const removes = [];
  const skipped = [];
  for (const [name, ns] of [...desired].sort((a, b) => (a[0] < b[0] ? -1 : 1))) {
    const existing = inspected.entries.get(name);
    if (!existing) {
      writes.push({ name, nameserver: ns });
    } else if (!existing.managed || existing.realName !== name) {
      skipped.push(name);
    } else if (existing.content !== renderFile(ns)) {
      writes.push({ name, nameserver: ns });
    }
  }
  for (const [name, entry] of [...inspected.entries].sort((a, b) => (a[0] < b[0] ? -1 : 1))) {
    if (entry.managed && !desired.has(name)) {
      if (entry.realName === name && isValidDnsName(name)) {
        removes.push(name);
      } else {
        skipped.push(name);
      }
    }
  }
  return { writes, removes, skipped };
}

// Builds the ONE elevated command for a change set. quote is the caller's
// shQuote. Every name/nameserver is re-validated here, so nothing that fails
// the strict checks can ever reach the command line. A file that turns out
// to be unmanaged at execution time is skipped, but the command then exits 2
// so the caller records the change set as failed and never re-prompts for it. Targets are checked for
// being symlinks before anything is touched, and every rewrite/removal
// re-checks the marker as root, so a file that changed (or was taken over by
// another tool) after the unprivileged inspection is left alone.
function buildCommand(plan, quote, dir = RESOLVER_DIR) {
  for (const w of plan.writes) {
    if (!isValidDnsName(w.name) || !validateNameserver(w.nameserver)) {
      throw new Error('Refusing to build DNS command: invalid name or nameserver.');
    }
  }
  for (const name of plan.removes) {
    if (!isValidDnsName(name)) {
      throw new Error('Refusing to build DNS command: invalid name.');
    }
  }
  const parts = [
    'umask 022',
    `D=${quote(dir)}`,
    `M=${quote(MARKER)}`,
    'RC=0',
    '[ -L "$D" ] && { echo "/etc/resolver is a symlink" >&2; exit 1; }'
  ];
  if (plan.writes.length > 0) {
    parts.push(
      'if [ -e "$D" ]; then ' +
        '[ -d "$D" ] && [ "$(stat -f %u "$D")" = 0 ] || { echo "/etc/resolver is not a root-owned directory" >&2; exit 1; }; ' +
        'else mkdir -m 0755 "$D" && chown root:wheel "$D" || exit 1; fi'
    );
  } else {
    parts.push('[ -d "$D" ] && [ "$(stat -f %u "$D")" = 0 ] || { echo "/etc/resolver is not a root-owned directory" >&2; exit 1; }');
  }
  parts.push(
    'zt_chk() { [ -L "$D/$1" ] && { echo "$1 is a symlink" >&2; exit 1; }; return 0; }',
    'zt_ours() { [ -f "$D/$1" ] && head -n 1 "$D/$1" | grep -qxF "$M"; }',
    'zt_w() { if [ -e "$D/$1" ] && ! zt_ours "$1"; then echo "$1 not managed, skipped" >&2; RC=2; return 0; fi; ' +
      'printf \'%s\\n\' "$M" "nameserver $2" > "$D/$1" || exit 1; chown root:wheel "$D/$1" && chmod 0644 "$D/$1" || exit 1; }',
    'zt_r() { if zt_ours "$1"; then rm -f "$D/$1" || exit 1; fi; }'
  );
  for (const w of plan.writes) {
    parts.push(`zt_chk ${quote(w.name)}`);
  }
  for (const name of plan.removes) {
    parts.push(`zt_chk ${quote(name)}`);
  }
  for (const w of plan.writes) {
    parts.push(`zt_w ${quote(w.name)} ${quote(w.nameserver)}`);
  }
  for (const name of plan.removes) {
    parts.push(`zt_r ${quote(name)}`);
  }
  parts.push('exit "$RC"');
  return parts.join('; ');
}

// Owns the sync state. deps:
//   getBin()            absolute tunnel binary path or null
//   elevate(cmd)        Promise; runs cmd as root via the app's sudo-prompt
//   quote(value)        shQuote
//   log(message)        logging sink
//   resolverDir         optional override of /etc/resolver (tests only)
function createManager(deps) {
  const { getBin, elevate, quote } = deps;
  const resolverDir = deps.resolverDir || RESOLVER_DIR;
  const log = deps.log || (() => {});
  let names = [];
  let skipped = [];
  let error = null;
  let failedSig = null;
  let tail = Promise.resolve();
  let pending = 0;
  const loggedSkips = new Set();

  function fetchStatus(identityName) {
    return new Promise((resolve, reject) => {
      const bin = getBin();
      if (!bin) {
        reject(new Error('ziti-edge-tunnel binary not found.'));
        return;
      }
      execFile(bin, ['tunnel_status', '-P', identityName], { timeout: STATUS_TIMEOUT_MS, maxBuffer: STATUS_MAX_BUFFER }, (err, stdout) => {
        if (err) {
          reject(new Error(`tunnel_status failed for ${identityName}: ${err.message}`));
          return;
        }
        try {
          resolve(parseTunnelStatus(stdout));
        } catch (e) {
          reject(new Error(`${identityName}: ${e.message}`));
        }
      });
    });
  }

  async function collectDesired(runningNames) {
    const desired = new Map();
    for (const identityName of runningNames) {
      const data = await fetchStatus(identityName);
      const ns = validateNameserver(data.IpInfo && data.IpInfo.DNS);
      if (!ns) {
        throw new Error(`${identityName}: tunnel DNS server is missing or not an IPv4 address inside 100.64.0.0/10; macOS DNS not configured.`);
      }
      const extracted = extractNames(data);
      for (const d of extracted.dropped) {
        log(`dropped invalid hostname ${JSON.stringify(d)}`);
      }
      for (const name of extracted.names) {
        if (!desired.has(name)) {
          desired.set(name, ns);
        }
      }
    }
    return desired;
  }

  async function apply(desired, force) {
    const inspected = inspectResolverDir(resolverDir);
    const plan = planChanges(desired, inspected);
    for (const name of plan.skipped) {
      if (!loggedSkips.has(name)) {
        loggedSkips.add(name);
        log(`${name} skipped, not managed`);
      }
    }
    skipped = plan.skipped.filter((n) => desired.has(n));
    if (plan.writes.length > 0 || plan.removes.length > 0) {
      const sig = JSON.stringify(plan);
      if (sig === failedSig && !force) {
        return false;
      }
      const cmd = buildCommand(plan, quote, resolverDir);
      try {
        await elevate(cmd);
      } catch (e) {
        failedSig = sig;
        throw new Error(`Could not update ${resolverDir}: ${e.message}`);
      }
      failedSig = null;
      log(`applied: ${plan.writes.length} written, ${plan.removes.length} removed`);
    }
    names = [...desired.keys()].filter((n) => !skipped.includes(n)).sort();
    return true;
  }

  // Runs fn serialised. A background call (wait=false) that arrives while
  // another call is pending (e.g. waiting on the password prompt) is dropped
  // so prompts can't pile up; an explicit call (wait=true) is queued to run
  // right after whatever is in flight.
  function guarded(fn, wait) {
    if (pending > 0 && !wait) {
      return Promise.resolve();
    }
    pending += 1;
    const p = tail.then(fn);
    tail = p.catch(() => {});
    return p.finally(() => {
      pending -= 1;
    });
  }

  // identities: listIdentities() result, or a function returning it (called
  // when the call actually runs, so a queued call sees fresh state). force:
  // an explicit user action; it is queued instead of dropped and retries a
  // change set that was previously refused/cancelled.
  function sync(identities, force) {
    if (process.platform !== 'darwin') {
      return Promise.resolve();
    }
    return guarded(async () => {
      try {
        const list = typeof identities === 'function' ? await identities() : identities;
        // An identity of unknown state may still be running: never remove
        // anything while one exists (same guard as the quit path).
        if (list.some((i) => i.status === 'error')) {
          return;
        }
        const runningNames = list.filter((i) => i.running).map((i) => i.name);
        if (runningNames.length === 0 && !force && names.length === 0) {
          return;
        }
        const desired = runningNames.length === 0 ? new Map() : await collectDesired(runningNames);
        if (await apply(desired, force)) {
          error = null;
        }
      } catch (e) {
        error = e.message;
        log(`sync failed: ${e.message}`);
      }
    }, !!force);
  }

  // Removes every managed file (quit path). Waits for an in-flight sync.
  function cleanup() {
    if (process.platform !== 'darwin') {
      return Promise.resolve();
    }
    return guarded(async () => {
      try {
        if (await apply(new Map(), true)) {
          names = [];
          error = null;
        }
      } catch (e) {
        error = e.message;
        log(`cleanup failed: ${e.message}`);
      }
    }, true);
  }

  function summary() {
    if (process.platform !== 'darwin') {
      return '';
    }
    const lines = [];
    if (names.length > 0) {
      lines.push(`[DNS] managed resolver names (${names.length}): ${names.join(', ')}`);
    }
    if (skipped.length > 0) {
      lines.push(`[DNS] skipped, not managed by this app (${skipped.length}): ${skipped.join(', ')}`);
    }
    if (error) {
      lines.push(`[DNS] error: ${error}`);
    }
    return lines.length > 0 ? `${lines.join('\n')}\n\n` : '';
  }

  return { sync, cleanup, summary };
}

module.exports = {
  RESOLVER_DIR,
  MARKER,
  isValidDnsName,
  resolverNameFor,
  validateNameserver,
  parseTunnelStatus,
  extractNames,
  renderFile,
  isManagedContent,
  inspectResolverDir,
  planChanges,
  buildCommand,
  createManager
};
