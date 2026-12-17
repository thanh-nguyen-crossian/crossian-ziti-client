const { app, BrowserWindow, Tray, Menu, ipcMain, dialog, nativeImage, shell } = require('electron');
const path = require('path');
const fs = require('fs');
const os = require('os');
const { exec, execFile } = require('child_process');
const net = require('net');
const https = require('https');
require('./node-compat');
const sudo = require('sudo-prompt');
const dnsResolver = require('./dns-resolver');
const companySignin = require('./company-signin');

const ZITI_BIN_NAME = 'ziti-edge-tunnel';
const SUDO_OPTS = { name: 'Crossian Zero Trust Client' };
// No leading '-': these names end up as argv values (-P, -i, add -i) and a
// leading dash would be parsed as an option by the tunnel binary.
const NAME_RE = /^[A-Za-z0-9_][A-Za-z0-9._-]{0,63}$/;

// Shared by waitForTunnelUp and the post-disconnect recheck loop so their
// polling timing can't silently drift apart from each other in a future edit.
const TUNNEL_POLL_TIMEOUT_MS = 3000;
const TUNNEL_POLL_INTERVAL_MS = 300;

// Absolute path to the ziti-edge-tunnel binary, resolved once at startup
// (see resolveZitiBin). GUI-launched apps on macOS get a minimal PATH, so
// we never rely on a bare binary name in any subprocess/elevated call.
let ZITI_BIN_PATH = null;

function getConfigDir() {
  if (process.platform === 'darwin') {
    return path.join(os.homedir(), 'Library', 'Application Support', 'crossian-zt-client');
  }
  return path.join(os.homedir(), '.config', 'crossian-zt-client');
}

const CONFIG_DIR = getConfigDir();
const IDENTITIES_DIR = path.join(CONFIG_DIR, 'identities');
const LOGS_DIR = path.join(CONFIG_DIR, 'logs');
// One sub-directory per "Company network" identity. The tunnel creates the
// identity file itself inside the directory it was started with (-I), so
// each such identity needs a directory of its own: pointing -I at
// IDENTITIES_DIR would make one tunnel load every JWT identity there too.
const COMPANY_DIR = path.join(CONFIG_DIR, 'company');

// Identity/log directories hold private key material (identity.json), so
// they are created user-only (0700), not the default 0755.
for (const dir of [CONFIG_DIR, IDENTITIES_DIR, LOGS_DIR, COMPANY_DIR]) {
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  try {
    fs.chmodSync(dir, 0o700);
  } catch (e) {
    // best effort if the dir pre-existed with different perms
  }
}

let mainWindow = null;
let tray = null;
let forceQuit = false;
let quitInProgress = false;

// macOS-only automatic /etc/resolver management for the names the connected
// tunnels intercept (see dns-resolver.js). Elevation goes through the same
// sudo-prompt call the connect/disconnect flows use.
const dnsManager = dnsResolver.createManager({
  getBin: () => (ZITI_BIN_PATH ? tryResolveRealPath(ZITI_BIN_PATH) : null),
  elevate: (cmd) => new Promise((resolve, reject) => {
    sudo.exec(cmd, SUDO_OPTS, (error, stdout, stderr) => {
      if (error) {
        reject(new Error(stderr ? stderr.toString() : error.message));
      } else {
        resolve();
      }
    });
  }),
  quote: (value) => shQuote(value),
  log: (message) => console.log(`[dns] ${message}`)
});

// Explicit user actions (connect/disconnect) re-sync DNS with force=true so
// a change set that was previously cancelled at the password prompt is
// retried. Callers do not await it (a password prompt must not stall the
// UI response) and it never throws: DNS problems must not fail
// connect/disconnect.
async function syncDnsAfterAction() {
  try {
    await dnsManager.sync(listIdentities, true);
  } catch (e) {
    console.error('[dns] sync failed:', e);
  }
}

// On start, no tunnel of this app running means any marked resolver files
// are leftovers of a crash and could shadow other resolvers (e.g. Pritunl's
// int.selless.* entries); remove them (one prompt only if any exist).
async function sweepDnsOnStart() {
  await cleanupDnsOnQuit();
}

// On quit, managed resolver files are removed only when no tunnel is left
// running (so "Quit (leave running)" keeps DNS working for the tunnels that
// keep running). Never blocks quitting.
async function cleanupDnsOnQuit() {
  try {
    const identities = await listIdentities();
    if (identities.some((i) => i.running || i.status === 'error')) {
      return;
    }
    await dnsManager.cleanup();
  } catch (e) {
    console.error('[dns] cleanup on quit failed:', e);
  }
}

// Identity names are free text from the renderer (and, for listIdentities,
// derived from filenames on disk). They are used to build file paths and
// shell command strings, so every one of those paths must go through this
// validator FIRST. Anything outside this charset is rejected outright,
// which also rules out path traversal ("..", "/") and shell metacharacters.
function validateIdentityName(name) {
  if (typeof name !== 'string' || !NAME_RE.test(name)) {
    throw new Error('Invalid identity name. Only letters, numbers, dot, underscore and hyphen are allowed (max 64 characters).');
  }
  return name;
}

// Provider names (the `-p|--provider` value for URL-based enrollment) are
// user-typed free text that ends up as a CLI argument, so they go through
// this validator FIRST, same as validateIdentityName above. Reuses NAME_RE
// directly rather than a second, near-identical regex: this value only
// ever reaches spawn's argv array (never a shell string), so NAME_RE's
// conservative charset is safe to reuse as-is here.
function validateProviderName(name) {
  if (typeof name !== 'string' || !NAME_RE.test(name)) {
    throw new Error('Invalid provider name. Only letters, numbers, dot, underscore and hyphen are allowed (max 64 characters).');
  }
  return name;
}

// Validates a controller URL for `-u|--url` enrollment. Reuses
// toHttpsUrlString's exact well-formed-https-URL check (see its own comment
// further down this file) so this value is rejected outright before it is
// ever interpolated into any command string, passed to spawn, or
// round-tripped into UI state/logs, rather than inventing a second,
// possibly-inconsistent URL check. Additionally rejects userinfo
// (username/password), a query string, and a fragment: userinfo would leak
// credentials into `ps` argv since this becomes a CLI argument, and the
// underlying SDK silently skips enrollment entirely when a query string is
// present (ziti_enroll.c's "TODO magic URL" path) — better to reject both
// up front with a clear message than let that silent failure happen. The
// fragment is rejected too, for consistency/simplicity.
function validateControllerUrl(value) {
  const url = toHttpsUrlString(value);
  if (!url) {
    throw new Error('Invalid controller URL. Must be a well-formed https:// URL.');
  }
  const parsed = new URL(url);
  if (parsed.username || parsed.password) {
    throw new Error('Invalid controller URL. Must not contain a username or password.');
  }
  if (parsed.search) {
    throw new Error('Invalid controller URL. Must not contain a query string.');
  }
  if (parsed.hash) {
    throw new Error('Invalid controller URL. Must not contain a fragment.');
  }
  // A bare trailing "?" or "#" with nothing after it leaves parsed.search /
  // parsed.hash empty (so the checks above let it through), but the
  // reconstructed URL string still contains the literal "?"/"#" character,
  // and the underlying tlsuv URL parser treats ANY "?" presence (even with
  // an empty query) as triggering the SDK's "TODO magic URL" silent-skip
  // path. Check the raw input string directly rather than relying on the
  // URL object's property emptiness.
  if (value.includes('?') || value.includes('#')) {
    throw new Error('Invalid controller URL. Must not contain a query string or fragment.');
  }
  // The checks above only catch userinfo as JS's URL parser sees it
  // (parsed.username/parsed.password). The real tlsuv parser linked into
  // ziti-edge-tunnel treats ANY "@" character ANYWHERE in the URL as
  // introducing userinfo, differently from JS — e.g.
  // "https://host:1280/a@evil.example:443/x" passes the checks above (JS
  // parses "evil.example:443" as part of the path) but tlsuv actually
  // parses "evil.example" as the host on port 443, so the CLI would enroll
  // against a completely different host than this validator approved.
  // Reject any literal "@" remaining in the NORMALIZED url string (not the
  // raw input) — a harmless "https://@host" that JS normalizes away to
  // "https://host/" still passes, only a surviving "@" rejects.
  if (parsed.toString().includes('@')) {
    throw new Error('Invalid controller URL. Must not contain an "@" character.');
  }
  return url;
}

// Builds `<dir>/<name><suffix>`, validating the name and then re-checking
// (defense in depth) that the resolved path is still inside `dir`.
function safeChildPath(dir, name, suffix) {
  validateIdentityName(name);
  const target = path.join(dir, `${name}${suffix}`);
  const resolvedDir = path.resolve(dir);
  const resolvedTarget = path.resolve(target);
  if (resolvedTarget !== resolvedDir && !resolvedTarget.startsWith(resolvedDir + path.sep)) {
    throw new Error('Invalid identity name.');
  }
  return resolvedTarget;
}

function identityPath(name) {
  return safeChildPath(IDENTITIES_DIR, name, '.json');
}

function logPath(name) {
  return safeChildPath(LOGS_DIR, name, '.log');
}

function pidFilePath(name) {
  return safeChildPath(LOGS_DIR, name, '.pid');
}

// "Company network" identities. The user-owned folder COMPANY_DIR/<name>
// only holds this app's own settings file. The tunnel itself runs with -I on
// a ROOT-owned directory (ROOT_STATE_BASE/<name>, mode 0700, created and
// verified by the elevated start command): the tunnel writes config.json and
// `<name>.json` there as root with plain fopen(), so a user-writable
// directory would let the user plant a symlink and make root overwrite any
// file. Nothing in the app ever reads or writes inside the root directory;
// status goes over the IPC socket only.
const ROOT_STATE_BASE = process.platform === 'linux' ? '/var/lib/crossian-zt-client' : '/var/db/crossian-zt-client';
const ROOT_STATE_GROUP = process.platform === 'linux' ? 'root' : 'wheel';

function companyDirPath(name) {
  return safeChildPath(COMPANY_DIR, name, '');
}

function companyRootDir(name) {
  validateIdentityName(name);
  return path.join(ROOT_STATE_BASE, name);
}

function companyIdentityPath(name) {
  return path.join(companyRootDir(name), `${name}.json`);
}

// lstat, not stat: a symlink in place of the folder is not a company identity.
function isCompanyIdentity(name) {
  try {
    return fs.lstatSync(companyDirPath(name)).isDirectory();
  } catch (e) {
    return false;
  }
}

// What the tunnel for `name` is started with, and therefore what shows up in
// its command line: `-I <root dir>` for a company identity (needed so the
// tunnel accepts the `add` command), `-i <file>` for a JWT-enrolled one.
function tunnelSource(name) {
  if (isCompanyIdentity(name)) {
    return { flag: '-I', target: companyRootDir(name) };
  }
  return { flag: '-i', target: identityPath(name) };
}

// Single-quotes a value for safe inclusion in a shell command string, for
// the sudo-prompt call sites that only accept a command string (never a
// shell=true exec with interpolated, unvalidated input).
//
// Defense-in-depth: sudo-prompt's Linux wrapper nests our command string
// inside a double-quoted /bin/bash -c "..." argument that is itself parsed
// by an outer, unprivileged /bin/sh -c before the inner (privileged) shell
// ever runs it (see the pidVar comment in connectIdentity). That outer
// double-quoted parsing treats ", $, `, \ and embedded newlines as special
// REGARDLESS of any inner single-quoting this function applies, since the
// outer parser has no notion of the inner single-quote regions. None of
// the values currently passed here (the user's home directory, a name
// already validated against NAME_RE, and a root-owned binary path checked
// by verifyBinaryIsRootOwned) can contain these characters today, but
// reject them outright here too, so a future caller can't reintroduce
// outer-shell interpretation by passing an unvalidated value through.
function shQuote(value) {
  const str = String(value);
  if (/["$`\\\n]/.test(str)) {
    throw new Error('Refusing to build shell command: value contains a disallowed character (", $, `, \\, or newline).');
  }
  return `'${str.replace(/'/g, `'\\''`)}'`;
}

// Escapes a string for use inside a regular expression, so it can be
// matched literally.
function escapeRegExp(value) {
  return String(value).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

// Root-owned locations are checked before /opt/homebrew/bin, which is
// user-owned on Apple Silicon Macs: this binary is later run as root after
// a password prompt (see connectIdentity/extJwtLogin), so a user-writable
// install directory would let any same-user process swap the binary for
// malware and get root on the next Connect. See also verifyBinaryIsRootOwned
// below, which rejects elevation if the resolved binary isn't root-owned.
const COMMON_ZITI_BIN_PATHS = [
  '/usr/bin/ziti-edge-tunnel',
  '/usr/local/bin/ziti-edge-tunnel',
  '/usr/local/libexec/ziti/ziti-edge-tunnel',
  '/opt/homebrew/bin/ziti-edge-tunnel'
];

function resolveZitiBin() {
  return new Promise((resolve) => {
    // Try every candidate path, in order, and use the first one that
    // actually PASSES verifyBinaryIsRootOwned, rather than stopping at the
    // first one that merely exists: if an earlier-listed path (e.g.
    // /usr/local/bin, common on real Homebrew installs) holds an old or
    // user-writable leftover binary, this lets resolution keep going and
    // still find a later, properly root-owned candidate (e.g.
    // /usr/local/libexec/ziti) instead of giving up.
    let existingCandidate = null;
    for (const candidate of COMMON_ZITI_BIN_PATHS) {
      if (!fs.existsSync(candidate)) {
        continue;
      }
      if (!existingCandidate) {
        existingCandidate = candidate;
      }
      try {
        verifyBinaryIsRootOwned(candidate);
        resolve(candidate);
        return;
      } catch (e) {
        // This candidate exists but didn't pass verification; keep looking.
      }
    }
    if (existingCandidate) {
      // None of the existing candidates passed verification. Resolve to the
      // first one that existed anyway, so callers (e.g. checkBinaryAvailable)
      // still see a path and the later elevation-time verifyBinaryIsRootOwned
      // call surfaces the specific ownership error to the user, instead of
      // this function silently falling through to `which`/PATH lookup.
      resolve(existingCandidate);
      return;
    }
    execFile('which', [ZITI_BIN_NAME], (err, stdout) => {
      if (!err && stdout && stdout.trim()) {
        resolve(stdout.trim());
        return;
      }
      // Fall back to the user's normal shell PATH. This runs non-interactively
      // ($SHELL -c '...'), so it does NOT read interactive rc files (.bashrc,
      // .zshrc, etc.); it is primarily driven by whatever PATH this process
      // already has (e.g. from the login shell environment it inherited),
      // but may also be influenced by the user's zsh/bash startup files
      // (~/.zshenv, $BASH_ENV) in addition to the inherited PATH: `zsh -c`
      // reads ~/.zshenv even non-interactively, and `bash -c` honors
      // $BASH_ENV if set.
      exec(`command -v ${ZITI_BIN_NAME}`, { shell: process.env.SHELL || '/bin/sh' }, (err2, stdout2) => {
        if (!err2 && stdout2 && stdout2.trim()) {
          resolve(stdout2.trim());
        } else {
          resolve(null);
        }
      });
    });
  });
}

async function checkBinaryAvailable() {
  if (!ZITI_BIN_PATH) {
    ZITI_BIN_PATH = await resolveZitiBin();
  }
  if (!ZITI_BIN_PATH) {
    return { available: false };
  }
  return { available: true, path: ZITI_BIN_PATH };
}

// Before elevating to run the resolved binary as root, verify that the
// binary and every ancestor directory walking up from it, to (but not
// including) the filesystem root, is owned by root and not writable by
// anyone else. If any of them isn't, a same-user process could swap the
// binary (or something earlier in its path) for malware and get root on
// the next Connect/Ext JWT Login, so we refuse to elevate rather than
// silently trusting a user-writable install path.
//
// Returns the resolved real path that was actually verified. Callers MUST
// execute that returned path, not whatever path was originally passed in:
// resolving a symlink here and then still executing the original
// unresolved path would be a TOCTOU gap — same-user malware could repoint
// the symlink to something else (any root-owned file, or its own payload)
// in the window between this check passing and the elevated command
// actually running (which can take several seconds, while the user answers
// the password prompt).
function verifyBinaryIsRootOwned(binPath) {
  // Resolve any symlink to its real target first (rather than relying on
  // `stat` to follow symlinks implicitly), then check ownership
  // of that real file and walk up every ancestor directory to (but not
  // including) `/` itself: a non-root-owned or group/world-writable
  // ancestor anywhere in the chain would let an unprivileged user replace
  // something earlier in the path and swap the binary on the next Connect.
  let realBinPath;
  try {
    realBinPath = fs.realpathSync(binPath);
  } catch (e) {
    throw new Error(`Cannot resolve ${binPath}: ${e.message}`);
  }
  const toCheck = [realBinPath];
  let dir = path.dirname(realBinPath);
  while (dir !== path.dirname(dir)) {
    toCheck.push(dir);
    dir = path.dirname(dir);
  }
  for (const p of toCheck) {
    // lstat, not stat, so each entry in the already-resolved chain is
    // checked as-is rather than having any symlink in it followed again.
    let stat;
    try {
      stat = fs.lstatSync(p);
    } catch (e) {
      throw new Error(`Cannot verify ownership of ${p}: ${e.message}`);
    }
    if (stat.uid !== 0) {
      throw new Error(
        `Refusing to elevate: ${p} is not owned by root (uid ${stat.uid}). ` +
        'Install ziti-edge-tunnel into a root-owned directory such as ' +
        '`/usr/local/bin/ziti-edge-tunnel` or `/usr/local/libexec/ziti/ziti-edge-tunnel`, with ' +
        '`sudo install -o root -g wheel -m 0755 <binary> <destination>` ' +
        '(use `-g root` instead of `-g wheel` on Linux).'
      );
    }
    if (stat.mode & 0o022) {
      throw new Error(
        `Refusing to elevate: ${p} is writable by group or other. ` +
        'Install ziti-edge-tunnel into a root-owned, non-group/other-writable directory.'
      );
    }
  }
  return realBinPath;
}

// Best-effort symlink resolution for process-identification purposes only
// (never for the elevation ownership check above, which must throw on
// failure rather than silently fall back). Used so isRunning's pgrep
// pattern matches the real path that connectIdentity/extJwtLogin actually
// execute as root, instead of a possibly-symlinked original path that would
// never appear in the running process's command line.
function tryResolveRealPath(binPath) {
  try {
    return fs.realpathSync(binPath);
  } catch (e) {
    return binPath;
  }
}

function installInstructions() {
  if (process.platform === 'darwin') {
    return {
      message: 'ziti-edge-tunnel was not found on this Mac.',
      steps: [
        'Download ziti-edge-tunnel-Darwin_arm64.zip (Apple Silicon) or ziti-edge-tunnel-Darwin_x86_64.zip (Intel) from https://github.com/openziti/ziti-tunnel-sdk-c/releases/tag/v1.22.1',
        'Unzip it, then run: sudo mkdir -p /usr/local/bin && sudo install -o root -g wheel -m 0755 ziti-edge-tunnel /usr/local/bin/ziti-edge-tunnel. Do not use mv + chmod: mv preserves the original (unprivileged) owner even when run as root. Avoid /opt/homebrew/bin/: on Apple Silicon it is user-writable, which this app refuses to elevate against. If /usr/local/bin is itself owned by <you>:admin and group-writable (typical on a Homebrew install, even after a bare chown it stays group-writable unless you also fix the mode bits), either run sudo chown root:wheel /usr/local/bin && sudo chmod 755 /usr/local/bin (warning: this can interfere with future brew link operations into that directory), or, preferred, install into a dedicated root-owned directory instead that does not touch Homebrew\'s own directory: sudo install -d -o root -g wheel -m 0755 /usr/local/libexec/ziti && sudo install -o root -g wheel -m 0755 ziti-edge-tunnel /usr/local/libexec/ziti/ziti-edge-tunnel. This app already looks for the binary at that path, so no PATH changes are needed.'
      ]
    };
  }
  return {
    message: 'ziti-edge-tunnel was not found on this system.',
    steps: [
      'Download the matching release zip from https://github.com/openziti/ziti-tunnel-sdk-c/releases/tag/v1.22.1',
      'Unzip it, then run: sudo mkdir -p /usr/local/bin && sudo install -o root -g root -m 0755 ziti-edge-tunnel /usr/local/bin/ziti-edge-tunnel. Do not use mv + chmod: mv preserves the original (unprivileged) owner even when run as root. The `wheel` group isn\'t guaranteed to exist on every Linux distribution, but `root` always does, so use root for the group.',
      'The AUR ziti-edge-tunnel package is a secondary option only; last checked it was 1.18.2-1, older than v1.22.1'
    ]
  };
}

function isRunning(name) {
  return new Promise((resolve) => {
    let src;
    try {
      src = tunnelSource(name);
    } catch (e) {
      resolve(false);
      return;
    }
    // Resolved to the same real path that connectIdentity/extJwtLogin
    // actually execute as root (see verifyBinaryIsRootOwned), so the
    // pattern below matches the binary name that really shows up in the
    // running process's command line, not a possibly-symlinked original.
    const bin = ZITI_BIN_PATH ? tryResolveRealPath(ZITI_BIN_PATH) : ZITI_BIN_NAME;
    // pgrep -f matches its pattern (an ERE) anywhere in the full command
    // line, so a bare "-i <idPath>" pattern would also match a longer path
    // that merely starts with idPath (e.g. identity "a.json" matching a
    // recycled pid's cmdline for "a.json.json"). Anchor the end of idPath
    // to a whitespace boundary or end-of-string so it can only match the
    // whole argument, not a prefix of a longer one. The command line now
    // also carries `-P <name>` between `run` and `-i` (see connectIdentity),
    // so match "-i <idPath>" as its own argument anywhere after `run`,
    // rather than assuming it immediately follows `run`. For a company
    // identity the argument is `-I <dir>` instead (see tunnelSource).
    const pattern = `${escapeRegExp(bin)} run .*${src.flag} ${escapeRegExp(src.target)}($|[[:space:]])`;
    // execFile, not a shell exec: the pattern is passed as a real argv
    // element to pgrep, never parsed by a shell.
    execFile('pgrep', ['-f', pattern], (err, stdout) => {
      resolve(!!(stdout && stdout.trim().length > 0));
    });
  });
}

// The tunnel process runs as root (it was started via sudo-prompt), while
// this check runs as the normal user, so `process.kill(pid, 0)` throwing
// does NOT mean the process is gone: it reliably throws EPERM against a
// root-owned pid even though that pid is very much alive. Only ESRCH means
// the process is definitively gone; EPERM and any other unexpected error
// are conservatively treated as "might still be running" (alive), so we
// never orphan or duplicate-kill a process we merely failed to signal.
function isPidAlive(pid) {
  try {
    process.kill(pid, 0);
    return true;
  } catch (e) {
    return e.code !== 'ESRCH';
  }
}

function readPidFile(name) {
  const pf = pidFilePath(name);
  if (!fs.existsSync(pf)) {
    return null;
  }
  let raw;
  try {
    raw = fs.readFileSync(pf, 'utf8').trim();
  } catch (e) {
    // Only treat errors that genuinely mean "no pidfile exists" as the
    // null/"not running" sentinel (ENOENT: removed between the existsSync
    // check above and this read; ENOTDIR: a path component is no longer a
    // directory). Anything else -- most importantly EACCES/EPERM, which a
    // root-created, unreadable pidfile (e.g. on a CIS-hardened host with a
    // restrictive inherited umask) would throw -- must NOT be swallowed
    // into "not running": the tunnel could actually be up, and silently
    // reporting null here would make waitForTunnelUp claim it failed to
    // start, and would make disconnectIdentity resolve as a successful
    // disconnect without ever killing the still-running root process.
    if (e.code === 'ENOENT' || e.code === 'ENOTDIR') {
      return null;
    }
    throw e;
  }
  if (!/^[0-9]+$/.test(raw)) {
    return null;
  }
  return parseInt(raw, 10);
}

function cleanupPidFile(name) {
  const pf = pidFilePath(name);
  if (fs.existsSync(pf)) {
    fs.unlinkSync(pf);
  }
}

// Confirms a pid we got from our pidfile still looks like our tunnel
// process, by checking its command line contains the identity path (or, for
// a company identity, its identity directory).
function pidLooksLikeOurTunnel(pid, name) {
  return new Promise((resolve) => {
    if (!/^[0-9]+$/.test(String(pid))) {
      resolve(false);
      return;
    }
    let src;
    try {
      src = tunnelSource(name);
    } catch (e) {
      resolve(false);
      return;
    }
    execFile('ps', ['-p', String(pid), '-o', 'command='], (err, stdout) => {
      if (err) {
        resolve(false);
        return;
      }
      // Anchored match: idPath must appear as the whole "-i <idPath>"
      // argument (followed by whitespace or end-of-string), not merely as
      // a substring. A loose includes() would also match a longer path
      // that happens to start with idPath (e.g. "a.json" matching
      // "a.json.json" in a recycled pid's command line).
      const idArgRe = new RegExp(`(^|\\s)${src.flag}\\s+${escapeRegExp(src.target)}(\\s|$)`);
      resolve(idArgRe.test(stdout));
    });
  });
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

// "Already running" check used before starting a new tunnel for an
// identity. isRunning alone depends on ZITI_BIN_PATH's resolved real path
// staying identical across calls (it pgreps for "<realBinPath> run ...");
// if the install path changed between the tunnel being started and this
// later check (upgrade, symlink repointed), isRunning can wrongly return
// false for an actually-live tunnel. pidLooksLikeOurTunnel, checked here
// against the pidfile written at Connect time, does NOT depend on the
// binary path at all (it only inspects the ps command line for the
// identity's `-i <idPath>` argument), so treat the identity as running if
// EITHER check says so.
async function isIdentityAlreadyRunning(name) {
  if (await isRunning(name)) {
    return true;
  }
  const pid = readPidFile(name);
  if (pid && isPidAlive(pid) && (await pidLooksLikeOurTunnel(pid, name))) {
    return true;
  }
  return false;
}

// Connect-verification and Disconnect both rely on the pidfile written at
// Connect time (see connectIdentity) as the one mechanism to find the
// right process, rather than a broad `pkill -f` pattern match.
async function waitForTunnelUp(name, timeoutMs = TUNNEL_POLL_TIMEOUT_MS, intervalMs = TUNNEL_POLL_INTERVAL_MS) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() <= deadline) {
    const pid = readPidFile(name);
    if (pid && isPidAlive(pid) && (await pidLooksLikeOurTunnel(pid, name))) {
      return true;
    }
    await sleep(intervalMs);
  }
  return false;
}

async function listIdentities() {
  const companyNames = fs.readdirSync(COMPANY_DIR, { withFileTypes: true })
    .filter((d) => d.isDirectory() && NAME_RE.test(d.name))
    .map((d) => d.name);
  const files = fs.readdirSync(IDENTITIES_DIR).filter((f) => {
    if (!f.endsWith('.json')) {
      return false;
    }
    const base = f.slice(0, -'.json'.length);
    return NAME_RE.test(base) && !companyNames.includes(base);
  });
  const entries = [
    ...files.map((file) => ({ name: file.slice(0, -'.json'.length), company: false, file })),
    ...companyNames.map((name) => ({ name, company: true, file: null }))
  ];
  const result = [];
  for (const { name, company, file } of entries) {
    let displayName = name;
    if (!company) {
      try {
        const raw = JSON.parse(fs.readFileSync(path.join(IDENTITIES_DIR, file), 'utf8'));
        displayName = (raw.id && raw.id.cert) ? name : (raw.name || name);
      } catch (e) {
        // ignore unreadable identity.json contents, fall back to filename
      }
    }
    let running = false;
    let status = 'ok';
    try {
      running = await isIdentityAlreadyRunning(name);
    } catch (e) {
      // A single identity's unreadable pidfile (e.g. EACCES, per
      // readPidFile's narrowed catch) must not abort the whole list and
      // hide every OTHER identity: represent just this one as errored so
      // the UI can show it, and keep listing the rest.
      status = 'error';
    }
    const entry = {
      name,
      displayName,
      running,
      status,
      path: company ? companyIdentityPath(name) : identityPath(name),
      company
    };
    if (company) {
      // null = not known (tunnel not running, or its status could not be
      // read); true/false = what the running tunnel reports.
      entry.signedIn = null;
      if (running && ZITI_BIN_PATH) {
        try {
          const data = await fetchTunnelStatus(tryResolveRealPath(ZITI_BIN_PATH), name);
          const identity = companySignin.findIdentity(data, name);
          entry.signedIn = identity ? companySignin.isSignedIn(identity) : null;
        } catch (e) {
          // status stays null: the UI then shows plain "Connected"
        }
      }
    }
    result.push(entry);
  }
  return result;
}

function enrollIdentity(name, jwtPath) {
  return new Promise((resolve, reject) => {
    if (!ZITI_BIN_PATH) {
      reject(new Error('ziti-edge-tunnel binary not found.'));
      return;
    }
    const idPath = identityPath(name);
    execFile(ZITI_BIN_PATH, ['enroll', '-j', jwtPath, '-i', idPath], (err, stdout, stderr) => {
      if (err) {
        reject(new Error(stderr || stdout || err.message));
        return;
      }
      try {
        if (fs.existsSync(idPath)) {
          fs.chmodSync(idPath, 0o600);
        }
      } catch (e) {
        // non-fatal: best-effort permission tightening
      }
      resolve(stdout);
    });
  });
}

// "Company network" sign-in: the controller does not enroll people with a
// certificate. It signs them in with an external JWT signer (Keycloak, with
// Google behind it), so `ziti-edge-tunnel enroll -u ... -E cert` can never
// produce a certificate here. This mirrors the official `czt` script instead:
//   1. a tunnel instance for the identity runs as root (`run -P <name> -I
//      <dir>`, same elevation as Connect). `add` only works against a tunnel
//      that has an identity directory, and the tunnel itself then writes
//      `<dir>/<name>.json`.
//   2. `add -i <name> -u <controller> -m token -p <provider>` is sent to that
//      instance over its IPC socket. The reply carries the browser sign-in
//      URL; we validate it (https only) and open it ourselves. The tunnel
//      never runs a shell command built from the IdP's response (the old
//      `enroll -u` CLI did, via system()).
//   3. once the identity is loaded, `ext-jwt-login` is used when the tunnel
//      still wants a sign-in, and the identity counts as connected when
//      tunnel_status says it is loaded and needs no further sign-in.
// The IPC commands run as the invoking user, not through sudo: the socket
// directory is owned by root:ziti with mode 0750, so the user must be in the
// `ziti` group (same requirement as the DNS feature's tunnel_status call).
// Only the root-owned, resolved binary path from verifyBinaryIsRootOwned is
// ever executed, and all arguments go through execFile's argv, never a shell.
const COMPANY_SETTINGS_FILE = 'crossian-company.conf';
const COMPANY_SOCKET_WAIT_SECONDS = 30;
// The tunnel listens here for the browser's answer while a token sign-in is
// pending; once it stops listening without having created the identity, the
// token sign-in failed (czt checks the same port).
const OIDC_CALLBACK_PORT = 20314;
const companyBusy = new Set();

function providerArgs(provider) {
  return provider ? ['-p', provider] : [];
}

// Runs a client subcommand against the tunnel instance named by -P. Never
// rejects: the tunnel prints its JSON reply on stdout even when the command
// fails (non-zero exit), so callers need the output either way.
function tunnelClient(realBin, name, args, timeoutMs = 15000) {
  return new Promise((resolve) => {
    execFile(realBin, [...args, '-P', name], { timeout: timeoutMs, maxBuffer: 1024 * 1024 }, (err, stdout, stderr) => {
      resolve({ ok: !err, stdout: String(stdout || ''), stderr: String(stderr || '') });
    });
  });
}

async function fetchTunnelStatus(realBin, name) {
  const r = await tunnelClient(realBin, name, ['tunnel_status']);
  if (!r.ok) {
    throw new Error(`tunnel_status failed for ${name}: ${r.stderr.trim() || 'no answer'}`);
  }
  return dnsResolver.parseTunnelStatus(r.stdout);
}

function isPortOpen(port) {
  return new Promise((resolve) => {
    const socket = net.connect({ host: 'localhost', port });
    const done = (value) => {
      socket.destroy();
      resolve(value);
    };
    socket.setTimeout(1000, () => done(false));
    socket.once('connect', () => done(true));
    socket.once('error', () => done(false));
  });
}

// URL normalization adds a trailing "/" to a bare host; czt passes the
// controller URL without it, so do the same.
function controllerUrlForTunnel(value) {
  return validateControllerUrl(value).replace(/\/$/, '');
}

// The settings file is the only thing the app reads or writes in the user
// folder. Both the folder and the file are refused when they are symlinks, and
// the file is opened with O_NOFOLLOW.
function companySettingsPath(name) {
  const dir = companyDirPath(name);
  if (!fs.lstatSync(dir).isDirectory()) {
    throw new Error('The company identity folder is not a directory.');
  }
  return path.join(dir, COMPANY_SETTINGS_FILE);
}

function writeCompanySettings(name, controllerUrl, provider) {
  const file = companySettingsPath(name);
  const fd = fs.openSync(file, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_TRUNC | fs.constants.O_NOFOLLOW, 0o600);
  try {
    fs.writeSync(fd, JSON.stringify({ controllerUrl, provider }));
  } finally {
    fs.closeSync(fd);
  }
}

// Re-validated on every read: the file lives in a user-writable directory.
function readCompanySettings(name) {
  let raw;
  try {
    const fd = fs.openSync(companySettingsPath(name), fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW);
    try {
      raw = JSON.parse(fs.readFileSync(fd, 'utf8'));
    } finally {
      fs.closeSync(fd);
    }
  } catch (e) {
    throw new Error(`The sign-in settings of ${name} are missing. Remove it and sign in again from the Enroll tab.`);
  }
  const controllerUrl = controllerUrlForTunnel(raw && raw.controllerUrl);
  const provider = raw && raw.provider ? validateProviderName(raw.provider) : null;
  return { controllerUrl, provider };
}

// The host of the provider's sign-in page, as the controller itself reports
// it (its public external-jwt-signers list). The sign-in URL the tunnel hands
// back is only opened when it points at exactly this host. Fails closed.
function fetchSignerHost(controllerUrl, provider) {
  return new Promise((resolve, reject) => {
    const req = https.get(`${controllerUrl}/edge/client/v1/external-jwt-signers`, { timeout: 10000 }, (res) => {
      let body = '';
      res.setEncoding('utf8');
      res.on('data', (chunk) => {
        body = (body + chunk).slice(0, 256 * 1024);
      });
      res.on('end', () => {
        let host = null;
        try {
          host = companySignin.signerHost(JSON.parse(body), provider);
        } catch (e) {
          host = null;
        }
        if (res.statusCode !== 200 || !host) {
          reject(new Error('Could not read the sign-in provider from the controller; not opening any sign-in page.'));
          return;
        }
        resolve(host);
      });
    });
    req.on('timeout', () => req.destroy(new Error('timeout')));
    req.on('error', (e) => reject(new Error(`Could not reach the controller: ${e.message}`)));
  });
}

// One sign-in at a time per identity (czt takes a lock for the same reason).
async function withCompanyLock(name, fn) {
  if (companyBusy.has(name)) {
    throw new Error('A sign-in is already in progress; finish it in the browser, or try again in a few minutes.');
  }
  companyBusy.add(name);
  try {
    return await fn();
  } finally {
    companyBusy.delete(name);
  }
}

// Opens the sign-in URL from a tunnel reply in the browser. Reuses the
// ext-jwt-login URL extraction (https only, normalized) and shell.openExternal.
async function openSignInUrl(stdout, expectedHost) {
  if (companySignin.replyError(stdout)) {
    return null;
  }
  const url = extractHttpsAuthUrl(stdout);
  if (!url) {
    return null;
  }
  // The URL comes from the tunnel, which got it from the controller: only
  // open it when it points at the provider host the controller reports.
  if (!companySignin.urlHostMatches(url, expectedHost)) {
    const err = new Error(`Refusing to open a sign-in page on an unexpected host (${new URL(url).host}).`);
    err.fatal = true;
    throw err;
  }
  await shell.openExternal(url);
  return url;
}

async function companyHasIdentity(realBin, name) {
  try {
    return !!companySignin.findIdentity(await fetchTunnelStatus(realBin, name), name);
  } catch (e) {
    return false;
  }
}

// A started tunnel needs a moment before its IPC socket answers.
async function waitForCompanySocket(realBin, name) {
  let lastError = null;
  for (let i = 0; i < COMPANY_SOCKET_WAIT_SECONDS; i++) {
    try {
      await fetchTunnelStatus(realBin, name);
      return;
    } catch (e) {
      lastError = e;
    }
    await sleep(1000);
  }
  const tail = readLogTail(name, 20);
  throw new Error(`The tunnel is not answering on its control socket (${lastError ? lastError.message : 'no answer'}). Your user must be in the "ziti" group.\n${tail}`);
}

async function ensureCompanyTunnel(realBin, name) {
  if (!(await isIdentityAlreadyRunning(name))) {
    await connectIdentity(name);
  }
  await waitForCompanySocket(realBin, name);
}

// One attempt to get the sign-in page: 'signed-in' when the tunnel needs
// nothing, 'opened' after the browser was opened, null otherwise. A signed-in
// tunnel is never asked to sign in again: v1.22.1 drops the session and then
// times out on every later sign-in until it is restarted (czt's note).
// ext-jwt-login is given the identifier the tunnel reports, because the
// tunnel knows the identity by its resolved file path.
async function companyOpenLoginOnce(realBin, name, provider, expectedHost) {
  const identity = companySignin.findIdentity(await fetchTunnelStatus(realBin, name), name);
  if (!identity) {
    return null;
  }
  if (companySignin.isSignedIn(identity)) {
    return 'signed-in';
  }
  const r = await tunnelClient(realBin, name, ['ext-jwt-login', '-i', identity.Identifier, ...providerArgs(provider)]);
  return (await openSignInUrl(r.stdout, expectedHost)) ? 'opened' : null;
}

// Right after `add` or a start the tunnel has not read the sign-in providers
// from the controller yet and answers "invalid provider": ask again for up to
// 30 seconds.
async function companyOpenLoginRetry(realBin, name, provider, expectedHost) {
  for (let i = 0; i < 15; i++) {
    try {
      const result = await companyOpenLoginOnce(realBin, name, provider, expectedHost);
      if (result) {
        return result;
      }
    } catch (e) {
      if (e.fatal) {
        throw e;
      }
      // status not readable yet: ask again
    }
    await sleep(2000);
  }
  return null;
}

async function waitCompanySignedIn(realBin, name, tries) {
  for (let i = 0; i < tries; i++) {
    try {
      const identity = companySignin.findIdentity(await fetchTunnelStatus(realBin, name), name);
      if (companySignin.isSignedIn(identity)) {
        return true;
      }
    } catch (e) {
      // keep waiting
    }
    await sleep(2000);
  }
  return false;
}

async function finishCompanySignIn(realBin, name, provider, expectedHost) {
  if (!(await companyOpenLoginRetry(realBin, name, provider, expectedHost))) {
    throw new Error('The tunnel gave no sign-in address.');
  }
  if (!(await waitCompanySignedIn(realBin, name, 60))) {
    throw new Error('Sign-in did not finish. Click "Sign in" on the identity to try again.');
  }
}

// Creates the identity. A person who never signed in needs mode 'token' (it
// creates their identity); one who already has an identity on the controller
// needs 'none': the controller refuses 'token' for the second, so try it, then
// fall back (czt does the same).
async function addCompanyIdentity(realBin, name, controllerUrl, provider, expectedHost) {
  const first = await tunnelClient(realBin, name, ['add', '-i', name, '-u', controllerUrl, '-m', 'token', ...providerArgs(provider)]);
  const addError = companySignin.replyError(first.stdout) || (first.ok ? null : (first.stderr.trim() || 'add failed'));
  await openSignInUrl(first.stdout, expectedHost);
  for (let i = 0; i < 90; i++) {
    if (await companyHasIdentity(realBin, name)) {
      return;
    }
    if (i > 5 && !(await isPortOpen(OIDC_CALLBACK_PORT))) {
      await sleep(3000);
      break;
    }
    await sleep(2000);
  }
  if (await companyHasIdentity(realBin, name)) {
    return;
  }
  const second = await tunnelClient(realBin, name, ['add', '-i', name, '-u', controllerUrl, '-m', 'none']);
  for (let i = 0; i < 10; i++) {
    if (await companyHasIdentity(realBin, name)) {
      return;
    }
    await sleep(1000);
  }
  const reason = companySignin.replyError(second.stdout) || addError || 'no identity was created';
  throw new Error(`Could not add the network ${controllerUrl}: ${reason}`);
}

function enrollCompany(name, controllerUrl, provider) {
  return withCompanyLock(name, async () => {
    if (!ZITI_BIN_PATH) {
      throw new Error('ziti-edge-tunnel binary not found.');
    }
    const realBin = verifyBinaryIsRootOwned(ZITI_BIN_PATH);
    if (fs.existsSync(identityPath(name))) {
      throw new Error(`An identity named ${name} already exists.`);
    }
    const expectedHost = await fetchSignerHost(controllerUrl, provider);
    try {
      fs.mkdirSync(companyDirPath(name), { mode: 0o700 });
    } catch (e) {
      // an existing real folder is fine (retry); a symlink or file is not
      if (e.code !== 'EEXIST' || !isCompanyIdentity(name)) {
        throw e;
      }
    }
    writeCompanySettings(name, controllerUrl, provider);
    await ensureCompanyTunnel(realBin, name);
    if (!(await companyHasIdentity(realBin, name))) {
      await addCompanyIdentity(realBin, name, controllerUrl, provider, expectedHost);
    }
    await finishCompanySignIn(realBin, name, provider, expectedHost);
  });
}

// After a restart the tunnel has no session: sign in again with ext-jwt-login.
function reconnectCompany(name) {
  return withCompanyLock(name, async () => {
    const realBin = verifyBinaryIsRootOwned(ZITI_BIN_PATH);
    const { controllerUrl, provider } = readCompanySettings(name);
    const expectedHost = await fetchSignerHost(controllerUrl, provider);
    await waitForCompanySocket(realBin, name);
    if (!(await companyHasIdentity(realBin, name))) {
      throw new Error('This identity was never signed in. Remove it and use Company network on the Enroll tab.');
    }
    await finishCompanySignIn(realBin, name, provider, expectedHost);
  });
}

// The "Sign in" button of a running company identity: open the sign-in page
// without waiting for it to finish (the identity list shows the result).
function signInCompany(name) {
  return withCompanyLock(name, async () => {
    if (!ZITI_BIN_PATH) {
      throw new Error('ziti-edge-tunnel binary not found.');
    }
    const realBin = verifyBinaryIsRootOwned(ZITI_BIN_PATH);
    const { controllerUrl, provider } = readCompanySettings(name);
    const expectedHost = await fetchSignerHost(controllerUrl, provider);
    if (!(await companyOpenLoginRetry(realBin, name, provider, expectedHost))) {
      throw new Error('The tunnel gave no sign-in address.');
    }
  });
}

function connectIdentity(name) {
  return new Promise((resolve, reject) => {
    (async () => {
      try {
        if (!ZITI_BIN_PATH) {
          reject(new Error('ziti-edge-tunnel binary not found.'));
          return;
        }
        // Reject outright if this identity's tunnel is already running:
        // proceeding here would unlink the live tunnel's pidfile (orphaning
        // it) and then start a second `run -P <same name>`, which deletes
        // and re-binds the same named IPC socket out from under the first,
        // still-running instance. This can happen if the UI's view of
        // "not connected" is stale relative to the actual process state.
        // isIdentityAlreadyRunning (rather than isRunning alone) also
        // catches the case where ZITI_BIN_PATH's resolved real path has
        // changed since the tunnel was started (see its own comment).
        if (await isIdentityAlreadyRunning(name)) {
          reject(new Error(`${name} is already connected. Disconnect it before connecting again.`));
          return;
        }
        // verifyBinaryIsRootOwned returns the resolved REAL path it walked
        // and verified. We execute that exact path below, not the original
        // (possibly symlinked) ZITI_BIN_PATH: resolving a symlink only to
        // then execute the unresolved original path would reopen the TOCTOU
        // gap this check exists to close (same-user malware could repoint
        // the symlink in the several-second window while the user answers
        // the password prompt, and the unresolved path would then execute
        // whatever the symlink now points at instead of what was verified).
        const realBinPath = verifyBinaryIsRootOwned(ZITI_BIN_PATH);
        const src = tunnelSource(name);
        const log = logPath(name);
        const pidFile = pidFilePath(name);
        // Unlink and recreate the log file fresh, as the current
        // (unprivileged) user, immediately before each elevated invocation,
        // narrowing the window to just this process's own moment of
        // execution. A symlink planted in the user-writable logs directory
        // between this recreate and root's open() would still be followed
        // by the `[ -L ]` precheck's own TOCTOU window below, but the
        // ownership/link-count verification performed on the resulting
        // open file descriptor (see openAndVerifyLogFd further down)
        // guarantees the tunnel's own log output is never WRITTEN to a
        // hijacked target: whatever the elevated open() actually lands on
        // is checked there before the tunnel is ever started. It does not
        // prevent the open() itself (which runs as root) from creating an
        // empty root-owned file at a dangling symlink's target, or from
        // opening a device/FIFO the symlink points at — see the fuller note
        // further down.
        // `fs.unlinkSync` (rather than an `existsSync` precheck) is used so
        // a dangling symlink sitting at this path is also removed: a
        // dangling symlink doesn't satisfy `existsSync`, so gating the
        // unlink on `existsSync` would leave it in place, and the root-side
        // `[ -L ]` guard below would then permanently block every
        // subsequent Connect for this identity.
        try {
          fs.unlinkSync(log);
        } catch (e) {
          if (e.code !== 'ENOENT') {
            throw e;
          }
        }
        fs.closeSync(fs.openSync(log, 'a', 0o600));
        try {
          fs.unlinkSync(pidFile);
        } catch (e) {
          if (e.code !== 'ENOENT') {
            throw e;
          }
        }
        // Guard, as root, against the log path or pidfile path having been
        // swapped for a symlink since we touched them above as the
        // unprivileged user: refuse to follow a symlink for either. This is
        // only a best-effort narrowing of the window, not a closed race by
        // itself: a same-user process could still repoint the symlink
        // between this `[ -L ]` precheck and root's open() just below. The
        // log and pidfile cases differ in what their open mode actually
        // guards once that precheck has passed:
        // - Log file: opened with `>>` (append), which creates the target
        //   if it's missing and otherwise just opens whatever is there. A
        //   symlink to an existing regular file opens that file as root; a
        //   symlink to a device or FIFO opens that as root too; a symlink
        //   to a currently-nonexistent path still results in an empty
        //   root-owned file being created at the attacker's chosen
        //   location (the open() itself runs as root, before any check
        //   here can run). The `[ -f ... ]` and ownership checks below
        //   catch all of these before anything is WRITTEN to the fd, but
        //   do not prevent the open()/create() side effect itself.
        // - Pidfile: the slot is claimed with `set -C; exec 3> ...`
        //   (noclobber), which refuses an existing symlink to an existing
        //   regular file, and refuses a dangling symlink (EEXIST in both
        //   cases), so a hijack of the pidfile's own final path component
        //   fails before any file is opened or created at all. It does not
        //   refuse an existing symlink to a non-regular target (e.g. a
        //   device or FIFO), which would still open as root; the
        //   `[ -f ... ]` and ownership checks below catch that case before
        //   the pid is ever written. Neither this `[ -L ]` precheck nor
        //   noclobber examines ANCESTOR directories: since the same
        //   unprivileged user owns CONFIG_DIR (the parent of the `logs/`
        //   directory holding this pidfile), that user could swap the
        //   `logs/` directory itself for a symlink to an arbitrary
        //   directory at any point before the pidfile open step -- including
        //   entirely before this elevated script even starts (e.g.
        //   pre-creating a user-owned, single-hardlink
        //   `<swapped-dir>/<name>.log` ahead of time so the log-fd ownership
        //   check passes normally, leaving only `<swapped-dir>/<name>.pid`
        //   for root to create afterward) -- causing root to create a fresh
        //   `<attacker-chosen-dir>/<name>.pid` there, which would pass the
        //   ownership check below, since root genuinely created it. This is
        //   a real, unguarded gap, but low severity and narrow in practice:
        //   the resulting filename is still constrained to NAME_RE + `.pid`,
        //   and its content is just a decimal pid integer, not
        //   attacker-controlled data. A deeper fix would have root `echo $!`
        //   to stdout instead of writing a root-created pidfile directly,
        //   with the unprivileged caller capturing that output and writing
        //   the pidfile itself (also avoiding the root-vs-user
        //   ownership/umask distinction entirely, since the pidfile would
        //   then always be user-owned); not implemented.
        // Either way, before the tunnel process is ever started, each
        // resulting open file is verified via its `/dev/fd/N` alias to be
        // (a) a regular file and (b) owned by the expected uid with
        // exactly one hard link. The expected uid differs between the two:
        // the log file is pre-created by the unprivileged user just above
        // (before elevation), so it's expected to be owned by the invoking
        // uid; the pidfile is freshly created by this root `exec 3> ...`
        // itself (the file didn't exist before elevation), so it's
        // expected to be owned by root (uid 0). A symlink repointed at an
        // existing file owned by neither of those uids fails the
        // corresponding ownership check, so the script exits before the
        // tunnel ever runs. `stat`'s format flags/specifiers differ between GNU
        // (Linux) and BSD (macOS) `stat`. On Linux, `/dev/fd/N` is itself a
        // symlink into `/proc/self/fd/N`; without `-L`, `stat` would lstat
        // that symlink itself, which always reports owner uid 0 (the
        // stat'ing process's own uid, since it's root doing the stat'ing)
        // and link count 1, regardless of the real open file's actual
        // ownership — so `-L` is required on Linux to follow the symlink and
        // report the real open file's attributes. macOS's `/dev/fd/N`
        // entries are not symlinks, so no equivalent flag is needed there.
        const myUid = process.getuid();
        const statFdCmd = (fd) => process.platform === 'linux'
          ? `stat -L -c '%u %h' /dev/fd/${fd}`
          : `stat -f '%u %l' /dev/fd/${fd}`;
        // sudo-prompt's Linux path wraps our command string inside a
        // double-quoted /bin/bash -c "..." argument, which is itself parsed
        // by an outer, unprivileged /bin/sh -c before pkexec/bash ever runs:
        // a bare `$` sitting inside those outer double quotes — whether in
        // `$!`, a command substitution `$(...)`, or a variable reference
        // like `$LOGFDSTAT`/`$PIDFDSTAT` — gets expanded by that outer shell
        // before the inner root shell ever sees it (running the
        // substitution itself as the unprivileged user, or expanding the
        // as-yet-unset variable to empty), so the pidfile/verification
        // would silently misbehave. Escaping every such `$` as `\$` lets it
        // survive the outer shell (backslash-dollar inside double quotes is
        // a literal `$`) so the inner shell is the one that actually
        // expands it. sudo-prompt's macOS path writes our command directly
        // into a script file with no such quoting layer, so none of this
        // must be escaped there, or the literal backslashes would end up in
        // the script.
        const dollar = process.platform === 'linux' ? '\\$' : '$';
        const guardLog = `[ -L ${shQuote(log)} ] && { echo "log file path is a symlink" >&2; exit 1; }; `;
        const guardPidFile = `[ -L ${shQuote(pidFile)} ] && { echo "pid file path is a symlink" >&2; exit 1; }; `;
        const openAndVerifyLogFd =
          `exec 4>> ${shQuote(log)} || { echo "failed to open log file" >&2; exit 1; }; ` +
          `[ -f /dev/fd/4 ] || { echo "log file fd 4 is not a regular file" >&2; exit 1; }; ` +
          `LOGFDSTAT=${dollar}(${statFdCmd(4)}) || { echo "failed to stat log file fd 4" >&2; exit 1; }; ` +
          `case "${dollar}LOGFDSTAT" in "${myUid} 1") ;; *) { echo "log file fd verification failed: unexpected owner or link count" >&2; exit 1; } ;; esac; `;
        // Claims the pidfile slot the same way the log fd is claimed and
        // verified above (see that comment for the full rationale): `set
        // -C; exec 3> ... || exit 1` atomically opens (and noclobber-
        // guards) the pidfile on fd 3, then `/dev/fd/3` is verified to be a
        // regular file owned by root (uid 0, since this `exec 3> ...`
        // itself is what creates the pidfile, running as the elevated
        // root process) with exactly one hard link, BEFORE the pid is
        // ever written to it — closing the symlink-to-device race for the
        // pidfile that noclobber alone doesn't rule out.
        const claimAndVerifyPidFd =
          `set -C; exec 3> ${shQuote(pidFile)} || { echo "failed to claim pid file" >&2; exit 1; }; ` +
          `[ -f /dev/fd/3 ] || { echo "pid file fd 3 is not a regular file" >&2; exit 1; }; ` +
          `PIDFDSTAT=${dollar}(${statFdCmd(3)}) || { echo "failed to stat pid file fd 3" >&2; exit 1; }; ` +
          `case "${dollar}PIDFDSTAT" in "0 1") ;; *) { echo "pid file fd verification failed: unexpected owner or link count" >&2; exit 1; } ;; esac; `;
        const pidVar = process.platform === 'linux' ? '\\$!' : '$!';
        // -P <name> targets this identity's own named IPC socket, so each
        // connected identity gets a distinct, unambiguous instance (see the
        // comment above extJwtLogin for why this matters). -i <idPath> is
        // kept as-is (not reordered/removed): isRunning/pidLooksLikeOurTunnel
        // match on `-i <idPath>` in the process command line. A company
        // identity is started with `-I <dir>` instead (see tunnelSource):
        // the tunnel only accepts the `add` command when it has an identity
        // directory, and a tunnel started with a single -i file refuses it.
        //
        // Ordering: the log fd is opened and verified first
        // (openAndVerifyLogFd, see above), then the pidfile slot is claimed
        // and verified the same way (claimAndVerifyPidFd, see above). Only
        // after both claims, including their ownership/link-count checks,
        // succeed is the tunnel launched in the background. The tunnel's
        // stdout/stderr are redirected to fd 4 (`1>&4 2>&4`, not a fresh
        // `>> log` that would reopen the path and reintroduce the symlink
        // race this fix exists to close), and fd 3 and fd 4 are both closed
        // for that child (`3>&- 4>&-`) right after the dup, so it doesn't
        // inherit either raw descriptor beyond what it needs for its own
        // stdout/stderr. The pid is written via `echo $! >&3`. This avoids
        // starting an orphaned, untracked root tunnel process before
        // discovering the pidfile write would have failed.
        //
        // `umask 022` is set as the very first thing this elevated command
        // does, before any file is opened or created (before even the log
        // fd check), so the freshly-created pidfile ends up with a
        // predictable, world-readable permission regardless of whatever
        // (possibly restrictive, e.g. 077/027 on a CIS-hardened host) umask
        // the sudo-prompt/pkexec process happened to inherit from its
        // environment. Of the two files (log, pidfile), this only affects
        // the pidfile: the log file is pre-created by the unprivileged user
        // above at a fixed mode (0600),
        // and root's `exec 4>> ...` on that already-existing file does not
        // change its mode, so the log keeps whatever permission it was
        // created with regardless of this umask. Without the pidfile side
        // of this, a hardened umask would make the root-created pidfile
        // unreadable (EACCES) by this unprivileged app, which readPidFile
        // (see above) now surfaces as a real error instead of silently
        // misreporting it as "not running". Accepted tradeoff: this umask
        // is inherited by the backgrounded root tunnel process itself for
        // the rest of its own lifetime, which could loosen permissions on
        // any files it creates elsewhere (e.g. under /tmp/.ziti or similar
        // paths outside the already-0700 CONFIG_DIR) on a host that was
        // otherwise deliberately hardened with a stricter umask.
        // A company identity's root-owned state directory is created and
        // verified here, as root, in the same elevated command that starts
        // the tunnel (see ROOT_STATE_BASE).
        const rootDirPrep = src.flag === '-I'
          ? companySignin.buildRootDirPrep({
            base: ROOT_STATE_BASE,
            dir: src.target,
            owner: 'root',
            group: ROOT_STATE_GROUP,
            uid: 0,
            platform: process.platform,
            quote: shQuote,
            dollar
          })
          : '';
        const cmd = `umask 022; ${rootDirPrep}${guardLog}${guardPidFile}${openAndVerifyLogFd}${claimAndVerifyPidFd}${shQuote(realBinPath)} run -P ${shQuote(name)} ${src.flag} ${shQuote(src.target)} 1>&4 2>&4 3>&- 4>&- & echo ${pidVar} >&3; exec 3>&-; exec 4>&-`;
        sudo.exec(cmd, SUDO_OPTS, async (error, stdout, stderr) => {
          // This callback runs after the surrounding try/catch above has
          // already returned, so nothing out here catches a throw from its
          // own body (e.g. a rethrown EACCES from readPidFile inside
          // waitForTunnelUp) -- that would otherwise become an unhandled
          // promise rejection AND leave this connectIdentity promise
          // settled neither way, hanging forever with no visible error.
          // Wrap the whole body and always settle via reject/resolve.
          try {
            if (error) {
              reject(new Error(stderr ? stderr.toString() : error.message));
              return;
            }
            const up = await waitForTunnelUp(name);
            if (up) {
              resolve();
            } else {
              const tail = readLogTail(name, 50);
              reject(new Error(`Tunnel did not start.\n${tail}`));
            }
          } catch (err) {
            reject(err);
          }
        });
      } catch (err) {
        reject(err);
      }
    })();
  });
}

function disconnectIdentity(name) {
  return new Promise((resolve, reject) => {
    (async () => {
      try {
        identityPath(name); // validates the name before anything else
        const pid = readPidFile(name);
        if (!pid) {
          resolve();
          return;
        }
        if (!isPidAlive(pid)) {
          cleanupPidFile(name);
          resolve();
          return;
        }
        const looksOurs = await pidLooksLikeOurTunnel(pid, name);
        if (!looksOurs) {
          cleanupPidFile(name);
          resolve();
          return;
        }
        const cmd = `kill ${pid}`;
        sudo.exec(cmd, SUDO_OPTS, (error, stdout, stderr) => {
          // This callback runs after the surrounding try/catch above has
          // already returned, so nothing out here catches a throw from its
          // own body (e.g. cleanupPidFile's unlinkSync racing a concurrent
          // removal and hitting an unexpected error) -- that would
          // otherwise become an unhandled exception AND leave this
          // disconnectIdentity promise settled neither way, hanging
          // forever with no visible error. Wrap the whole body and always
          // settle via reject/resolve, same pattern as connectIdentity's
          // sudo.exec callback above.
          try {
            if (error) {
              reject(new Error(stderr ? stderr.toString() : error.message));
              return;
            }
            cleanupPidFile(name);
            resolve();
          } catch (err) {
            reject(err);
          }
        });
      } catch (err) {
        reject(err);
      }
    })();
  });
}

// Each identity's tunnel instance is targeted directly by name via the
// global `-P|--pipe <name>` flag (parsed before subcommand dispatch, per
// v1.22.1), which selects a specific tunnel instance's IPC socket instead
// of the default one. This avoids the ambiguous-instance problem entirely
// when more than one identity is connected: without it, 2+ live tunnel
// sockets trigger an interactive "which instance?" prompt on stdin inside
// the CLI, which would hang on Linux (stdin never closes under exec) or
// silently pick the wrong instance on macOS (stdin EOF). `name` has
// already been validated against NAME_RE, which matches the same
// [A-Za-z0-9-._] charset `-P` accepts, so it is used directly here.
function extJwtLogin(name) {
  return new Promise((resolve, reject) => {
    if (!ZITI_BIN_PATH) {
      reject(new Error('ziti-edge-tunnel binary not found.'));
      return;
    }
    // See the matching comment in connectIdentity: the returned realBinPath
    // (not the original ZITI_BIN_PATH) MUST be the path actually executed
    // below, or the ownership check above is defeated by the same TOCTOU
    // gap (a symlink repointed between the check and the password prompt
    // being answered).
    let realBinPath;
    try {
      realBinPath = verifyBinaryIsRootOwned(ZITI_BIN_PATH);
    } catch (err) {
      reject(err);
      return;
    }
    const idPath = identityPath(name);
    const cmd = `${shQuote(realBinPath)} ext-jwt-login -P ${shQuote(name)} -i ${shQuote(idPath)}`;
    sudo.exec(cmd, SUDO_OPTS, (error, stdout, stderr) => {
      if (error) {
        reject(new Error(stderr ? stderr.toString() : error.message));
      } else {
        resolve((stdout || '').toString());
      }
    });
  });
}

async function removeIdentity(name) {
  if (isCompanyIdentity(name)) {
    // Never remove the state of a tunnel that is up.
    if (await isIdentityAlreadyRunning(name)) {
      throw new Error(`${name} is connected. Disconnect it before removing it.`);
    }
    // The root-owned state directory is removed by an elevated command that
    // first re-checks it (not a symlink, owned by root, mode 700) and then
    // removes only that directory.
    const dollar = process.platform === 'linux' ? '\\$' : '$';
    const cmd = companySignin.buildRootDirRemove({
      base: ROOT_STATE_BASE,
      dir: companyRootDir(name),
      uid: 0,
      platform: process.platform,
      quote: shQuote,
      dollar
    });
    await new Promise((resolve, reject) => {
      sudo.exec(cmd, SUDO_OPTS, (error, stdout, stderr) => {
        if (error) {
          reject(new Error(stderr ? stderr.toString() : error.message));
        } else {
          resolve();
        }
      });
    });
    // rmSync on a symlink removes the link itself, never its target.
    fs.rmSync(companyDirPath(name), { recursive: true, force: true });
    const companyLog = logPath(name);
    if (fs.existsSync(companyLog)) {
      fs.unlinkSync(companyLog);
    }
    cleanupPidFile(name);
    return;
  }
  const idPath = identityPath(name);
  if (fs.existsSync(idPath)) {
    fs.unlinkSync(idPath);
  }
  const log = logPath(name);
  if (fs.existsSync(log)) {
    fs.unlinkSync(log);
  }
  cleanupPidFile(name);
}

function readLogTail(name, maxLines = 500) {
  const log = logPath(name);
  if (!fs.existsSync(log)) {
    return '';
  }
  const content = fs.readFileSync(log, 'utf8');
  const lines = content.split('\n');
  return lines.slice(-maxLines).join('\n');
}

// Returns `value` as a normalized https: URL string, or null if it isn't
// a well-formed https: URL. Anything else (including other schemes) is
// rejected so we never shell.openExternal() an arbitrary scheme.
function toHttpsUrlString(value) {
  if (typeof value !== 'string') {
    return null;
  }
  let url;
  try {
    url = new URL(value);
  } catch (e) {
    return null;
  }
  if (url.protocol !== 'https:') {
    return null;
  }
  return url.toString();
}

// Looks for a URL in a parsed ext-jwt-login JSON response. ziti-edge-tunnel
// replies with structured JSON on success; the confirmed v1.22.1 schema is
// `{"Success","Error","Data":{"identifier","url"},"Code"}` (per
// lib/ziti-tunnel-cbs/include/ziti/ziti_tunnel_cbs.h and
// ziti_tunnel_ctrl.c in the v1.22.1 source), with the login URL at
// `Data.url`. The other shapes below (`Data` as a plain string, `URL`
// instead of `url`, a top-level `url`) are kept as defensive fallbacks in
// case of version drift, but are not the confirmed schema.
function findAuthUrlInParsedResponse(parsed) {
  if (!parsed || typeof parsed !== 'object') {
    return null;
  }
  const data = parsed.Data !== undefined ? parsed.Data : parsed.data;
  if (typeof data === 'string') {
    return data;
  }
  if (data && typeof data === 'object') {
    if (typeof data.url === 'string') return data.url;
    if (typeof data.URL === 'string') return data.URL;
  }
  if (typeof parsed.url === 'string') {
    return parsed.url;
  }
  return null;
}

// Extracts an auth URL from ziti-edge-tunnel's ext-jwt-login output. Parses
// the output as JSON first and reads the URL out of the parsed object,
// per the confirmed v1.22.1 schema (see findAuthUrlInParsedResponse). Only
// if JSON parsing fails (or yields no usable URL) do we fall back to a
// regex whose character class excludes quote/bracket characters, so it
// cannot grab trailing JSON punctuation even on compact (non-pretty-
// printed) JSON; v1.22.1 always pretty-prints, so this fallback path
// should not be hit in practice.
function extractHttpsAuthUrl(output) {
  const text = String(output || '');
  try {
    const parsed = JSON.parse(text);
    const candidate = findAuthUrlInParsedResponse(parsed);
    if (candidate) {
      const url = toHttpsUrlString(candidate);
      if (url) {
        return url;
      }
    }
  } catch (e) {
    // Not JSON (or JSON without a usable URL field); fall back to regex.
  }
  const match = /https:\/\/[^\s"'<>]+/.exec(text);
  if (!match) {
    return null;
  }
  return toHttpsUrlString(match[0]);
}

function trayIconFor(state) {
  const file = state === true || state === 'connected'
    ? 'tray-connected.png'
    : state === 'unknown'
      ? 'tray-unknown.png'
      : 'tray-disconnected.png';
  const iconPath = path.join(__dirname, 'build', file);
  if (fs.existsSync(iconPath)) {
    return nativeImage.createFromPath(iconPath);
  }
  return nativeImage.createEmpty();
}

async function refreshTray() {
  if (!tray) return;
  try {
    const identities = await listIdentities();
    // Not awaited: a password prompt for a DNS change must not stall the
    // tray refresh. dnsManager drops overlapping calls and never rejects.
    dnsManager.sync(identities, false).catch((e) => console.error('[dns] sync failed:', e));
    const anyConnected = identities.some((i) => i.running);
    if (anyConnected) {
      // A confirmed running identity is real signal and must not be masked
      // by some OTHER, unrelated identity's status === 'error' -- that would
      // hide an actual connection behind a stale/unknown-state icon.
      tray.setImage(trayIconFor(true));
      tray.setToolTip('Crossian Zero Trust Client - Connected');
      return;
    }
    // No identity is confirmed running. If any identity's status is
    // 'error' (e.g. an unreadable pidfile), its true state is unknown --
    // it might actually still be running, just unconfirmable -- so
    // rendering a confident "Disconnected" here would be exactly the
    // silent-orphan outcome the status: 'error' field exists to surface.
    // Show a distinct "status unknown" state instead of either Connected
    // or Disconnected.
    if (identities.some((i) => i.status === 'error')) {
      tray.setImage(trayIconFor('unknown'));
      tray.setToolTip('Crossian Zero Trust Client - Status unknown (one or more identities could not be checked)');
      return;
    }
    tray.setImage(trayIconFor(false));
    tray.setToolTip('Crossian Zero Trust Client - Disconnected');
  } catch (e) {
    // Leave the tray icon/tooltip as they were rather than crashing this
    // background poll (bare call and the setInterval below) on a listing
    // failure.
  }
}

function createWindow() {
  mainWindow = new BrowserWindow({
    width: 420,
    height: 560,
    resizable: true,
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false
    }
  });
  mainWindow.loadFile(path.join(__dirname, 'renderer', 'index.html'));
  mainWindow.on('close', (event) => {
    if (!app.isQuitting) {
      event.preventDefault();
      mainWindow.hide();
    }
  });
}

function createTray() {
  tray = new Tray(trayIconFor(false));
  const menu = Menu.buildFromTemplate([
    { label: 'Show Crossian Zero Trust Client', click: () => mainWindow.show() },
    { type: 'separator' },
    { label: 'Quit', click: () => { app.quit(); } }
  ]);
  tray.setContextMenu(menu);
  tray.setToolTip('Crossian Zero Trust Client');
  tray.on('click', () => {
    if (mainWindow.isVisible()) {
      mainWindow.hide();
    } else {
      mainWindow.show();
    }
  });
  refreshTray();
  setInterval(refreshTray, 5000);
}

// Quitting the app must not silently orphan root-owned tunnel processes.
// Before actually quitting, check for running tunnels (via listIdentities,
// which uses isIdentityAlreadyRunning so a tunnel started before a binary
// path change is still found, not just via a live pgrep match) and offer to
// disconnect them first.
async function handleQuitRequest() {
  // Guard against re-entrancy: a second tray Quit click / Cmd+Q while a
  // disconnect loop or confirmation dialog from a first call is still in
  // flight would start a parallel run of everything below, including
  // duplicate dialogs and duplicate password/elevation prompts. The flag is
  // reset in the finally block so it covers every exit path (normal
  // returns, early returns, and thrown errors alike).
  if (quitInProgress) {
    return;
  }
  quitInProgress = true;
  try {
    await handleQuitRequestInner();
  } finally {
    quitInProgress = false;
  }
}

async function handleQuitRequestInner() {
  let identities;
  try {
    identities = await listIdentities();
  } catch (e) {
    // If identity status can't be determined at all, the user must still
    // have a way to quit: offer to quit anyway rather than silently doing
    // nothing (event.preventDefault() already ran in the before-quit
    // handler, so leaving this unhandled would make the app unquittable
    // from the tray with no visible error).
    const choice = await dialog.showMessageBox(mainWindow, {
      type: 'error',
      buttons: ['Quit Anyway', 'Cancel'],
      defaultId: 1,
      cancelId: 1,
      message: 'Could not determine tunnel status',
      detail: `Identity status could not be checked: ${e.message}\n\nAny running tunnels will keep running after the app quits if you quit anyway.`
    });
    if (choice.response === 0) {
      forceQuit = true;
      app.quit();
    }
    return;
  }
  const running = identities.filter((i) => i.running);
  // An identity with status === 'error' (pidfile unreadable, e.g. EACCES)
  // has an unknown true state -- it might actually still be running, just
  // unconfirmable -- so it must not be treated the same as a genuinely
  // not-running identity (which would let the app quit with zero warning
  // dialogs). Fold it into the same "running tunnels" confirmation below.
  const errored = identities.filter((i) => i.status === 'error' && !i.running);
  if (running.length === 0 && errored.length === 0) {
    await cleanupDnsOnQuit();
    forceQuit = true;
    app.quit();
    return;
  }
  const names = running.map((i) => i.displayName).join(', ');
  const unknownNames = errored.map((i) => i.displayName).join(', ');
  const detailLines = [];
  if (names) {
    detailLines.push(`The following identities are still connected: ${names}.`);
  }
  if (unknownNames) {
    detailLines.push(`The following identities' status could not be determined and may still be running: ${unknownNames}.`);
  }
  detailLines.push('They run as background root processes and will keep running after the app quits unless you disconnect them now.');
  const choice = await dialog.showMessageBox(mainWindow, {
    type: 'warning',
    buttons: ['Disconnect and Quit', 'Quit (leave running)', 'Cancel'],
    defaultId: 0,
    cancelId: 2,
    message: 'Zero Trust tunnel(s) still running',
    detail: detailLines.join('\n\n')
  });
  if (choice.response === 2) {
    return;
  }
  if (choice.response === 0) {
    // Track which disconnect attempts failed/rejected instead of silently
    // swallowing them -- a rejection here means the kill may not have run,
    // or may have run but something afterward failed or couldn't be
    // confirmed (e.g. a later sudo-level error, or cleanupPidFile throwing
    // unexpectedly), so quitting as if it succeeded would risk silently
    // orphaning the tunnel, exactly the outcome this whole fix chain exists
    // to prevent.
    const failedDisconnects = [];
    for (const identity of [...running, ...errored]) {
      try {
        await disconnectIdentity(identity.name);
      } catch (e) {
        failedDisconnects.push({ identity, error: e });
      }
    }
    // Re-check actual state after the disconnect attempts complete, rather
    // than trusting that disconnectIdentity's promise resolving means the
    // tunnel is really gone. listIdentities uses isIdentityAlreadyRunning,
    // which covers both the pgrep-based and pidfile-based running checks,
    // so this also catches the case where an identity is pgrep-running but
    // its pidfile is missing/non-numeric (disconnectIdentity would have
    // resolved as if it succeeded without killing anything).
    //
    // A single immediate check isn't enough: the tunnel binary's SIGTERM
    // handler calls exit(1), which on macOS runs an atexit handler that
    // shells out to delete routes -- so there's a real window right after
    // the kill signal is delivered where the process is still alive (and
    // still pgrep-matchable) even though the kill genuinely worked. Poll
    // repeatedly, using the same shared poll timing as waitForTunnelUp
    // (TUNNEL_POLL_TIMEOUT_MS/TUNNEL_POLL_INTERVAL_MS), until the state
    // comes back clean or the timeout is reached, then build stillBad from
    // whatever the final poll shows.
    const recheckDeadline = Date.now() + TUNNEL_POLL_TIMEOUT_MS;
    let recheck = null;
    for (;;) {
      try {
        recheck = await listIdentities();
      } catch (e) {
        recheck = null;
      }
      const clean = recheck !== null && recheck.every((i) => !i.running && i.status !== 'error');
      if (clean || Date.now() >= recheckDeadline) {
        break;
      }
      await sleep(TUNNEL_POLL_INTERVAL_MS);
    }
    // Build stillBad keyed by identity name so an identity that is both
    // still-running (from the re-check) and failed-to-disconnect (from
    // failedDisconnects) gets a single merged line instead of two
    // confusing, redundant entries for the same identity.
    // Symbol key for the "could not re-check at all" case so it can never
    // collide with a real identity name, even one literally named "__all__"
    // (which NAME_RE would accept as valid).
    const RECHECK_ALL_FAILED = Symbol('recheck-all-failed');
    const stillBadByName = new Map();
    const addStillBad = (name, displayName, reason) => {
      if (!stillBadByName.has(name)) {
        stillBadByName.set(name, { displayName, reasons: [] });
      }
      stillBadByName.get(name).reasons.push(reason);
    };
    if (recheck) {
      for (const identity of recheck) {
        if (identity.running) {
          addStillBad(identity.name, identity.displayName, 'still running');
        } else if (identity.status === 'error') {
          addStillBad(identity.name, identity.displayName, 'status could not be confirmed');
        }
      }
    } else {
      addStillBad(RECHECK_ALL_FAILED, 'all identities', 'could not re-check status after disconnecting');
    }
    for (const { identity, error } of failedDisconnects) {
      addStillBad(identity.name, identity.displayName, `disconnect attempt failed: ${error.message}`);
    }
    const stillBad = [...stillBadByName.values()].map(
      (v) => `${v.displayName}: ${v.reasons.join('; ')}`
    );
    if (stillBad.length > 0) {
      const secondChoice = await dialog.showMessageBox(mainWindow, {
        type: 'warning',
        buttons: ['Quit Anyway', 'Cancel'],
        defaultId: 1,
        cancelId: 1,
        message: 'Could not confirm all tunnels were disconnected',
        detail: `The following could not be confirmed stopped:\n\n${stillBad.join('\n')}\n\nQuitting now may leave a tunnel running as a background root process.`
      });
      if (secondChoice.response !== 0) {
        return;
      }
    }
  }
  await cleanupDnsOnQuit();
  forceQuit = true;
  app.quit();
}

app.whenReady().then(async () => {
  ZITI_BIN_PATH = await resolveZitiBin();
  createWindow();
  createTray();
  sweepDnsOnStart();
});

app.on('window-all-closed', (event) => {
  event.preventDefault();
});

app.on('before-quit', (event) => {
  if (forceQuit) {
    app.isQuitting = true;
    return;
  }
  event.preventDefault();
  // Defense-in-depth on top of handleQuitRequestInner's own internal
  // try/catch around its listIdentities call: some OTHER unexpected error inside it
  // could still reject the outer async function, which would otherwise
  // become an unhandled rejection here.
  handleQuitRequest().catch((e) => console.error('handleQuitRequest failed:', e));
});

app.on('activate', () => {
  if (mainWindow) {
    mainWindow.show();
  } else {
    createWindow();
  }
});

ipcMain.handle('check-binary', async () => {
  const result = await checkBinaryAvailable();
  if (!result.available) {
    return { ...result, instructions: installInstructions() };
  }
  return result;
});

ipcMain.handle('list-identities', async () => listIdentities());

ipcMain.handle('pick-jwt-file', async () => {
  const result = await dialog.showOpenDialog(mainWindow, {
    title: 'Select enrollment token (.jwt)',
    properties: ['openFile'],
    filters: [{ name: 'JWT token', extensions: ['jwt'] }]
  });
  if (result.canceled || result.filePaths.length === 0) {
    return null;
  }
  return result.filePaths[0];
});

ipcMain.handle('enroll-identity', async (event, { name, jwtPath, jwtText }) => {
  let tokenPath = jwtPath;
  let tempDir = null;
  try {
    validateIdentityName(name);
    if (!tokenPath && jwtText) {
      tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'czt-'));
      tokenPath = path.join(tempDir, 'token.jwt');
      fs.writeFileSync(tokenPath, jwtText.trim(), { mode: 0o600, flag: 'wx' });
    }
    if (!tokenPath) {
      throw new Error('No enrollment token provided.');
    }
    await enrollIdentity(name, tokenPath);
    await refreshTray();
    return { ok: true };
  } catch (err) {
    return { ok: false, error: err.message };
  } finally {
    if (tempDir) {
      fs.rmSync(tempDir, { recursive: true, force: true });
    }
  }
});

ipcMain.handle('enroll-company', async (event, { name, controllerUrl, providerName }) => {
  try {
    validateIdentityName(name);
    const url = controllerUrlForTunnel(controllerUrl);
    const provider = providerName ? validateProviderName(providerName) : null;
    await enrollCompany(name, url, provider);
    syncDnsAfterAction();
    await refreshTray();
    return { ok: true };
  } catch (err) {
    return { ok: false, error: err.message };
  }
});

ipcMain.handle('connect-identity', async (event, name) => {
  try {
    validateIdentityName(name);
    await connectIdentity(name);
    if (isCompanyIdentity(name)) {
      await reconnectCompany(name);
    }
    syncDnsAfterAction();
    await refreshTray();
    return { ok: true };
  } catch (err) {
    return { ok: false, error: err.message };
  }
});

ipcMain.handle('disconnect-identity', async (event, name) => {
  try {
    validateIdentityName(name);
    await disconnectIdentity(name);
    syncDnsAfterAction();
    await refreshTray();
    return { ok: true };
  } catch (err) {
    return { ok: false, error: err.message };
  }
});

ipcMain.handle('ext-jwt-login', async (event, name) => {
  try {
    validateIdentityName(name);
    if (isCompanyIdentity(name)) {
      await signInCompany(name);
      return { ok: true, authUrl: null };
    }
    const output = await extJwtLogin(name);
    const authUrl = extractHttpsAuthUrl(output);
    if (authUrl) {
      await shell.openExternal(authUrl);
    }
    return { ok: true, authUrl };
  } catch (err) {
    return { ok: false, error: err.message };
  }
});

ipcMain.handle('remove-identity', async (event, name) => {
  try {
    validateIdentityName(name);
    await removeIdentity(name);
    await refreshTray();
    return { ok: true };
  } catch (err) {
    return { ok: false, error: err.message };
  }
});

ipcMain.handle('read-logs', async (event, name) => {
  try {
    validateIdentityName(name);
    return { ok: true, text: dnsManager.summary() + readLogTail(name) };
  } catch (err) {
    return { ok: false, error: err.message };
  }
});
