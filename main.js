const { app, BrowserWindow, Tray, Menu, ipcMain, dialog, nativeImage, shell } = require('electron');
const path = require('path');
const fs = require('fs');
const os = require('os');
const { exec, execFile } = require('child_process');
const sudo = require('sudo-prompt');

const ZITI_BIN_NAME = 'ziti-edge-tunnel';
const SUDO_OPTS = { name: 'Crossian Zero Trust Client' };
const NAME_RE = /^[A-Za-z0-9._-]{1,64}$/;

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

// Identity/log directories hold private key material (identity.json), so
// they are created user-only (0700), not the default 0755.
for (const dir of [CONFIG_DIR, IDENTITIES_DIR, LOGS_DIR]) {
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
  '/opt/homebrew/bin/ziti-edge-tunnel'
];

function resolveZitiBin() {
  return new Promise((resolve) => {
    for (const candidate of COMMON_ZITI_BIN_PATHS) {
      if (fs.existsSync(candidate)) {
        resolve(candidate);
        return;
      }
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

// Before elevating to run the resolved binary as root, verify that neither
// the binary nor its parent directory is writable by anyone other than
// root. If either is, a same-user process could swap the binary for
// malware and get root on the next Connect/Ext JWT Login, so we refuse to
// elevate rather than silently trusting a user-writable install path.
function verifyBinaryIsRootOwned(binPath) {
  // Resolve any symlink to its real target first (rather than letting the
  // later statSync calls follow symlinks implicitly), then check ownership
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
    let stat;
    try {
      stat = fs.statSync(p);
    } catch (e) {
      throw new Error(`Cannot verify ownership of ${p}: ${e.message}`);
    }
    if (stat.uid !== 0) {
      throw new Error(
        `Refusing to elevate: ${p} is not owned by root (uid ${stat.uid}). ` +
        'Install ziti-edge-tunnel into a root-owned directory with ' +
        '`sudo install -o root -g wheel -m 0755 <binary> /usr/local/bin/ziti-edge-tunnel` ' +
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
}

function installInstructions() {
  if (process.platform === 'darwin') {
    return {
      message: 'ziti-edge-tunnel was not found on this Mac.',
      steps: [
        'Download ziti-edge-tunnel-Darwin_arm64.zip (Apple Silicon) or ziti-edge-tunnel-Darwin_x86_64.zip (Intel) from https://github.com/openziti/ziti-tunnel-sdk-c/releases/tag/v1.22.1',
        'Unzip it, then run: sudo mkdir -p /usr/local/bin && sudo install -o root -g wheel -m 0755 ziti-edge-tunnel /usr/local/bin/ziti-edge-tunnel. Do not use mv + chmod: mv preserves the original (unprivileged) owner even when run as root. Avoid /opt/homebrew/bin/: on Apple Silicon it is user-writable, which this app refuses to elevate against.'
      ]
    };
  }
  return {
    message: 'ziti-edge-tunnel was not found on this system.',
    steps: [
      'Download the matching release zip from https://github.com/openziti/ziti-tunnel-sdk-c/releases/tag/v1.22.1',
      'Unzip it, then run: sudo mkdir -p /usr/local/bin && sudo install -o root -g root -m 0755 ziti-edge-tunnel /usr/local/bin/ziti-edge-tunnel. Do not use mv + chmod: mv preserves the original (unprivileged) owner even when run as root. Linux has no wheel group by default, so use root for the group.',
      'The AUR ziti-edge-tunnel package is a secondary option only; last checked it was 1.18.2-1, older than v1.22.1'
    ]
  };
}

function isRunning(name) {
  return new Promise((resolve) => {
    let idPath;
    try {
      idPath = identityPath(name);
    } catch (e) {
      resolve(false);
      return;
    }
    const bin = ZITI_BIN_PATH || ZITI_BIN_NAME;
    // pgrep -f matches its pattern (an ERE) anywhere in the full command
    // line, so a bare "-i <idPath>" pattern would also match a longer path
    // that merely starts with idPath (e.g. identity "a.json" matching a
    // recycled pid's cmdline for "a.json.json"). Anchor the end of idPath
    // to a whitespace boundary or end-of-string so it can only match the
    // whole argument, not a prefix of a longer one. The command line now
    // also carries `-P <name>` between `run` and `-i` (see connectIdentity),
    // so match "-i <idPath>" as its own argument anywhere after `run`,
    // rather than assuming it immediately follows `run`.
    const pattern = `${escapeRegExp(bin)} run .*-i ${escapeRegExp(idPath)}($|[[:space:]])`;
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
  const raw = fs.readFileSync(pf, 'utf8').trim();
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
// process, by checking its command line contains the identity path.
function pidLooksLikeOurTunnel(pid, name) {
  return new Promise((resolve) => {
    if (!/^[0-9]+$/.test(String(pid))) {
      resolve(false);
      return;
    }
    let idPath;
    try {
      idPath = identityPath(name);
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
      const idArgRe = new RegExp(`(^|\\s)-i\\s+${escapeRegExp(idPath)}(\\s|$)`);
      resolve(idArgRe.test(stdout));
    });
  });
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

// Connect-verification and Disconnect both rely on the pidfile written at
// Connect time (see connectIdentity) as the one mechanism to find the
// right process, rather than a broad `pkill -f` pattern match.
async function waitForTunnelUp(name, timeoutMs = 3000, intervalMs = 300) {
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
  const files = fs.readdirSync(IDENTITIES_DIR).filter((f) => {
    if (!f.endsWith('.json')) {
      return false;
    }
    const base = f.slice(0, -'.json'.length);
    return NAME_RE.test(base);
  });
  const result = [];
  for (const file of files) {
    const name = file.slice(0, -'.json'.length);
    let displayName = name;
    try {
      const raw = JSON.parse(fs.readFileSync(path.join(IDENTITIES_DIR, file), 'utf8'));
      displayName = (raw.id && raw.id.cert) ? name : (raw.name || name);
    } catch (e) {
      // ignore unreadable identity.json contents, fall back to filename
    }
    const running = await isRunning(name);
    result.push({ name, displayName, running, path: identityPath(name) });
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

function connectIdentity(name) {
  return new Promise((resolve, reject) => {
    (async () => {
      try {
        if (!ZITI_BIN_PATH) {
          reject(new Error('ziti-edge-tunnel binary not found.'));
          return;
        }
        verifyBinaryIsRootOwned(ZITI_BIN_PATH);
        const idPath = identityPath(name);
        const log = logPath(name);
        const pidFile = pidFilePath(name);
        // Unlink and recreate the log file fresh, as the current
        // (unprivileged) user, immediately before each elevated invocation,
        // narrowing the window to just this process's own moment of
        // execution. This is still a best-effort mitigation with a residual
        // TOCTOU gap (the elevated process below appends with `>>`, which
        // bash's noclobber does NOT guard), not a fully closed one: a
        // symlink planted in the user-writable logs directory between this
        // recreate and root's write would still be followed. The `[ -L ]`
        // guard below narrows that gap further but does not close it either.
        if (fs.existsSync(log)) {
          fs.unlinkSync(log);
        }
        fs.closeSync(fs.openSync(log, 'a', 0o600));
        if (fs.existsSync(pidFile)) {
          fs.unlinkSync(pidFile);
        }
        // Guard, as root, against the log path or pidfile path having been
        // swapped for a symlink since we touched them above as the
        // unprivileged user: refuse to follow a symlink for either. For the
        // pidfile, `set -C` (noclobber) is added immediately before its `>`
        // write below: bash's noclobber refuses to open a target that's a
        // symlink-to-nonexistent, or a symlink/regular-file that already
        // exists, for `>` redirection specifically, which narrows that
        // window further on top of the `[ -L ]` precheck. The log file is
        // opened with `>>` (append), which noclobber does NOT guard, so the
        // unlink-and-recreate above plus the `[ -L ]` precheck are the only
        // mitigations for it; this remains a best-effort reduction of the
        // TOCTOU window, not a closed one.
        const guardLog = `[ -L ${shQuote(log)} ] && exit 1; `;
        const guardPidFile = `[ -L ${shQuote(pidFile)} ] && exit 1; `;
        // sudo-prompt's Linux path wraps our command string inside a
        // double-quoted /bin/bash -c "..." argument, which is itself parsed
        // by an outer, unprivileged /bin/sh -c before pkexec/bash ever runs:
        // a bare `$!` sitting inside those outer double quotes gets expanded
        // by that outer shell (to empty) before the inner root shell ever
        // sees it, so the pidfile ends up empty. Escaping it as `\$!` lets it
        // survive the outer shell (backslash-dollar inside double quotes is
        // a literal `$`) so the inner shell is the one that expands it.
        // sudo-prompt's macOS path writes our command directly into a script
        // file with no such quoting layer, so `$!` must stay unescaped there
        // or the literal backslash would end up in the script.
        const pidVar = process.platform === 'linux' ? '\\$!' : '$!';
        // -P <name> targets this identity's own named IPC socket, so each
        // connected identity gets a distinct, unambiguous instance (see the
        // comment above extJwtLogin for why this matters). -i <idPath> is
        // kept as-is (not reordered/removed): isRunning/pidLooksLikeOurTunnel
        // match on `-i <idPath>` in the process command line.
        const cmd = `${guardLog}${guardPidFile}${shQuote(ZITI_BIN_PATH)} run -P ${shQuote(name)} -i ${shQuote(idPath)} >> ${shQuote(log)} 2>&1 & set -C; echo ${pidVar} > ${shQuote(pidFile)}`;
        sudo.exec(cmd, SUDO_OPTS, async (error, stdout, stderr) => {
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
          if (error) {
            reject(new Error(stderr ? stderr.toString() : error.message));
            return;
          }
          cleanupPidFile(name);
          resolve();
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
    try {
      verifyBinaryIsRootOwned(ZITI_BIN_PATH);
    } catch (err) {
      reject(err);
      return;
    }
    const idPath = identityPath(name);
    const cmd = `${shQuote(ZITI_BIN_PATH)} ext-jwt-login -P ${shQuote(name)} -i ${shQuote(idPath)}`;
    sudo.exec(cmd, SUDO_OPTS, (error, stdout, stderr) => {
      if (error) {
        reject(new Error(stderr ? stderr.toString() : error.message));
      } else {
        resolve((stdout || '').toString());
      }
    });
  });
}

function removeIdentity(name) {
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

function trayIconFor(connected) {
  const file = connected ? 'tray-connected.png' : 'tray-disconnected.png';
  const iconPath = path.join(__dirname, 'build', file);
  if (fs.existsSync(iconPath)) {
    return nativeImage.createFromPath(iconPath);
  }
  return nativeImage.createEmpty();
}

async function refreshTray() {
  if (!tray) return;
  const identities = await listIdentities();
  const anyConnected = identities.some((i) => i.running);
  tray.setImage(trayIconFor(anyConnected));
  tray.setToolTip(anyConnected ? 'Crossian Zero Trust Client - Connected' : 'Crossian Zero Trust Client - Disconnected');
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
// Before actually quitting, check for running tunnels (via their pidfiles)
// and offer to disconnect them first.
async function handleQuitRequest() {
  const identities = await listIdentities();
  const running = identities.filter((i) => i.running);
  if (running.length === 0) {
    forceQuit = true;
    app.quit();
    return;
  }
  const names = running.map((i) => i.displayName).join(', ');
  const choice = await dialog.showMessageBox(mainWindow, {
    type: 'warning',
    buttons: ['Disconnect and Quit', 'Quit (leave running)', 'Cancel'],
    defaultId: 0,
    cancelId: 2,
    message: 'Zero Trust tunnel(s) still running',
    detail: `The following identities are still connected: ${names}.\n\nThey run as background root processes and will keep running after the app quits unless you disconnect them now.`
  });
  if (choice.response === 2) {
    return;
  }
  if (choice.response === 0) {
    for (const identity of running) {
      try {
        await disconnectIdentity(identity.name);
      } catch (e) {
        // best effort: continue quitting even if one disconnect fails
      }
    }
  }
  forceQuit = true;
  app.quit();
}

app.whenReady().then(async () => {
  ZITI_BIN_PATH = await resolveZitiBin();
  createWindow();
  createTray();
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
  handleQuitRequest();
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

ipcMain.handle('connect-identity', async (event, name) => {
  try {
    validateIdentityName(name);
    await connectIdentity(name);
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
    await refreshTray();
    return { ok: true };
  } catch (err) {
    return { ok: false, error: err.message };
  }
});

ipcMain.handle('ext-jwt-login', async (event, name) => {
  try {
    validateIdentityName(name);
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
    removeIdentity(name);
    await refreshTray();
    return { ok: true };
  } catch (err) {
    return { ok: false, error: err.message };
  }
});

ipcMain.handle('read-logs', async (event, name) => {
  validateIdentityName(name);
  return readLogTail(name);
});
