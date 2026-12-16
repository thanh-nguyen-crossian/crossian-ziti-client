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
function shQuote(value) {
  return `'${String(value).replace(/'/g, `'\\''`)}'`;
}

const COMMON_ZITI_BIN_PATHS = [
  '/opt/homebrew/bin/ziti-edge-tunnel',
  '/usr/local/bin/ziti-edge-tunnel',
  '/usr/bin/ziti-edge-tunnel'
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
      // Fall back to the user's normal shell PATH (covers pkexec/osascript
      // elevation contexts and shells with a PATH set up in rc files).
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

function installInstructions() {
  if (process.platform === 'darwin') {
    return {
      message: 'ziti-edge-tunnel was not found on this Mac.',
      steps: [
        'Download ziti-edge-tunnel-Darwin_arm64.zip (Apple Silicon) or ziti-edge-tunnel-Darwin_x86_64.zip (Intel) from https://github.com/openziti/ziti-tunnel-sdk-c/releases/tag/v1.22.1',
        'Unzip it, then move the binary to /opt/homebrew/bin/ or /usr/local/bin/ and run: chmod +x ziti-edge-tunnel'
      ]
    };
  }
  return {
    message: 'ziti-edge-tunnel was not found on this system.',
    steps: [
      'Download the matching release zip from https://github.com/openziti/ziti-tunnel-sdk-c/releases/tag/v1.22.1',
      'Unzip it, then move the binary to /usr/local/bin/ and run: chmod +x ziti-edge-tunnel',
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
    const pattern = `${bin} run -i ${idPath}`;
    // execFile, not a shell exec: the pattern is passed as a real argv
    // element to pgrep, never parsed by a shell.
    execFile('pgrep', ['-f', pattern], (err, stdout) => {
      resolve(!!(stdout && stdout.trim().length > 0));
    });
  });
}

function isPidAlive(pid) {
  try {
    process.kill(pid, 0);
    return true;
  } catch (e) {
    return false;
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
      resolve(stdout.includes(idPath));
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
        const idPath = identityPath(name);
        const log = logPath(name);
        const pidFile = pidFilePath(name);
        // Pre-create the log file as the current (unprivileged) user before
        // the elevated, root-owned tunnel process appends to it. This is
        // the primary mitigation against a symlink swap in the user-writable
        // logs directory (see also the 0700 directory permissions above);
        // full O_NOFOLLOW append semantics aren't reliably reachable from
        // Node's fs flags across platforms.
        fs.closeSync(fs.openSync(log, 'a', 0o600));
        if (fs.existsSync(pidFile)) {
          fs.unlinkSync(pidFile);
        }
        const cmd = `${shQuote(ZITI_BIN_PATH)} run -i ${shQuote(idPath)} >> ${shQuote(log)} 2>&1 & echo $! > ${shQuote(pidFile)}`;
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

function extJwtLogin(name) {
  return new Promise((resolve, reject) => {
    if (!ZITI_BIN_PATH) {
      reject(new Error('ziti-edge-tunnel binary not found.'));
      return;
    }
    const idPath = identityPath(name);
    const cmd = `${shQuote(ZITI_BIN_PATH)} ext-jwt-login -i ${shQuote(idPath)}`;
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

// Extracts an ext_auth_url from ziti-edge-tunnel's ext-jwt-login output and
// returns it only if it parses as a well-formed https: URL. Anything else
// (including other schemes) is rejected so we never shell.openExternal() an
// arbitrary scheme sourced from CLI output.
function extractHttpsAuthUrl(output) {
  const match = /(https?:\/\/\S+)/.exec(String(output || ''));
  if (!match) {
    return null;
  }
  let url;
  try {
    url = new URL(match[1]);
  } catch (e) {
    return null;
  }
  if (url.protocol !== 'https:') {
    return null;
  }
  return url.toString();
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
