const { app, BrowserWindow, Tray, Menu, ipcMain, dialog, nativeImage } = require('electron');
const path = require('path');
const fs = require('fs');
const os = require('os');
const { exec, execFile, spawn } = require('child_process');
const sudo = require('sudo-prompt');

const ZITI_BIN = 'ziti-edge-tunnel';
const SUDO_OPTS = { name: 'Crossian Zero Trust Client' };

function getConfigDir() {
  if (process.platform === 'darwin') {
    return path.join(os.homedir(), 'Library', 'Application Support', 'crossian-zt-client');
  }
  return path.join(os.homedir(), '.config', 'crossian-zt-client');
}

const CONFIG_DIR = getConfigDir();
const IDENTITIES_DIR = path.join(CONFIG_DIR, 'identities');
const LOGS_DIR = path.join(CONFIG_DIR, 'logs');

for (const dir of [CONFIG_DIR, IDENTITIES_DIR, LOGS_DIR]) {
  fs.mkdirSync(dir, { recursive: true });
}

let mainWindow = null;
let tray = null;

function identityPath(name) {
  return path.join(IDENTITIES_DIR, `${name}.json`);
}

function logPath(name) {
  return path.join(LOGS_DIR, `${name}.log`);
}

function checkBinaryAvailable() {
  return new Promise((resolve) => {
    execFile('which', [ZITI_BIN], (err, stdout) => {
      if (err || !stdout.trim()) {
        resolve({ available: false });
      } else {
        resolve({ available: true, path: stdout.trim() });
      }
    });
  });
}

function installInstructions() {
  if (process.platform === 'darwin') {
    return {
      message: 'ziti-edge-tunnel was not found on this Mac.',
      steps: [
        'Try: brew install openziti/ziti/ziti-edge-tunnel',
        'If that tap does not exist, download a release from https://github.com/openziti/ziti-tunnel-sdk-c/releases'
      ]
    };
  }
  return {
    message: 'ziti-edge-tunnel was not found on this system.',
    steps: [
      'Arch/AUR: install the ziti-edge-tunnel AUR package',
      'Otherwise, download a release from https://github.com/openziti/ziti-tunnel-sdk-c/releases'
    ]
  };
}

function isRunning(name) {
  return new Promise((resolve) => {
    const pattern = `${ZITI_BIN} run -i ${identityPath(name)}`;
    exec(`pgrep -f "${pattern.replace(/"/g, '\\"')}"`, (err, stdout) => {
      resolve(!!(stdout && stdout.trim().length > 0));
    });
  });
}

async function listIdentities() {
  const files = fs.readdirSync(IDENTITIES_DIR).filter((f) => f.endsWith('.json'));
  const result = [];
  for (const file of files) {
    const name = file.replace(/\.json$/, '');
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
    const idPath = identityPath(name);
    execFile(ZITI_BIN, ['enroll', '-j', jwtPath, '-i', idPath], (err, stdout, stderr) => {
      if (err) {
        reject(new Error(stderr || stdout || err.message));
      } else {
        resolve(stdout);
      }
    });
  });
}

function connectIdentity(name) {
  return new Promise((resolve, reject) => {
    const idPath = identityPath(name);
    const log = logPath(name);
    const cmd = `${ZITI_BIN} run -i "${idPath}" >> "${log}" 2>&1 &`;
    sudo.exec(cmd, SUDO_OPTS, (error, stdout, stderr) => {
      if (error) {
        reject(new Error(stderr ? stderr.toString() : error.message));
      } else {
        resolve();
      }
    });
  });
}

function disconnectIdentity(name) {
  return new Promise((resolve, reject) => {
    const idPath = identityPath(name);
    const pattern = `${ZITI_BIN} run -i ${idPath}`;
    const cmd = `pkill -f "${pattern.replace(/"/g, '\\"')}"`;
    sudo.exec(cmd, SUDO_OPTS, (error, stdout, stderr) => {
      // pkill exits non-zero if nothing matched; treat that as success too
      resolve();
    });
  });
}

function extJwtLogin(name) {
  return new Promise((resolve, reject) => {
    const idPath = identityPath(name);
    const cmd = `${ZITI_BIN} ext-jwt-login -i "${idPath}"`;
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
    { label: 'Quit', click: () => { app.isQuitting = true; app.quit(); } }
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

app.whenReady().then(() => {
  createWindow();
  createTray();
});

app.on('window-all-closed', (event) => {
  event.preventDefault();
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
  let tempFile = null;
  try {
    if (!tokenPath && jwtText) {
      tempFile = path.join(os.tmpdir(), `crossian-zt-${Date.now()}.jwt`);
      fs.writeFileSync(tempFile, jwtText.trim());
      tokenPath = tempFile;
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
    if (tempFile && fs.existsSync(tempFile)) {
      fs.unlinkSync(tempFile);
    }
  }
});

ipcMain.handle('connect-identity', async (event, name) => {
  try {
    await connectIdentity(name);
    await refreshTray();
    return { ok: true };
  } catch (err) {
    return { ok: false, error: err.message };
  }
});

ipcMain.handle('disconnect-identity', async (event, name) => {
  try {
    await disconnectIdentity(name);
    await refreshTray();
    return { ok: true };
  } catch (err) {
    return { ok: false, error: err.message };
  }
});

ipcMain.handle('ext-jwt-login', async (event, name) => {
  try {
    const output = await extJwtLogin(name);
    return { ok: true, output };
  } catch (err) {
    return { ok: false, error: err.message };
  }
});

ipcMain.handle('remove-identity', async (event, name) => {
  try {
    removeIdentity(name);
    await refreshTray();
    return { ok: true };
  } catch (err) {
    return { ok: false, error: err.message };
  }
});

ipcMain.handle('read-logs', async (event, name) => readLogTail(name));
