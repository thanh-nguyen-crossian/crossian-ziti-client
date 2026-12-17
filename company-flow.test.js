// Run with: node company-flow.test.js
// Loads main.js with electron and the elevate module stubbed and HOME pointed at a
// temp directory: no tunnel, no elevation, no browser, no network.
const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const Module = require('module');

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'czt-flow-'));
process.env.HOME = tmp;
const noop = () => {};
const opened = [];
const elevated = [];
const stubs = {
  './elevate': { elevate: (cmd, cb) => { elevated.push(cmd); cb(null, '', ''); } },
  electron: {
    app: new Proxy({}, { get: (t, k) => (k === 'whenReady' ? () => new Promise(() => {}) : noop) }),
    BrowserWindow: noop, Tray: noop, Menu: noop, ipcMain: { handle: noop }, dialog: {}, nativeImage: {},
    shell: { openExternal: async (u) => { opened.push(u); } }
  }
};
const origLoad = Module._load;
Module._load = function (req, ...rest) { return stubs[req] || origLoad.call(this, req, ...rest); };

const file = path.join(__dirname, 'main.js');
const src = fs.readFileSync(file, 'utf8') + `
module.exports = {
  validateIdentityName, validateProviderName, isCompanyIdentity, listIdentities, writeCompanySettings,
  readCompanySettings, openSignInUrl, removeIdentity, companyDirPath, tunnelSource, ROOT_STATE_BASE,
  setRunning: (fn) => { isIdentityAlreadyRunning = fn; }
};`;
const m = new Module(file, null);
m.filename = file;
m.paths = Module._nodeModulePaths(__dirname);
m._compile(src, file);
const x = m.exports;

(async () => {
  // names: no leading '-' (also for providers), no leading '.'
  for (const bad of ['-x', '--help', '-P', '.hidden', '', 'a/b', 'a b', 'a'.repeat(65)]) {
    assert.throws(() => x.validateIdentityName(bad), /Invalid/, `identity ${bad}`);
    assert.throws(() => x.validateProviderName(bad), /Invalid/, `provider ${bad}`);
  }
  for (const good of ['nonprd', 'a', '_x', 'k-1.2_z', 'a'.repeat(64)]) {
    assert.strictEqual(x.validateIdentityName(good), good);
    assert.strictEqual(x.validateProviderName(good), good);
  }

  // symlinked user folder is not a company identity and is never written
  const victim = path.join(tmp, 'victim');
  fs.mkdirSync(victim);
  fs.symlinkSync(victim, x.companyDirPath('evil'));
  assert.strictEqual(x.isCompanyIdentity('evil'), false);
  assert.throws(() => x.writeCompanySettings('evil', 'https://c.example:1280', 'keycloak'));
  assert.deepStrictEqual(fs.readdirSync(victim), []);
  assert.ok(!(await x.listIdentities()).some((i) => i.name === 'evil'));
  assert.strictEqual(x.tunnelSource('evil').flag, '-i');

  // a real folder: -I points at the root-owned dir, never the user folder
  fs.mkdirSync(x.companyDirPath('nonprd'), { mode: 0o700 });
  x.writeCompanySettings('nonprd', 'https://ziti.z.selless.pro:1280', 'keycloak');
  assert.deepStrictEqual(x.readCompanySettings('nonprd'), { controllerUrl: 'https://ziti.z.selless.pro:1280', provider: 'keycloak' });
  const src2 = x.tunnelSource('nonprd');
  assert.strictEqual(src2.flag, '-I');
  assert.strictEqual(src2.target, path.join(x.ROOT_STATE_BASE, 'nonprd'));
  // a settings file replaced by a symlink is refused
  const conf = path.join(x.companyDirPath('nonprd'), 'crossian-company.conf');
  fs.rmSync(conf);
  fs.writeFileSync(path.join(victim, 'secret'), '{"controllerUrl":"https://evil.example","provider":"x"}');
  fs.symlinkSync(path.join(victim, 'secret'), conf);
  assert.throws(() => x.readCompanySettings('nonprd'), /missing/);
  assert.throws(() => x.writeCompanySettings('nonprd', 'https://c.example:1280', 'keycloak'));
  assert.strictEqual(fs.readFileSync(path.join(victim, 'secret'), 'utf8').includes('evil.example'), true);
  fs.rmSync(conf);

  // sign-in URL host check
  const reply = (url) => JSON.stringify({ Success: true, Data: { identifier: 'x', url }, Code: 0 });
  assert.ok(await x.openSignInUrl(reply('https://id.z.selless.pro/realms/r/auth?a=1'), 'id.z.selless.pro'));
  assert.strictEqual(opened.length, 1);
  await assert.rejects(x.openSignInUrl(reply('https://evil.example/auth'), 'id.z.selless.pro'), /unexpected host/);
  await assert.rejects(x.openSignInUrl(reply('https://id.z.selless.pro.evil.example/'), 'id.z.selless.pro'), /unexpected host/);
  await assert.rejects(x.openSignInUrl(reply('https://id.z.selless.pro/a'), null), /unexpected host/);
  assert.strictEqual(opened.length, 1, 'no browser open on mismatch');
  assert.strictEqual(await x.openSignInUrl(JSON.stringify({ Success: false, Error: 'invalid provider' }), 'id.z.selless.pro'), null);

  // remove while running: refused, nothing elevated, nothing deleted
  x.setRunning(async () => true);
  await assert.rejects(x.removeIdentity('nonprd'), /Disconnect it before removing/);
  assert.strictEqual(elevated.length, 0);
  assert.ok(fs.existsSync(x.companyDirPath('nonprd')));
  // not running: one elevated command that only touches the root dir, then the user folder goes
  x.setRunning(async () => false);
  await x.removeIdentity('nonprd');
  assert.strictEqual(elevated.length, 1);
  assert.ok(elevated[0].includes(`rm -rf -- '${path.join(x.ROOT_STATE_BASE, 'nonprd')}'`));
  assert.ok(!fs.existsSync(x.companyDirPath('nonprd')));

  fs.rmSync(tmp, { recursive: true, force: true });
  console.log('all company-flow tests passed');
})().catch((e) => {
  console.error(e);
  process.exit(1);
});
