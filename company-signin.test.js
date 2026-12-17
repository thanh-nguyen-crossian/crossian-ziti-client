// Run with: node company-signin.test.js
const assert = require('assert');
const cs = require('./company-signin');

// reply parsing (pretty-printed, as v1.22.1 prints it)
const ok = '{\n  "Success": true,\n  "Data": {\n    "identifier": "/x/nonprd.json",\n    "url": "https://idp.example/auth?x=1"\n  },\n  "Code": 0\n}\n';
assert.strictEqual(cs.parseReply(ok).Data.url, 'https://idp.example/auth?x=1');
assert.strictEqual(cs.replyError(ok), null);
const bad = '{"Success":false,"Error":"invalid provider","Code":1}';
assert.strictEqual(cs.replyError(bad), 'invalid provider');
assert.strictEqual(cs.parseReply('cmd socket connect: Permission denied'), null);
assert.strictEqual(cs.parseReply('{not json'), null);
assert.strictEqual(cs.parseReply(''), null);
assert.strictEqual(cs.parseReply(null), null);
assert.strictEqual(cs.replyError('cmd socket connect: Permission denied'), null);

// identity lookup by file name, resolved path allowed
const data = {
  Identities: [
    { Identifier: '/private/var/x/other.json', Loaded: true },
    { Identifier: '/Users/u/Library/Application Support/crossian-zt-client/company/nonprd/nonprd.json', Loaded: true, NeedsExtAuth: false }
  ]
};
assert.strictEqual(cs.findIdentity(data, 'nonprd').Identifier.endsWith('/nonprd/nonprd.json'), true);
assert.strictEqual(cs.findIdentity(data, 'non'), null);
assert.strictEqual(cs.findIdentity(data, 'prd'), null);
assert.strictEqual(cs.findIdentity({ Identities: [{ Identifier: '/a/xnonprd.json' }] }, 'nonprd'), null);
assert.strictEqual(cs.findIdentity({}, 'nonprd'), null);
assert.strictEqual(cs.findIdentity(null, 'nonprd'), null);
assert.strictEqual(cs.findIdentity({ Identities: [null, {}, { Identifier: 5 }] }, 'nonprd'), null);

// signed in rule (czt signed_in)
assert.strictEqual(cs.isSignedIn({ NeedsExtAuth: true, Loaded: true }), false);
assert.strictEqual(cs.isSignedIn({ NeedsExtAuth: false, Loaded: true }), true);
assert.strictEqual(cs.isSignedIn({ Loaded: true }), true);
assert.strictEqual(cs.isSignedIn({ NeedsExtAuth: false, Loaded: false }), false);
assert.strictEqual(cs.isSignedIn({}), false);
assert.strictEqual(cs.isSignedIn(null), false);

// signer host from the controller's external-jwt-signers list
const signers = { data: [{ name: 'keycloak', externalAuthUrl: 'https://id.z.selless.pro/realms/crossian-nonprd' }] };
assert.strictEqual(cs.signerHost(signers, 'keycloak'), 'id.z.selless.pro');
assert.strictEqual(cs.signerHost(signers, null), 'id.z.selless.pro');
assert.strictEqual(cs.signerHost(signers, 'other'), null);
assert.strictEqual(cs.signerHost({ data: [signers.data[0], { name: 'b', externalAuthUrl: 'https://b.example/x' }] }, null), null);
assert.strictEqual(cs.signerHost({ data: [{ name: 'keycloak', externalAuthUrl: 'http://id.example/x' }] }, 'keycloak'), null);
assert.strictEqual(cs.signerHost({ data: [{ name: 'keycloak' }] }, 'keycloak'), null);
assert.strictEqual(cs.signerHost({}, 'keycloak'), null);
assert.strictEqual(cs.signerHost(null, 'keycloak'), null);

// URL host check: exact host only
const h = 'id.z.selless.pro';
assert.strictEqual(cs.urlHostMatches('https://id.z.selless.pro/realms/x/auth?a=1', h), true);
for (const bad of ['https://evil.example/', 'https://id.z.selless.pro.evil.example/', 'https://evil.example/id.z.selless.pro', 'https://id.z.selless.pro@evil.example/', 'https://id.z.selless.pro:8443/', 'http://id.z.selless.pro/', 'file:///etc/passwd', 'javascript:alert(1)', 'not a url', '', null]) {
  assert.strictEqual(cs.urlHostMatches(bad, h), false, `should reject ${bad}`);
}
assert.strictEqual(cs.urlHostMatches('https://id.z.selless.pro/', null), false);
assert.strictEqual(cs.urlHostMatches('https://id.z.selless.pro/', ''), false);

// root-dir fragments, run for real against a temp base with the current user
// standing in for root (the same checks, uid taken from the running user)
const { spawnSync } = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'czt-rootdir-'));
const quote = (v) => `'${String(v).replace(/'/g, `'\\''`)}'`;
const me = spawnSync('id', ['-un']).stdout.toString().trim();
const grp = spawnSync('id', ['-gn']).stdout.toString().trim();
const uid = process.getuid();
const common = { owner: me, group: grp, uid, platform: process.platform === 'linux' ? 'linux' : 'darwin', quote };
const run = (frag) => spawnSync('sh', ['-c', frag], { encoding: 'utf8' });
const modeOf = (p) => (fs.statSync(p).mode & 0o777).toString(8);

// success: creates base and dir, mode 700
let base = path.join(tmp, 'base1');
let dir = path.join(base, 'nonprd');
let r = run(cs.buildRootDirPrep({ ...common, base, dir }));
assert.strictEqual(r.status, 0, r.stderr);
assert.strictEqual(modeOf(base), '700');
assert.strictEqual(modeOf(dir), '700');
// runs again on the existing dirs
r = run(cs.buildRootDirPrep({ ...common, base, dir }));
assert.strictEqual(r.status, 0, r.stderr);
// wrong expected owner (as if the dirs were not root-owned) is refused
r = run(cs.buildRootDirPrep({ ...common, uid: 99999, base, dir }));
assert.notStrictEqual(r.status, 0);
assert.match(r.stderr, /not owned by root/);

// symlinked base: refused, and the symlink target is untouched
const victim = path.join(tmp, 'victim');
fs.mkdirSync(victim, { mode: 0o755 });
base = path.join(tmp, 'base2');
fs.symlinkSync(victim, base);
r = run(cs.buildRootDirPrep({ ...common, base, dir: path.join(base, 'nonprd') }));
assert.notStrictEqual(r.status, 0);
assert.match(r.stderr, /symlink/);
assert.deepStrictEqual(fs.readdirSync(victim), []);
assert.strictEqual(modeOf(victim), '755');

// symlinked dir inside a real base: refused
base = path.join(tmp, 'base3');
fs.mkdirSync(base, { mode: 0o700 });
fs.symlinkSync(victim, path.join(base, 'nonprd'));
r = run(cs.buildRootDirPrep({ ...common, base, dir: path.join(base, 'nonprd') }));
assert.notStrictEqual(r.status, 0);
assert.match(r.stderr, /symlink/);
assert.deepStrictEqual(fs.readdirSync(victim), []);

// remove: only the identity dir goes, and only after the checks
base = path.join(tmp, 'base1');
dir = path.join(base, 'nonprd');
fs.mkdirSync(path.join(base, 'keep'), { mode: 0o700 });
fs.writeFileSync(path.join(dir, 'nonprd.json'), '{}');
r = run(cs.buildRootDirRemove({ ...common, uid: 99999, base, dir }));
assert.notStrictEqual(r.status, 0);
assert.ok(fs.existsSync(dir), 'refused removal must keep the dir');
r = run(cs.buildRootDirRemove({ ...common, base, dir }));
assert.strictEqual(r.status, 0, r.stderr);
assert.ok(!fs.existsSync(dir));
assert.ok(fs.existsSync(path.join(base, 'keep')));
r = run(cs.buildRootDirRemove({ ...common, base, dir }));
assert.strictEqual(r.status, 0, 'removing a missing dir is a no-op');
// symlinked dir / base: refused, target kept
fs.writeFileSync(path.join(victim, 'precious'), 'x');
fs.symlinkSync(victim, dir);
r = run(cs.buildRootDirRemove({ ...common, base, dir }));
assert.notStrictEqual(r.status, 0);
r = run(cs.buildRootDirRemove({ ...common, base: path.join(tmp, 'base2'), dir: path.join(tmp, 'base2', 'nonprd') }));
assert.notStrictEqual(r.status, 0);
assert.ok(fs.existsSync(path.join(victim, 'precious')));
fs.rmSync(tmp, { recursive: true, force: true });

console.log('all company-signin tests passed');
