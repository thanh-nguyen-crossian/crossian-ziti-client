// Run with: node dns-resolver.test.js
// No root, no /etc writes, no elevation: the generated command is executed
// only against a temp directory, with the root-only steps swapped out.
const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');
const dns = require('./dns-resolver');

function shQuote(value) {
  const str = String(value);
  if (/["$`\\\n]/.test(str)) {
    throw new Error('disallowed character');
  }
  return `'${str.replace(/'/g, `'\\''`)}'`;
}

// names
assert.strictEqual(dns.resolverNameFor('Rancher.Dev.Selless.Tech'), 'rancher.dev.selless.tech');
assert.strictEqual(dns.resolverNameFor('*.Dev.Example.com'), 'dev.example.com');
for (const bad of ['*.com', '*.amazonaws.com', '*.example.com', '1.2', '1.2.3.4', '123.456']) {
  assert.strictEqual(dns.resolverNameFor(bad), null, `should reject ${bad}`);
}
assert.strictEqual(dns.resolverNameFor('123.com'), '123.com');
assert.strictEqual(dns.resolverNameFor('E9404C08BE6B4B2A890333A274D0CC7C.gr7.ap-southeast-1.eks.amazonaws.com'), 'e9404c08be6b4b2a890333a274d0cc7c.gr7.ap-southeast-1.eks.amazonaws.com');
for (const bad of ['localhost', '10.0.0.1', '../etc/passwd', 'a/b.com', 'a..b.com', '-a.com', 'a-.com', 'a.com.', '', 'a b.com', 'a.com\nb', '*.*.com', 'foo.*.com', '*example.com', 'a;rm.com', 'a$b.com', `${'a'.repeat(64)}.com`, `${'a.'.repeat(127)}com`, null, 5]) {
  assert.strictEqual(dns.resolverNameFor(bad), null, `should reject ${JSON.stringify(bad)}`);
}
assert.strictEqual(dns.resolverNameFor(`${'a'.repeat(63)}.com`), `${'a'.repeat(63)}.com`);

// nameserver
assert.strictEqual(dns.validateNameserver('100.64.0.2'), '100.64.0.2');
assert.strictEqual(dns.validateNameserver('100.127.255.254'), '100.127.255.254');
for (const bad of ['100.63.0.2', '100.128.0.1', '8.8.8.8', '100.64.0.256', '100.64.0.02', '100.64.0', '100.64.0.2 ', '::1', null, undefined, 5]) {
  assert.strictEqual(dns.validateNameserver(bad), null, `should reject ${JSON.stringify(bad)}`);
}

// extraction
const data = {
  IpInfo: { Ip: '100.64.0.1', DNS: '100.64.0.2' },
  Identities: [
    { Name: 'a', Active: true, Services: [
      { IsAccessible: true, Addresses: [{ HostName: 'rancher.dev.selless.tech' }, { HostName: '*.dev.example.com' }, { IP: '10.0.0.5' }, { HostName: 'bad/../x.com' }] },
      { IsAccessible: false, Addresses: [{ HostName: 'hidden.example.org' }] }
    ] },
    { Name: 'b', Active: false, Services: [{ IsAccessible: true, Addresses: [{ HostName: 'inactive.example.org' }] }] }
  ]
};
const ex = dns.extractNames(data);
assert.deepStrictEqual(ex.names, ['dev.example.com', 'rancher.dev.selless.tech']);
assert.deepStrictEqual(ex.dropped, ['bad/../x.com']);
assert.throws(() => dns.parseTunnelStatus('{"Success":false}'));
assert.throws(() => dns.parseTunnelStatus('nope'));
assert.deepStrictEqual(dns.parseTunnelStatus('log\n{"Success":true,"Data":{"a":1}}'), { a: 1 });

// marker handling + planning against a temp dir
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'dnstest-'));
const rdir = path.join(tmp, 'resolver');
fs.mkdirSync(rdir);
fs.writeFileSync(path.join(rdir, 'ours.example.com'), dns.renderFile('100.64.0.2'));
fs.writeFileSync(path.join(rdir, 'stale.example.com'), dns.renderFile('100.64.0.2'));
fs.writeFileSync(path.join(rdir, 'int.selless.org'), 'nameserver 10.1.1.1\n');
fs.writeFileSync(path.join(rdir, 'fake.example.com'), `x\n${dns.MARKER}\nnameserver 1.1.1.1\n`);
fs.symlinkSync('/etc/hosts', path.join(rdir, 'link.example.com'));
const insp = dns.inspectResolverDir(rdir);
assert.strictEqual(insp.entries.get('ours.example.com').managed, true);
assert.strictEqual(insp.entries.get('int.selless.org').managed, false);
assert.strictEqual(insp.entries.get('fake.example.com').managed, false);
assert.strictEqual(insp.entries.get('link.example.com').symlink, true);
const desired = new Map([
  ['ours.example.com', '100.64.0.2'],
  ['new.example.com', '100.64.0.2'],
  ['int.selless.org', '100.64.0.2'],
  ['link.example.com', '100.64.0.2']
]);
const plan = dns.planChanges(desired, insp);
assert.deepStrictEqual(plan.writes.map((w) => w.name), ['new.example.com']);
assert.deepStrictEqual(plan.removes, ['stale.example.com']);
assert.deepStrictEqual(plan.skipped.sort(), ['int.selless.org', 'link.example.com']);
const rewrite = dns.planChanges(new Map([['ours.example.com', '100.64.0.9']]), insp);
assert.deepStrictEqual(rewrite.writes, [{ name: 'ours.example.com', nameserver: '100.64.0.9' }]);
const none = dns.planChanges(new Map([['ours.example.com', '100.64.0.2'], ['stale.example.com', '100.64.0.2']]), insp);
assert.deepStrictEqual([none.writes.length, none.removes.length], [0, 0]);
fs.symlinkSync(rdir, path.join(tmp, 'x-link'));
assert.throws(() => dns.inspectResolverDir(path.join(tmp, 'x-link')));
assert.strictEqual(dns.inspectResolverDir(path.join(tmp, 'missing')).exists, false);

// command generation and injection resistance
assert.throws(() => dns.buildCommand({ writes: [{ name: "a.com';rm -rf /;'", nameserver: '100.64.0.2' }], removes: [] }, shQuote));
assert.throws(() => dns.buildCommand({ writes: [{ name: 'a.com', nameserver: '8.8.8.8' }], removes: [] }, shQuote));
assert.throws(() => dns.buildCommand({ writes: [], removes: ['../x'] }, shQuote));
const cmd = dns.buildCommand({ writes: [{ name: 'new.example.com', nameserver: '100.64.0.2' }, { name: 'ours.example.com', nameserver: '100.64.0.9' }], removes: ['stale.example.com'] }, shQuote);
assert.ok(!/\n/.test(cmd));
assert.strictEqual((cmd.match(/zt_w '/g) || []).length, 2);
assert.strictEqual(spawnSync('/bin/sh', ['-n', '-c', cmd]).status, 0, 'command must parse');

// execute the command against the temp dir (root-only steps swapped out:
// owner check compares to the current uid, chown is a no-op)
function runLocal(command, dir) {
  const local = command
    .split(shQuote(dns.RESOLVER_DIR)).join(shQuote(dir))
    .split('= 0 ]').join('= "$(id -u)" ]')
    .split('chown root:wheel "$D/$1" && ').join('')
    .split('chown root:wheel "$D"').join('true');
  return spawnSync('/bin/sh', ['-c', local], { encoding: 'utf8' });
}
fs.unlinkSync(path.join(rdir, 'link.example.com'));
let r = runLocal(cmd, rdir);
assert.strictEqual(r.status, 0, r.stderr);
assert.strictEqual(fs.readFileSync(path.join(rdir, 'new.example.com'), 'utf8'), `${dns.MARKER}\nnameserver 100.64.0.2\n`);
assert.strictEqual(fs.readFileSync(path.join(rdir, 'ours.example.com'), 'utf8'), `${dns.MARKER}\nnameserver 100.64.0.9\n`);
assert.strictEqual(fs.statSync(path.join(rdir, 'new.example.com')).mode & 0o777, 0o644);
assert.ok(!fs.existsSync(path.join(rdir, 'stale.example.com')));
assert.strictEqual(fs.readFileSync(path.join(rdir, 'int.selless.org'), 'utf8'), 'nameserver 10.1.1.1\n');
// a non-managed file appearing between inspection and execution is left alone, for write and remove
r = runLocal(dns.buildCommand({ writes: [{ name: 'int.selless.org', nameserver: '100.64.0.2' }], removes: ['fake.example.com'] }, shQuote), rdir);
assert.strictEqual(r.status, 2, 'a root-side skip must exit non-zero');
assert.strictEqual(fs.readFileSync(path.join(rdir, 'int.selless.org'), 'utf8'), 'nameserver 10.1.1.1\n');
assert.ok(fs.existsSync(path.join(rdir, 'fake.example.com')));
// symlink target refused, nothing touched
fs.symlinkSync('/etc/hosts', path.join(rdir, 'sl.example.com'));
r = runLocal(dns.buildCommand({ writes: [{ name: 'sl.example.com', nameserver: '100.64.0.2' }, { name: 'late.example.com', nameserver: '100.64.0.2' }], removes: [] }, shQuote), rdir);
assert.notStrictEqual(r.status, 0);
assert.ok(!fs.existsSync(path.join(rdir, 'late.example.com')));
// symlinked resolver dir refused
fs.symlinkSync(rdir, path.join(tmp, 'rlink'));
r = runLocal(dns.buildCommand({ writes: [{ name: 'q.example.com', nameserver: '100.64.0.2' }], removes: [] }, shQuote), path.join(tmp, 'rlink'));
assert.notStrictEqual(r.status, 0);
// missing dir is created
r = runLocal(dns.buildCommand({ writes: [{ name: 'q.example.com', nameserver: '100.64.0.2' }], removes: [] }, shQuote), path.join(tmp, 'fresh'));
assert.strictEqual(r.status, 0, r.stderr);
assert.ok(fs.existsSync(path.join(tmp, 'fresh', 'q.example.com')));

// case-variant and unreadable entries (synthetic, independent of the filesystem)
const synth = {
  exists: true,
  entries: new Map([
    ['abc.example.com', { realName: 'ABC.example.com', symlink: false, managed: false, content: '' }],
    ['upper.example.com', { realName: 'Upper.example.com', symlink: false, managed: true, content: dns.renderFile('100.64.0.2') }]
  ])
};
const sp = dns.planChanges(new Map([['abc.example.com', '100.64.0.2'], ['upper.example.com', '100.64.0.2']]), synth);
assert.deepStrictEqual([sp.writes.length, sp.removes.length], [0, 0]);
assert.deepStrictEqual(sp.skipped.sort(), ['abc.example.com', 'upper.example.com']);
assert.deepStrictEqual(dns.planChanges(new Map(), synth).removes, []);
const cdir = path.join(tmp, 'case');
fs.mkdirSync(cdir);
fs.writeFileSync(path.join(cdir, 'Mixed.Example.com'), 'nameserver 1.1.1.1\n');
fs.writeFileSync(path.join(cdir, 'noread.example.com'), dns.renderFile('100.64.0.2'));
fs.chmodSync(path.join(cdir, 'noread.example.com'), 0o000);
const cinsp = dns.inspectResolverDir(cdir);
assert.strictEqual(cinsp.entries.get('mixed.example.com').managed, false);
assert.strictEqual(cinsp.entries.get('noread.example.com').managed, process.getuid() === 0);
if (cinsp.entries.get('mixed.example.com').realName === 'Mixed.Example.com') {
  const cp = dns.planChanges(new Map([['mixed.example.com', '100.64.0.2']]), cinsp);
  assert.deepStrictEqual([cp.writes.length, cp.skipped], [0, ['mixed.example.com']]);
}
fs.chmodSync(path.join(cdir, 'noread.example.com'), 0o644);

// manager, against a temp dir, a fake tunnel binary and a mock elevate
function fakeBin(file, dnsIp, hosts) {
  const data = { IpInfo: { DNS: dnsIp }, Identities: [{ Active: true, Services: [{ IsAccessible: true, Addresses: hosts.map((h) => ({ HostName: h })) }] }] };
  fs.writeFileSync(file, `#!/bin/sh\ncat <<'EOF'\n${JSON.stringify({ Success: true, Data: data })}\nEOF\n`, { mode: 0o755 });
}
const wait = (ms) => new Promise((r) => setTimeout(r, ms));
async function managerTests() {
  const mdir = path.join(tmp, 'mgr');
  fs.mkdirSync(mdir);
  const bin = path.join(tmp, 'fake-tunnel');
  fakeBin(bin, '100.64.0.2', ['Case.Example.com', 'new.example.com']);
  fs.writeFileSync(path.join(mdir, 'Case.Example.com'), 'nameserver 1.1.1.1\n');
  const caseInsensitive = fs.existsSync(path.join(mdir, 'case.example.com'));
  const running = [{ name: 'a', running: true, status: 'ok' }];
  let calls = 0;
  let outcome = 'fail';
  let delay = 0;
  const logs = [];
  const mgr = dns.createManager({
    getBin: () => bin,
    quote: shQuote,
    resolverDir: mdir,
    log: (m) => logs.push(m),
    elevate: async () => {
      calls += 1;
      await wait(delay);
      if (outcome === 'fail') {
        throw new Error('simulated root-side skip (exit 2)');
      }
    }
  });
  // same plan that cannot converge: prompts once, never again from polling
  await mgr.sync(running, false);
  await mgr.sync(running, false);
  await mgr.sync(running, false);
  assert.strictEqual(calls, 1, 'same plan must not prompt twice');
  assert.ok(mgr.summary().includes('[DNS] error'));
  // an explicit action retries it
  await mgr.sync(running, true);
  assert.strictEqual(calls, 2);
  // case-variant file is skipped, never planned as a write (only on a case-insensitive fs)
  if (caseInsensitive) {
    fs.writeFileSync(path.join(mdir, 'new.example.com'), dns.renderFile('100.64.0.2'));
    calls = 0;
    await mgr.sync(running, false);
    await mgr.sync(running, false);
    assert.strictEqual(calls, 0, 'case-variant skip must not prompt');
    assert.ok(mgr.summary().includes('skipped, not managed'));
    assert.ok(logs.some((l) => l.includes('case.example.com skipped')));
  }
  // error-status identity: nothing is applied or removed
  calls = 0;
  await mgr.sync([{ name: 'a', running: false, status: 'error' }], true);
  assert.strictEqual(calls, 0);
  // forced call is queued behind an in-flight one; a background call is dropped
  fs.rmSync(path.join(mdir, 'new.example.com'), { force: true });
  outcome = 'ok';
  await mgr.sync(running, true);
  delay = 60;
  calls = 0;
  const first = mgr.sync(running, false);
  const forced = mgr.sync(running, true);
  const dropped = mgr.sync(running, false);
  await Promise.all([first, forced, dropped]);
  assert.strictEqual(calls, 2, 'forced sync must run after the in-flight one; background one dropped');
}

managerTests().then(() => {
  fs.rmSync(tmp, { recursive: true, force: true });
  console.log('all dns-resolver tests passed');
}).catch((e) => {
  console.error(e);
  process.exit(1);
});
