// Run with: node elevate.test.js
// Runs osascript WITHOUT administrator privileges ("do shell script" only),
// so no password dialog can open and nothing is elevated.
const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const el = require('./elevate');

function shQuote(value) {
  return `'${String(value).replace(/'/g, `'\\''`)}'`;
}

function run(cmd) {
  return new Promise((resolve) => {
    el.runOsascript(el.buildAppleScript(cmd, { admin: false }), (error, stdout, stderr) => resolve({ error, stdout, stderr }));
  });
}

// Pure string checks (any platform).
assert.strictEqual(el.escapeAppleScript('a"b\\c'), 'a\\"b\\\\c');
assert.strictEqual(el.escapeAppleScript('$(x) `y` \n é'), '$(x) `y` \n é');
assert.strictEqual(
  el.buildAppleScript('echo "x"'),
  'do shell script "echo \\"x\\"" with administrator privileges with prompt "Crossian Zero Trust Client needs your password to start or stop the Ziti tunnel and update DNS settings." without altering line endings'
);
assert.strictEqual(el.buildAppleScript('true', { admin: false }), 'do shell script "true" without altering line endings');
assert.deepStrictEqual(el.parseOsascriptError('x.scpt:1: execution error: boom\n (2)\n'), { message: 'boom\n', code: 2 });
assert.deepStrictEqual(el.parseOsascriptError('execution error: User canceled. (-128)\n'), { message: 'User canceled.', code: -128 });
assert.strictEqual(el.parseOsascriptError('something else'), null);

if (process.platform !== 'darwin') {
  console.log('elevate: osascript tests skipped (not macOS)');
  process.exit(0);
}

const payloads = [
  'plain',
  'double "quotes" and \'single\' quotes',
  'back\\slash \\\\ two \\n not-a-newline \\" \\$',
  '$(echo pwned) `echo pwned` $HOME ${HOME} $! $?',
  'line1\nline2\n\nline4',
  'tab\tand\rcarriage',
  'unicode: é ñ 漢字 Ελλάδα 😀  ',
  '"; do shell script "echo pwned" --',
  ' leading and trailing spaces '
];

(async () => {
  // Payload round trip: the shell prints exactly what was put in.
  for (const p of payloads) {
    const r = await run(`printf %s ${shQuote(p)}`);
    assert.strictEqual(r.error, null, `error for ${JSON.stringify(p)}: ${r.error && r.error.message}`);
    assert.strictEqual(r.stdout, p, `round trip of ${JSON.stringify(p)}`);
  }
  // The raw command text itself (double quotes, backslashes, $ expansion) is
  // handed to the shell unchanged: the shell, not AppleScript, expands.
  let r = await run('X=ab; printf %s "$X \\"q\\" \\\\ $(echo sub)"');
  assert.strictEqual(r.stdout, 'ab "q" \\ sub');

  // Failure: stderr text and exit code are preserved, stdout dropped.
  r = await run('echo out; echo boom >&2; exit 2');
  assert.ok(r.error);
  assert.strictEqual(r.error.code, 2);
  assert.strictEqual(r.stderr, 'boom\n');
  assert.strictEqual(r.error.message, 'boom\n');
  r = await run('exit 3');
  assert.ok(r.error);
  assert.strictEqual(r.error.code, 3);

  // User cancel (AppleScript error -128) maps to sudo-prompt's message.
  r = await new Promise((resolve) => {
    el.runOsascript('error "User canceled." number -128', (error, stdout, stderr) => resolve({ error, stdout, stderr }));
  });
  assert.ok(r.error);
  assert.strictEqual(r.error.message, 'User did not grant permission.');
  assert.strictEqual(r.stderr, '');

  // Background child with stdout/stderr redirected returns at once.
  let t = Date.now();
  r = await run('sleep 30 >/dev/null 2>&1 &');
  assert.strictEqual(r.error, null);
  assert.ok(Date.now() - t < 5000, `redirected background took ${Date.now() - t}ms`);
  spawnKill('sleep 30');

  // Same shape as the connect command (fds 3/4 claimed, child redirected to
  // fd 4, fds closed for it, pid written through fd 3, fds closed after).
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'czt-elevate-'));
  const log = path.join(dir, 'log');
  const pidFile = path.join(dir, 'pid');
  fs.writeFileSync(log, '');
  const cmd = `exec 4>> ${shQuote(log)}; set -C; exec 3> ${shQuote(pidFile)}; ` +
    `/bin/sh -c 'echo started; echo started-err >&2; exec sleep 31' 1>&4 2>&4 3>&- 4>&- & echo $! >&3; exec 3>&-; exec 4>&-`;
  t = Date.now();
  r = await run(cmd);
  assert.strictEqual(r.error, null, r.error && r.error.message);
  assert.ok(Date.now() - t < 5000, `connect-shaped command took ${Date.now() - t}ms`);
  const pid = Number(fs.readFileSync(pidFile, 'utf8').trim());
  assert.ok(pid > 1);
  process.kill(pid, 0);
  await new Promise((res) => setTimeout(res, 300));
  const logged = fs.readFileSync(log, 'utf8');
  assert.ok(logged.includes('started') && logged.includes('started-err'), logged);
  process.kill(pid, 'SIGTERM');
  fs.rmSync(dir, { recursive: true, force: true });

  console.log('all elevate tests passed');
})().catch((e) => {
  console.error(e);
  process.exit(1);
});

function spawnKill(pattern) {
  require('child_process').spawnSync('/usr/bin/pkill', ['-f', pattern]);
}
