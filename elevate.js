const { execFile } = require('child_process');

const OSASCRIPT = '/usr/bin/osascript';
const PROMPT = 'Crossian Zero Trust Client needs your password to start or stop the Ziti tunnel and update DNS settings.';
const SUDO_OPTS = { name: 'Crossian Zero Trust Client' };
const PERMISSION_DENIED = 'User did not grant permission.';
const USER_CANCELED = -128;
const MAX_BUFFER = 134217728;

// Escapes a string for use inside an AppleScript double-quoted literal:
// only the backslash and the double quote are special there.
function escapeAppleScript(value) {
  return String(value).replace(/\\/g, '\\\\').replace(/"/g, '\\"');
}

// The one AppleScript statement run for an elevated command. admin=false
// omits the privilege/prompt clauses (used by the unit tests, which must
// never open a password dialog).
function buildAppleScript(cmd, { admin = true, prompt = PROMPT } = {}) {
  const run = `do shell script "${escapeAppleScript(cmd)}"`;
  const privileges = admin ? ` with administrator privileges with prompt "${escapeAppleScript(prompt)}"` : '';
  return `${run}${privileges} without altering line endings`;
}

// osascript reports a failed command as
//   <file>:<pos>: execution error: <stderr of the command> (<exit status>)
// A cancelled password dialog is error number -128.
function parseOsascriptError(stderr) {
  const m = /execution error: ([\s\S]*?) \((-?\d+)\)\s*$/.exec(String(stderr || ''));
  if (!m) {
    return null;
  }
  return { message: m[1], code: Number(m[2]) };
}

function runOsascript(script, cb) {
  execFile(OSASCRIPT, ['-e', script], { encoding: 'utf8', maxBuffer: MAX_BUFFER }, (error, stdout, stderr) => {
    if (!error) {
      // osascript appends one newline to the script's result.
      cb(null, String(stdout).replace(/\n$/, ''), '');
      return;
    }
    const parsed = parseOsascriptError(stderr);
    if (!parsed) {
      cb(error, String(stdout || ''), '');
      return;
    }
    if (parsed.code === USER_CANCELED) {
      cb(new Error(PERMISSION_DENIED), '', '');
      return;
    }
    const err = new Error(parsed.message);
    err.code = parsed.code;
    cb(err, '', parsed.message);
  });
}

// Runs cmd as root and calls cb(error, stdout, stderr), the same contract
// sudo-prompt's exec had. macOS: the system password dialog through
// osascript (sudo-prompt's macOS helper is an x86_64-only applet that needs
// Rosetta). Elsewhere: sudo-prompt (pkexec), unchanged.
function elevate(cmd, cb) {
  if (process.platform === 'darwin') {
    runOsascript(buildAppleScript(cmd), cb);
    return;
  }
  require('./node-compat');
  require('sudo-prompt').exec(cmd, SUDO_OPTS, cb);
}

module.exports = { elevate, escapeAppleScript, buildAppleScript, parseOsascriptError, runOsascript, PROMPT, PERMISSION_DENIED };
