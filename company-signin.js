const path = require('path');

// Pure helpers for the "Company network" sign-in (token enrollment through the
// tunnel's own IPC socket, then ext-jwt-login). No process, file or network
// access here so they can be tested without a tunnel (company-signin.test.js).

// Parses the JSON reply that `ziti-edge-tunnel add|ext-jwt-login` prints on
// stdout: {"Success","Error","Data":{...},"Code"}. The reply is printed even
// when the command fails, so callers pass stdout regardless of the exit code.
// Returns null when stdout holds no JSON object.
function parseReply(stdout) {
  const text = String(stdout || '');
  const start = text.indexOf('{');
  if (start < 0) {
    return null;
  }
  try {
    const parsed = JSON.parse(text.slice(start));
    return parsed && typeof parsed === 'object' ? parsed : null;
  } catch (e) {
    return null;
  }
}

// The error text of a failed reply, or null.
function replyError(stdout) {
  const reply = parseReply(stdout);
  if (reply && reply.Success === false && typeof reply.Error === 'string' && reply.Error) {
    return reply.Error;
  }
  return null;
}

// Finds this identity in one tunnel's status Data. The tunnel knows an
// identity by the path of its file inside the identity dir (resolved, so it
// can differ from the path we passed in), so match on the file name only:
// `<name>.json`.
function findIdentity(data, name) {
  const identities = Array.isArray(data && data.Identities) ? data.Identities : [];
  const wanted = `${name}.json`;
  for (const identity of identities) {
    if (identity && typeof identity.Identifier === 'string' && path.basename(identity.Identifier) === wanted) {
      return identity;
    }
  }
  return null;
}

// Same rule as czt's signed_in: an identity that still needs an external
// sign-in is not signed in; otherwise it is signed in when the tunnel loaded
// it.
function isSignedIn(identity) {
  if (!identity) {
    return false;
  }
  if (identity.NeedsExtAuth === true) {
    return false;
  }
  return identity.Loaded === true;
}

// The host of the sign-in page the controller itself reports for a signer:
// `GET /edge/client/v1/external-jwt-signers` lists each signer with its
// `externalAuthUrl` (the IdP realm). Takes the parsed response body and the
// provider name (null = accept only when the controller has exactly one
// signer). Returns the https host, or null when it cannot be determined.
function signerHost(body, provider) {
  const data = Array.isArray(body && body.data) ? body.data : [];
  const candidates = provider ? data.filter((d) => d && d.name === provider) : data;
  if (candidates.length !== 1 || !candidates[0] || typeof candidates[0].externalAuthUrl !== 'string') {
    return null;
  }
  try {
    const url = new URL(candidates[0].externalAuthUrl);
    return url.protocol === 'https:' ? url.host : null;
  } catch (e) {
    return null;
  }
}

// True only when `url` is an https URL whose host (with port) is exactly `host`.
function urlHostMatches(url, host) {
  if (typeof host !== 'string' || host === '') {
    return false;
  }
  try {
    const parsed = new URL(url);
    return parsed.protocol === 'https:' && parsed.host === host;
  } catch (e) {
    return false;
  }
}

function statCommand(platform, target, quote) {
  return platform === 'linux'
    ? `stat -c '%u %a' ${quote(target)}`
    : `stat -f '%u %Lp' ${quote(target)}`;
}

const failWith = (message) => `{ echo "${message}" >&2; exit 1; }`;

// Root-side shell fragment that creates the root-owned state directory the
// tunnel of a company identity runs in (-I), and refuses to continue unless
// both `base` and `dir` are real (non-symlink) directories owned by `uid`
// with mode 700. Runs inside the elevated command, so nobody but root can
// change them between this check and the tunnel start: base lives under a
// root-owned parent and is itself 0700.
// `dollar` is '$' (macOS) or '\\$' (Linux, see connectIdentity's comment).
function buildRootDirPrep({ base, dir, owner, group, uid, platform, quote, dollar = '$' }) {
  const d = dollar;
  return `[ -L ${quote(base)} ] && ${failWith('state dir is a symlink')}; ` +
    `[ -L ${quote(dir)} ] && ${failWith('state dir is a symlink')}; ` +
    `install -d -o ${owner} -g ${group} -m 700 ${quote(base)} ${quote(dir)} || ${failWith('failed to create state dir')}; ` +
    `[ -L ${quote(base)} ] && ${failWith('state dir is a symlink')}; ` +
    `[ -L ${quote(dir)} ] && ${failWith('state dir is a symlink')}; ` +
    `BST=${d}(${statCommand(platform, base, quote)}) && DST=${d}(${statCommand(platform, dir, quote)}) || ${failWith('failed to stat state dir')}; ` +
    `[ "${d}BST" = "${uid} 700" ] && [ "${d}DST" = "${uid} 700" ] || ${failWith('state dir is not owned by root with mode 700')}; `;
}

// Root-side fragment that removes only `dir`, after the same checks.
function buildRootDirRemove({ base, dir, uid, platform, quote, dollar = '$' }) {
  const d = dollar;
  return `[ -L ${quote(base)} ] && ${failWith('state dir is a symlink')}; ` +
    `[ -L ${quote(dir)} ] && ${failWith('state dir is a symlink')}; ` +
    `if [ -e ${quote(dir)} ]; then ` +
    `BST=${d}(${statCommand(platform, base, quote)}) && DST=${d}(${statCommand(platform, dir, quote)}) || ${failWith('failed to stat state dir')}; ` +
    `[ "${d}BST" = "${uid} 700" ] && [ "${d}DST" = "${uid} 700" ] || ${failWith('state dir is not owned by root with mode 700')}; ` +
    `rm -rf -- ${quote(dir)} || ${failWith('failed to remove state dir')}; fi`;
}

module.exports = {
  signerHost,
  urlHostMatches,
  buildRootDirPrep,
  buildRootDirRemove,
  parseReply,
  replyError,
  findIdentity,
  isSignedIn
};
