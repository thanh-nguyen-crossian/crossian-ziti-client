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

module.exports = {
  parseReply,
  replyError,
  findIdentity,
  isSignedIn
};
