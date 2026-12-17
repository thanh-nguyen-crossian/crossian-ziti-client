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

console.log('all company-signin tests passed');
