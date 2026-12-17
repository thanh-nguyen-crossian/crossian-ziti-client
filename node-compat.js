const util = require('util');

// sudo-prompt 9.2.1 calls util.isObject and util.isFunction, which were
// removed in Node 23. Electron 45 ships Node 24, so without these two
// functions every sudo.exec call throws "Node.util.isObject is not a
// function". Define them only when missing, before sudo-prompt is required.
if (typeof util.isObject !== 'function') {
  util.isObject = (v) => v !== null && typeof v === 'object';
}
if (typeof util.isFunction !== 'function') {
  util.isFunction = (v) => typeof v === 'function';
}
