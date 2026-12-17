const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('ztClient', {
  checkBinary: () => ipcRenderer.invoke('check-binary'),
  listIdentities: () => ipcRenderer.invoke('list-identities'),
  pickJwtFile: () => ipcRenderer.invoke('pick-jwt-file'),
  enrollIdentity: (args) => ipcRenderer.invoke('enroll-identity', args),
  enrollIdentityUrl: (args) => ipcRenderer.invoke('enroll-identity-url', args),
  connectIdentity: (name) => ipcRenderer.invoke('connect-identity', name),
  disconnectIdentity: (name) => ipcRenderer.invoke('disconnect-identity', name),
  extJwtLogin: (name) => ipcRenderer.invoke('ext-jwt-login', name),
  removeIdentity: (name) => ipcRenderer.invoke('remove-identity', name),
  readLogs: (name) => ipcRenderer.invoke('read-logs', name)
});
