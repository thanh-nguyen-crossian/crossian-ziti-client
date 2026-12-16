const tabIdentities = document.getElementById('tab-identities');
const tabEnroll = document.getElementById('tab-enroll');
const tabLogs = document.getElementById('tab-logs');
const viewIdentities = document.getElementById('view-identities');
const viewEnroll = document.getElementById('view-enroll');
const viewLogs = document.getElementById('view-logs');

const tabs = [
  { btn: tabIdentities, view: viewIdentities },
  { btn: tabEnroll, view: viewEnroll },
  { btn: tabLogs, view: viewLogs }
];

function showTab(target) {
  for (const t of tabs) {
    const active = t.view === target;
    t.btn.classList.toggle('active', active);
    t.view.classList.toggle('hidden', !active);
  }
  if (target === viewLogs) {
    refreshLogsIdentitySelect();
  }
}

tabIdentities.addEventListener('click', () => showTab(viewIdentities));
tabEnroll.addEventListener('click', () => showTab(viewEnroll));
tabLogs.addEventListener('click', () => showTab(viewLogs));

const identityListEl = document.getElementById('identity-list');
const noIdentitiesEl = document.getElementById('no-identities');

async function refreshIdentities() {
  const identities = await window.ztClient.listIdentities();
  identityListEl.innerHTML = '';
  noIdentitiesEl.classList.toggle('hidden', identities.length > 0);
  // ziti-edge-tunnel (v1.22.1) gives each tunnel instance beyond the first
  // a pid-suffixed IPC socket, and ext-jwt-login has no known way to target
  // a specific instance's socket, so it may hit the wrong tunnel when more
  // than one identity is connected at once. Disable Ext JWT Login in that
  // situation rather than risk a wrong-target login.
  const connectedCount = identities.filter((i) => i.running).length;
  const multipleConnected = connectedCount > 1;

  for (const identity of identities) {
    const card = document.createElement('div');
    card.className = 'identity-card';

    const info = document.createElement('div');
    info.className = 'identity-info';
    const nameEl = document.createElement('div');
    nameEl.className = 'identity-name';
    nameEl.textContent = identity.displayName;
    const statusEl = document.createElement('div');
    statusEl.className = 'identity-status ' + (identity.running ? 'status-connected' : 'status-disconnected');
    statusEl.textContent = identity.running ? 'Connected' : 'Disconnected';
    info.appendChild(nameEl);
    info.appendChild(statusEl);

    const actions = document.createElement('div');
    actions.className = 'identity-actions';

    const toggleBtn = document.createElement('button');
    toggleBtn.textContent = identity.running ? 'Disconnect' : 'Connect';
    toggleBtn.addEventListener('click', async () => {
      toggleBtn.disabled = true;
      const result = identity.running
        ? await window.ztClient.disconnectIdentity(identity.name)
        : await window.ztClient.connectIdentity(identity.name);
      if (!result.ok) {
        alert('Error: ' + result.error);
      }
      toggleBtn.disabled = false;
      refreshIdentities();
    });

    const extLoginBtn = document.createElement('button');
    extLoginBtn.textContent = 'Ext JWT Login';
    extLoginBtn.disabled = !identity.running || multipleConnected;
    if (!identity.running) {
      extLoginBtn.title = 'Connect this identity first';
    } else if (multipleConnected) {
      extLoginBtn.title = 'Disabled: more than one identity is connected, and Ext JWT Login cannot be guaranteed to target this one. Disconnect other identities first.';
    } else {
      extLoginBtn.title = '';
    }
    extLoginBtn.addEventListener('click', async () => {
      extLoginBtn.disabled = true;
      const result = await window.ztClient.extJwtLogin(identity.name);
      if (!result.ok) {
        alert('Error: ' + result.error);
      }
      extLoginBtn.disabled = false;
    });

    const removeBtn = document.createElement('button');
    removeBtn.textContent = 'Remove';
    removeBtn.addEventListener('click', async () => {
      if (!confirm(`Remove identity "${identity.displayName}"? This deletes its local identity.json.`)) {
        return;
      }
      const result = await window.ztClient.removeIdentity(identity.name);
      if (!result.ok) {
        alert('Error: ' + result.error);
      }
      refreshIdentities();
    });

    actions.appendChild(toggleBtn);
    actions.appendChild(extLoginBtn);
    actions.appendChild(removeBtn);

    card.appendChild(info);
    card.appendChild(actions);
    identityListEl.appendChild(card);
  }
}

const enrollNameEl = document.getElementById('enroll-name');
const enrollJwtPathEl = document.getElementById('enroll-jwt-path');
const enrollJwtTextEl = document.getElementById('enroll-jwt-text');
const enrollPickFileBtn = document.getElementById('enroll-pick-file');
const enrollSubmitBtn = document.getElementById('enroll-submit');
const enrollStatusEl = document.getElementById('enroll-status');

let pickedJwtPath = null;

enrollPickFileBtn.addEventListener('click', async () => {
  const filePath = await window.ztClient.pickJwtFile();
  if (filePath) {
    pickedJwtPath = filePath;
    enrollJwtPathEl.value = filePath;
  }
});

enrollSubmitBtn.addEventListener('click', async () => {
  const name = enrollNameEl.value.trim();
  const jwtText = enrollJwtTextEl.value.trim();
  if (!name) {
    enrollStatusEl.textContent = 'Please enter an identity name.';
    return;
  }
  if (!pickedJwtPath && !jwtText) {
    enrollStatusEl.textContent = 'Please choose a .jwt file or paste a token.';
    return;
  }
  enrollSubmitBtn.disabled = true;
  enrollStatusEl.textContent = 'Enrolling...';
  const result = await window.ztClient.enrollIdentity({ name, jwtPath: pickedJwtPath, jwtText });
  enrollSubmitBtn.disabled = false;
  if (result.ok) {
    enrollStatusEl.textContent = 'Enrolled successfully.';
    enrollNameEl.value = '';
    enrollJwtTextEl.value = '';
    enrollJwtPathEl.value = '';
    pickedJwtPath = null;
    refreshIdentities();
  } else {
    enrollStatusEl.textContent = 'Error: ' + result.error;
  }
});

const logsIdentityEl = document.getElementById('logs-identity');
const logsOutputEl = document.getElementById('logs-output');
let logsPollTimer = null;

async function refreshLogsIdentitySelect() {
  const identities = await window.ztClient.listIdentities();
  const previous = logsIdentityEl.value;
  logsIdentityEl.innerHTML = '';
  for (const identity of identities) {
    const option = document.createElement('option');
    option.value = identity.name;
    option.textContent = identity.displayName;
    logsIdentityEl.appendChild(option);
  }
  if (previous) {
    logsIdentityEl.value = previous;
  }
  refreshLogs();
}

async function refreshLogs() {
  if (!logsIdentityEl.value) {
    logsOutputEl.textContent = '';
    return;
  }
  const text = await window.ztClient.readLogs(logsIdentityEl.value);
  logsOutputEl.textContent = text;
  logsOutputEl.scrollTop = logsOutputEl.scrollHeight;
}

logsIdentityEl.addEventListener('change', refreshLogs);

function startLogsPolling() {
  if (logsPollTimer) {
    clearInterval(logsPollTimer);
  }
  logsPollTimer = setInterval(() => {
    if (!viewLogs.classList.contains('hidden')) {
      refreshLogs();
    }
  }, 2000);
}

const binaryWarningEl = document.getElementById('binary-warning');
const binaryWarningMessageEl = document.getElementById('binary-warning-message');
const binaryWarningStepsEl = document.getElementById('binary-warning-steps');

async function checkBinary() {
  const result = await window.ztClient.checkBinary();
  if (!result.available) {
    binaryWarningEl.classList.remove('hidden');
    binaryWarningMessageEl.textContent = result.instructions.message;
    binaryWarningStepsEl.innerHTML = '';
    for (const step of result.instructions.steps) {
      const li = document.createElement('li');
      li.textContent = step;
      binaryWarningStepsEl.appendChild(li);
    }
  } else {
    binaryWarningEl.classList.add('hidden');
  }
}

checkBinary();
refreshIdentities();
startLogsPolling();
setInterval(() => {
  if (!viewIdentities.classList.contains('hidden')) {
    refreshIdentities();
  }
}, 5000);
