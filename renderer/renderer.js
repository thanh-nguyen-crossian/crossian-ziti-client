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
const identitiesErrorEl = document.getElementById('identities-error');

async function refreshIdentities() {
  let identities;
  try {
    identities = await window.ztClient.listIdentities();
  } catch (e) {
    identitiesErrorEl.textContent = 'Could not load identities: ' + e.message;
    identitiesErrorEl.classList.remove('hidden');
    // The previous identity list (from before this failure) must not stay
    // visible with stale Connect/Disconnect buttons a user could still
    // click: the app no longer has confidence in that status information.
    identityListEl.innerHTML = '';
    noIdentitiesEl.classList.add('hidden');
    return;
  }
  identitiesErrorEl.classList.add('hidden');
  identityListEl.innerHTML = '';
  noIdentitiesEl.classList.toggle('hidden', identities.length > 0);

  for (const identity of identities) {
    const card = document.createElement('div');
    card.className = 'identity-card';

    const info = document.createElement('div');
    info.className = 'identity-info';
    const nameEl = document.createElement('div');
    nameEl.className = 'identity-name';
    nameEl.textContent = identity.displayName;
    const statusEl = document.createElement('div');
    const statusClass = identity.status === 'error'
      ? 'status-error'
      : (identity.running ? 'status-connected' : 'status-disconnected');
    statusEl.className = 'identity-status ' + statusClass;
    statusEl.textContent = identity.status === 'error' ? 'Unknown (error)' : (identity.running ? 'Connected' : 'Disconnected');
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
    extLoginBtn.disabled = !identity.running;
    extLoginBtn.title = identity.running ? '' : 'Connect this identity first';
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

const enrollModeJwtBtn = document.getElementById('enroll-mode-jwt');
const enrollModeUrlBtn = document.getElementById('enroll-mode-url');
const enrollModeJwtView = document.getElementById('enroll-mode-jwt-view');
const enrollModeUrlView = document.getElementById('enroll-mode-url-view');

function showEnrollMode(target) {
  const jwtActive = target === enrollModeJwtView;
  enrollModeJwtBtn.classList.toggle('active', jwtActive);
  enrollModeUrlBtn.classList.toggle('active', !jwtActive);
  enrollModeJwtView.classList.toggle('hidden', !jwtActive);
  enrollModeUrlView.classList.toggle('hidden', jwtActive);
}

enrollModeJwtBtn.addEventListener('click', () => showEnrollMode(enrollModeJwtView));
enrollModeUrlBtn.addEventListener('click', () => showEnrollMode(enrollModeUrlView));

const enrollUrlNameEl = document.getElementById('enroll-url-name');
const enrollUrlControllerEl = document.getElementById('enroll-url-controller');
const enrollUrlProviderEl = document.getElementById('enroll-url-provider');
const enrollUrlSubmitBtn = document.getElementById('enroll-url-submit');
const enrollUrlStatusEl = document.getElementById('enroll-url-status');

enrollUrlSubmitBtn.addEventListener('click', async () => {
  const name = enrollUrlNameEl.value.trim();
  const controllerUrl = enrollUrlControllerEl.value.trim();
  const providerName = enrollUrlProviderEl.value.trim();
  if (!name) {
    enrollUrlStatusEl.textContent = 'Please enter an identity name.';
    return;
  }
  if (!controllerUrl) {
    enrollUrlStatusEl.textContent = 'Please enter a controller URL.';
    return;
  }
  enrollUrlSubmitBtn.disabled = true;
  enrollUrlStatusEl.textContent = 'Complete sign-in in the browser that opens...';
  const result = await window.ztClient.enrollIdentityUrl({
    name,
    controllerUrl,
    providerName: providerName || null
  });
  enrollUrlSubmitBtn.disabled = false;
  if (result.ok) {
    enrollUrlStatusEl.textContent = 'Enrolled successfully.';
    enrollUrlNameEl.value = '';
    enrollUrlControllerEl.value = '';
    enrollUrlProviderEl.value = '';
    refreshIdentities();
  } else {
    enrollUrlStatusEl.textContent = 'Error: ' + result.error;
  }
});

const logsIdentityEl = document.getElementById('logs-identity');
const logsOutputEl = document.getElementById('logs-output');
let logsPollTimer = null;

async function refreshLogsIdentitySelect() {
  let identities;
  try {
    identities = await window.ztClient.listIdentities();
  } catch (e) {
    // Secondary picker, not the main identity list: log and leave it
    // alone rather than letting the rejection go unhandled.
    console.error('Could not load identities for logs select:', e.message);
    return;
  }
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
  const result = await window.ztClient.readLogs(logsIdentityEl.value);
  if (!result.ok) {
    console.error('Could not read logs:', result.error);
    logsOutputEl.textContent = `Could not load logs: ${result.error}`;
    return;
  }
  logsOutputEl.textContent = result.text;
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
