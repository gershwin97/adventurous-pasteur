// Browser (relying-party page) for the dual-signature design.
//
// This page never authorizes anything itself: it asks the server for
// WebAuthn options (which already carry hybrid hints/transports), shows the
// session QR code + 2-digit match code, runs the cross-device passkey
// ceremony so the phone completes it, and displays the result. The
// authorized-device approval happens in the phone app (or, when the server
// enables it, the software simulator) over the session WebSocket.
'use strict';

document.addEventListener('DOMContentLoaded', () => {
  const $ = (id) => document.getElementById(id);
  const panels = {
    auth: $('auth-panel'),
    ceremony: $('ceremony-panel'),
    recoveryCode: $('recovery-code-panel'),
    dashboard: $('dashboard-panel'),
  };
  const usernameInput = $('username');
  const ipSelect = $('ip-select');
  const consoleLogs = $('console-logs');

  // Explicit, user-facing text for every error code in the design/contract.
  const ERROR_MESSAGES = {
    NO_AUTHORIZED_DEVICE:
      'No authorized device is bound to this account, so sign-in is refused. ' +
      'A synced passkey alone is not enough — register (or recover) to bind an authorized device.',
    DEVICE_APPROVAL_REQUIRED:
      'Waiting for approval from your authorized device. Scan the QR code with the phone app and approve there.',
    DEVICE_APPROVAL_TIMEOUT:
      'Your authorized device did not approve in time. Start again and approve on the phone promptly.',
    DEVICE_REVOKED:
      'The authorized device for this account has been revoked. Recover with your recovery code to bind a new device.',
    DEVICE_SIGNATURE_INVALID:
      'The authorized-device signature was rejected by the server. Make sure you approve with the bound device and try again.',
    MATCH_CODE_MISMATCH:
      'The match code selected on the phone did not match the code shown here. Start again and select the same 2-digit code.',
    RECOVERY_CODE_INVALID:
      'That recovery code is not valid for this account. Check the code you saved at registration and try again.',
    SESSION_EXPIRED:
      'This session expired (sessions last 120 seconds). Start again.',
    ATTESTATION_INVALID:
      'The phone could not prove it is a genuine device running the genuine app, so the server rejected it.',
    PASSKEY_VERIFICATION_FAILED:
      'The passkey step failed verification on the server. Start again and complete the passkey step on your phone.',
    AUTH_REQUIRED:
      'You need to be signed in to do that. Sign in first.',
  };

  function describeError(errorCode, serverMessage) {
    const known = errorCode && ERROR_MESSAGES[errorCode];
    if (known) return `${known} (${errorCode})`;
    if (serverMessage) return errorCode ? `${serverMessage} (${errorCode})` : serverMessage;
    return errorCode ? `Request failed (${errorCode}).` : 'Request failed.';
  }

  // ---- base64url <-> bytes (WebAuthn options/results use base64url) ----
  function b64urlToBytes(value) {
    const b64 = String(value).replace(/-/g, '+').replace(/_/g, '/');
    const padded = b64 + '='.repeat((4 - (b64.length % 4)) % 4);
    const binary = atob(padded);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
    return bytes;
  }
  function bytesToB64url(buffer) {
    const bytes = new Uint8Array(buffer);
    let binary = '';
    for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
    return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  // Convert the server's JSON publicKey options into the BufferSource form
  // navigator.credentials expects. hints/transports and every other field
  // are passed through exactly as the server sent them.
  function toCredentialCreationOptions(publicKey) {
    const options = { ...publicKey };
    options.challenge = b64urlToBytes(publicKey.challenge);
    if (publicKey.user && publicKey.user.id) {
      options.user = { ...publicKey.user, id: b64urlToBytes(publicKey.user.id) };
    }
    if (Array.isArray(publicKey.excludeCredentials)) {
      options.excludeCredentials = publicKey.excludeCredentials.map((cred) => ({
        ...cred,
        id: b64urlToBytes(cred.id),
      }));
    }
    return options;
  }
  function toCredentialRequestOptions(publicKey) {
    const options = { ...publicKey };
    options.challenge = b64urlToBytes(publicKey.challenge);
    if (Array.isArray(publicKey.allowCredentials)) {
      options.allowCredentials = publicKey.allowCredentials.map((cred) => ({
        ...cred,
        id: b64urlToBytes(cred.id),
      }));
    }
    return options;
  }

  function serializeCredential(credential) {
    const response = credential.response;
    const serialized = {
      id: credential.id,
      rawId: bytesToB64url(credential.rawId),
      type: credential.type,
      authenticatorAttachment: credential.authenticatorAttachment || null,
      clientExtensionResults:
        typeof credential.getClientExtensionResults === 'function'
          ? credential.getClientExtensionResults()
          : {},
      response: {
        clientDataJSON: bytesToB64url(response.clientDataJSON),
      },
    };
    if (response.attestationObject) {
      serialized.response.attestationObject = bytesToB64url(response.attestationObject);
      serialized.response.transports =
        typeof response.getTransports === 'function' ? response.getTransports() : [];
    }
    if (response.authenticatorData) {
      serialized.response.authenticatorData = bytesToB64url(response.authenticatorData);
      serialized.response.signature = bytesToB64url(response.signature);
      serialized.response.userHandle = response.userHandle
        ? bytesToB64url(response.userHandle)
        : null;
    }
    return serialized;
  }

  // ---- HTTP helper: error JSON is always {errorCode, error} ----
  async function api(path, { method = 'GET', body } = {}) {
    const res = await fetch(path, {
      method,
      credentials: 'same-origin',
      headers: body ? { 'Content-Type': 'application/json' } : undefined,
      body: body ? JSON.stringify(body) : undefined,
    });
    let data = null;
    try { data = await res.json(); } catch (e) { /* non-JSON body */ }
    return { ok: res.ok, status: res.status, data: data || {} };
  }

  // ---- UI helpers ----
  function showPanel(name) {
    Object.entries(panels).forEach(([key, panel]) =>
      panel.classList.toggle('hidden', key !== name));
  }
  function setBox(id, text) {
    const el = $(id);
    el.textContent = text || '';
    el.classList.toggle('hidden', !text);
  }
  function logConsole(source, msg, type = 'system') {
    const line = document.createElement('div');
    line.className = `log-line ${type}`;
    const strong = document.createElement('strong');
    strong.textContent = source;
    line.append(`[${new Date().toLocaleTimeString()}] `, strong, `: ${msg}`);
    consoleLogs.appendChild(line);
    consoleLogs.scrollTop = consoleLogs.scrollHeight;
  }
  // stage state: 'pending' | 'active' | 'done' | 'error'
  function setStage(stageId, state, detail) {
    const el = $(stageId);
    const dot = el.querySelector('.status-dot');
    dot.className = 'status-dot ' +
      ({ pending: 'red', active: 'yellow', done: 'green', error: 'red' }[state] || 'red');
    if (detail) el.querySelector('.stage-detail').textContent = detail;
  }

  // ---- Ceremony state ----
  let serverConfig = null;
  let ceremony = null; // {type, username, sessionId, psk, completionToken, publicKey, matchCode, expiresAt}
  let ws = null;
  let pollTimer = null;
  let expiryTimer = null;
  let passkeyAbort = null;
  let passkeyRunning = false;
  let passkeyDone = false;
  let deviceDone = false;
  let finished = false;

  const secure = window.isSecureContext && window.crypto && window.crypto.subtle &&
    window.PublicKeyCredential;
  if (!secure) {
    $('secure-context-warning').classList.remove('hidden');
    ['btn-login', 'btn-register', 'btn-recover'].forEach((id) => { $(id).disabled = true; });
  }

  // ---- Server config (QR host choices + simulator availability) ----
  api('/api/config').then(({ ok, data }) => {
    if (!ok) return;
    serverConfig = data;
    populateIpSelect(data);
    if (data.simulatorEnabled) {
      const note = $('simulator-note');
      note.textContent =
        'Developer simulator is enabled on this server: the session token shown during a ' +
        'ceremony can be pasted into the simulator instead of using the phone app.';
      note.classList.remove('hidden');
    }
  }).catch(() => { /* config is best-effort; QR falls back to page host */ });

  function populateIpSelect(config) {
    ipSelect.innerHTML = '';
    const addresses = Array.isArray(config.ipAddresses) ? config.ipAddresses : [];
    addresses.forEach((entry) => {
      const option = document.createElement('option');
      option.value = entry.address;
      option.textContent = `${entry.address} (${entry.name})`;
      ipSelect.appendChild(option);
    });
    const localhost = document.createElement('option');
    localhost.value = '127.0.0.1';
    localhost.textContent = '127.0.0.1 (localhost)';
    ipSelect.appendChild(localhost);

    const currentHost = window.location.hostname;
    const match = [...ipSelect.options].findIndex((o) => o.value === currentHost);
    if (match >= 0) {
      ipSelect.selectedIndex = match;
    } else if ((currentHost === 'localhost' || currentHost === '127.0.0.1') && addresses.length) {
      const enIndex = addresses.findIndex((entry) => String(entry.name).startsWith('en'));
      ipSelect.selectedIndex = enIndex >= 0 ? enIndex : 0;
    }
  }

  function sessionToken() {
    const host = ipSelect.value || window.location.hostname;
    const port = (serverConfig && serverConfig.port) || window.location.port || '80';
    // Contract QR token: sessionId:psk:host:port:username:ceremonyType
    return `${ceremony.sessionId}:${ceremony.psk}:${host}:${port}:` +
      `${ceremony.username}:${ceremony.type}`;
  }

  function renderQrAndToken() {
    const token = sessionToken();
    $('session-token').textContent = token;
    $('qr-loading').style.display = 'flex';
    QRCode.toCanvas($('qr-canvas'), token, { width: 220, margin: 1 }, (err) => {
      if (err) {
        logConsole('QR', 'Could not render the QR code; use the session token instead.', 'error');
      } else {
        $('qr-loading').style.display = 'none';
      }
    });
  }
  ipSelect.addEventListener('change', () => {
    if (ceremony) {
      renderQrAndToken();
      logConsole('Config', `QR code regenerated for ${ipSelect.value}.`);
    }
  });

  // ---- Starting ceremonies ----
  async function startCeremony(type, optionsPath, body) {
    setBox('auth-error', '');
    setBox('auth-info', '');
    let result;
    try {
      result = await api(optionsPath, { method: 'POST', body });
    } catch (err) {
      setBox('auth-error', 'Could not reach the server. Is the backend running?');
      return;
    }
    if (!result.ok) {
      const message = describeError(result.data.errorCode, result.data.error);
      if (!panels.dashboard.classList.contains('hidden')) {
        setBox('dashboard-error', message);
      } else {
        setBox('auth-error', message);
      }
      return;
    }
    const data = result.data;
    ceremony = {
      type: data.ceremonyType || type,
      username: data.username || body.username,
      sessionId: data.sessionId,
      psk: data.psk,
      completionToken: data.completionToken || null,
      publicKey: data.publicKey,
      matchCode: data.matchCode || null,
      expiresAt: data.expiresAt || null,
    };
    passkeyRunning = false;
    passkeyDone = false;
    deviceDone = false;
    finished = false;

    const titles = {
      register: 'Register passkey + authorized device',
      recover: 'Recover: re-register passkey + authorized device',
      login: 'Sign in',
    };
    $('ceremony-title').textContent = titles[ceremony.type] || 'Ceremony';
    $('ceremony-subtitle').textContent = ceremony.type === 'login'
      ? 'Complete the passkey step on your phone, then scan the QR code with the phone app, ' +
        'select the match code shown here, and approve with your authorized device.'
      : 'Complete the passkey registration on your phone, then scan the QR code with the ' +
        'phone app to bind it as your one authorized device. Both halves must succeed.';
    setBox('ceremony-error', '');
    consoleLogs.innerHTML = '';
    setStage('stage-passkey', 'pending', 'Not started');
    setStage('stage-device', 'pending',
      ceremony.type === 'login' ? 'Waiting for device approval' : 'Waiting for device binding');
    setStage('stage-result', 'pending', 'Pending');
    $('match-code-box').classList.toggle('hidden', !ceremony.matchCode);
    if (ceremony.matchCode) $('match-code').textContent = ceremony.matchCode;
    $('btn-passkey-step').disabled = false;
    $('btn-passkey-step').textContent = 'Start passkey step on phone';
    showPanel('ceremony');
    renderQrAndToken();
    startExpiryCountdown();
    connectSessionSocket();
    startPolling();
    logConsole('Session', `${ceremony.type} session started for ${ceremony.username}.`);
    // Design order: phone completes the passkey step first, then scans the
    // session QR code in the app. The button remains for retry.
    runPasskeyStep();
  }

  function startExpiryCountdown() {
    clearInterval(expiryTimer);
    const el = $('ceremony-expiry');
    const tick = () => {
      if (!ceremony || !ceremony.expiresAt) { el.textContent = ''; return; }
      const remaining = Math.max(0, ceremony.expiresAt - Math.floor(Date.now() / 1000));
      el.textContent = `Session expires in ${remaining}s.`;
    };
    tick();
    expiryTimer = setInterval(tick, 1000);
  }

  // ---- Passkey step (cross-device; completed on the phone) ----
  async function runPasskeyStep() {
    if (!ceremony || passkeyRunning || passkeyDone || finished) return;
    passkeyRunning = true;
    $('btn-passkey-step').disabled = true;
    setStage('stage-passkey', 'active', 'Follow the prompts to complete this on your phone…');
    logConsole('Passkey', 'Requesting the cross-device passkey ceremony (phone completes it).');
    passkeyAbort = typeof AbortController !== 'undefined' ? new AbortController() : null;
    try {
      let credential;
      if (ceremony.type === 'login') {
        credential = await navigator.credentials.get({
          publicKey: toCredentialRequestOptions(ceremony.publicKey),
          signal: passkeyAbort ? passkeyAbort.signal : undefined,
        });
      } else {
        credential = await navigator.credentials.create({
          publicKey: toCredentialCreationOptions(ceremony.publicKey),
          signal: passkeyAbort ? passkeyAbort.signal : undefined,
        });
      }
      if (!credential) throw new Error('No credential was returned.');
      await submitPasskeyResult(credential);
    } catch (err) {
      if (finished) return;
      const cancelled = err && (err.name === 'NotAllowedError' || err.name === 'AbortError');
      setStage('stage-passkey', 'error',
        cancelled ? 'Cancelled or timed out on the phone' : 'Passkey step failed');
      logConsole('Passkey', cancelled
        ? 'Passkey step was cancelled or timed out. Use the button to retry.'
        : `Passkey step failed: ${err.message || err.name || err}`, 'error');
      if (!cancelled) {
        setBox('ceremony-error',
          `Passkey step failed: ${err.message || err.name || err}. ` +
          'Make sure your phone can complete the cross-device passkey step, then retry.');
      }
      $('btn-passkey-step').disabled = false;
      $('btn-passkey-step').textContent = 'Retry passkey step on phone';
    } finally {
      passkeyRunning = false;
      passkeyAbort = null;
    }
  }

  async function submitPasskeyResult(credential) {
    const isLogin = ceremony.type === 'login';
    const path = isLogin ? '/api/auth/verify-assertion' : '/api/register/verify';
    const body = isLogin
      ? { sessionId: ceremony.sessionId, assertion: serializeCredential(credential) }
      : { sessionId: ceremony.sessionId, credential: serializeCredential(credential) };
    const { ok, status, data } = await api(path, { method: 'POST', body });
    if (status === 200 && data.status === 'complete') {
      passkeyDone = true;
      setStage('stage-passkey', 'done', 'Verified by the server');
      completeCeremony(data.recoveryCode || null);
      return;
    }
    if (status === 202 || data.errorCode === 'DEVICE_APPROVAL_REQUIRED') {
      passkeyDone = true;
      setStage('stage-passkey', 'done', 'Verified — now waiting for your authorized device');
      setStage('stage-device', deviceDone ? 'done' : 'active',
        deviceDone ? 'Device step received' : describeError('DEVICE_APPROVAL_REQUIRED'));
      logConsole('Passkey', 'Passkey verified. Waiting for the authorized device.', 'success');
      return;
    }
    if (!ok) {
      setStage('stage-passkey', 'error', 'Rejected by the server');
      failCeremony(data.errorCode, data.error);
    }
  }

  // ---- Session WebSocket events ----
  function connectSessionSocket() {
    closeSocket();
    const protocol = window.location.protocol === 'https:' ? 'wss' : 'ws';
    ws = new WebSocket(
      `${protocol}://${window.location.host}/tunnel/${ceremony.sessionId}?role=browser`);
    ws.onmessage = (event) => {
      let msg;
      try { msg = JSON.parse(event.data); } catch (e) { return; }
      handleSessionEvent(msg);
    };
    ws.onclose = () => {
      if (!finished && ceremony) {
        logConsole('Session', 'Session connection closed; still checking status.', 'warning');
      }
    };
    ws.onerror = () => logConsole('Session', 'Session connection error; still checking status.', 'warning');
  }
  function closeSocket() {
    if (ws) { try { ws.close(); } catch (e) { /* already closed */ } ws = null; }
  }

  function handleSessionEvent(msg) {
    if (finished || !ceremony) return;
    switch (msg.event) {
      case 'peer-status':
        if (msg.mobileConnected) {
          logConsole('Device', 'Phone app connected to this session.');
          if (!deviceDone) {
            setStage('stage-device', 'active',
              ceremony.type === 'login'
                ? 'Phone connected — select the match code and approve in the app'
                : 'Phone connected — confirm binding in the app');
          }
        } else {
          logConsole('Device', 'Phone app disconnected.', 'warning');
        }
        break;
      case 'device-enrolled':
        deviceDone = true;
        setStage('stage-device', 'done', 'Authorized device bound');
        logConsole('Device', 'Authorized device enrolled.', 'success');
        pollSessionStatus(); // completion + recovery code come from session-status
        break;
      case 'device-approval-received':
        deviceDone = true;
        setStage('stage-device', 'done', 'Device approval received');
        logConsole('Device', 'Authorized-device approval received.', 'success');
        pollSessionStatus();
        break;
      case 'registration-complete':
      case 'login-complete':
        deviceDone = true;
        setStage('stage-device', 'done',
          ceremony.type === 'login' ? 'Device approval verified' : 'Authorized device bound');
        // Recovery code is disclosed via session-status (completionToken),
        // not relied on from the socket; poll to fetch it exactly once.
        pollSessionStatus().then((handled) => {
          if (!handled && !finished) completeCeremony(msg.recoveryCode || null);
        });
        break;
      case 'session-error':
        failCeremony(msg.errorCode, msg.error);
        break;
      default:
        break;
    }
  }

  // ---- Session-status polling (completionToken gates recovery-code disclosure) ----
  function startPolling() {
    clearInterval(pollTimer);
    pollTimer = setInterval(pollSessionStatus, 1500);
  }
  async function pollSessionStatus() {
    if (!ceremony || finished) return true;
    const params = new URLSearchParams({ sessionId: ceremony.sessionId });
    if (ceremony.completionToken) params.set('completionToken', ceremony.completionToken);
    let result;
    try {
      result = await api(`/api/auth/session-status?${params.toString()}`);
    } catch (err) {
      return false; // transient; next tick retries
    }
    const { ok, data } = result;
    if (!ok) {
      if (data.errorCode) failCeremony(data.errorCode, data.error);
      return true;
    }
    switch (data.status) {
      case 'complete':
        passkeyDone = true;
        deviceDone = true;
        setStage('stage-passkey', 'done', 'Verified by the server');
        setStage('stage-device', 'done',
          ceremony.type === 'login' ? 'Device approval verified' : 'Authorized device bound');
        completeCeremony(data.recoveryCode || null);
        return true;
      case 'awaiting_device':
        if (passkeyDone && !deviceDone) {
          setStage('stage-device', 'active', describeError('DEVICE_APPROVAL_REQUIRED'));
        }
        return false;
      case 'expired':
        failCeremony(data.errorCode || 'SESSION_EXPIRED', data.error);
        return true;
      case 'rejected':
        failCeremony(data.errorCode, data.error);
        return true;
      default: // pending
        return false;
    }
  }

  function stopCeremonyTransport() {
    clearInterval(pollTimer);
    clearInterval(expiryTimer);
    closeSocket();
    if (passkeyAbort) { try { passkeyAbort.abort(); } catch (e) { /* noop */ } }
  }

  function completeCeremony(recoveryCode) {
    if (finished) return;
    finished = true;
    stopCeremonyTransport();
    setStage('stage-result', 'done',
      ceremony.type === 'login' ? 'Signed in' : 'Passkey + device pair registered');
    logConsole('Result', 'Both signatures verified by the server.', 'success');
    const username = ceremony.username;
    ceremony = null;
    if (recoveryCode) {
      $('recovery-code-value').textContent = recoveryCode;
      showPanel('recoveryCode');
    } else {
      showDashboard(username);
    }
  }

  function failCeremony(errorCode, serverMessage) {
    if (finished) return;
    finished = true;
    stopCeremonyTransport();
    const message = describeError(errorCode, serverMessage);
    setStage('stage-result', 'error', message);
    if (errorCode && errorCode.startsWith('DEVICE_') && errorCode !== 'DEVICE_APPROVAL_REQUIRED') {
      setStage('stage-device', 'error', message);
    }
    if (errorCode === 'MATCH_CODE_MISMATCH') setStage('stage-device', 'error', message);
    setBox('ceremony-error', message);
    logConsole('Result', message, 'error');
    $('btn-passkey-step').disabled = true;
  }

  // ---- Dashboard: me / logout / revoke / signed-in recovery ----
  async function showDashboard(fallbackUsername) {
    setBox('dashboard-error', '');
    $('rp-display').textContent = window.location.hostname;
    $('user-display').textContent = fallbackUsername || 'User';
    $('me-details').innerHTML = '';
    showPanel('dashboard');
    const { ok, data } = await api('/api/auth/me').catch(() => ({ ok: false, data: {} }));
    if (!ok) return; // dashboard still shows; actions will surface AUTH_REQUIRED
    const me = data.user || data;
    if (me.username) $('user-display').textContent = me.username;
    const rows = [];
    if (me.username) rows.push(['Account', me.username]);
    const device = me.device || data.device;
    if (device) {
      if (device.name) rows.push(['Authorized device', device.name]);
      if (device.platform) rows.push(['Device platform', device.platform]);
      if (device.status) rows.push(['Device status', device.status]);
    }
    $('me-details').innerHTML = rows.map(([label, value]) => {
      const row = document.createElement('div');
      row.className = 'detail-row';
      const labelEl = document.createElement('span');
      labelEl.className = 'detail-label';
      labelEl.textContent = `${label}:`;
      const valueEl = document.createElement('span');
      valueEl.className = 'detail-val';
      valueEl.textContent = String(value);
      row.append(labelEl, valueEl);
      return row.outerHTML;
    }).join('');
  }

  function backToAuth(infoMessage) {
    stopCeremonyTransport();
    ceremony = null;
    finished = false;
    showPanel('auth');
    if (infoMessage) setBox('auth-info', infoMessage);
  }

  // ---- Wire up controls ----
  function requireUsername() {
    const username = usernameInput.value.trim();
    if (!username) setBox('auth-error', 'Please enter a username.');
    return username;
  }

  $('btn-login').addEventListener('click', () => {
    const username = requireUsername();
    if (username) startCeremony('login', '/api/auth/login-options', { username });
  });
  $('btn-register').addEventListener('click', () => {
    const username = requireUsername();
    if (username) startCeremony('register', '/api/register/options', { username });
  });
  $('btn-show-recovery').addEventListener('click', () => {
    $('recovery-box').classList.toggle('hidden');
  });
  $('btn-recover').addEventListener('click', () => {
    const username = requireUsername();
    const recoveryCode = $('recovery-code').value.trim();
    if (!username) return;
    if (!recoveryCode) {
      setBox('auth-error', 'Please enter your recovery code.');
      return;
    }
    startCeremony('recover', '/api/recover/options', { username, recoveryCode });
  });
  $('btn-passkey-step').addEventListener('click', runPasskeyStep);
  $('btn-cancel').addEventListener('click', () => backToAuth('Ceremony cancelled.'));
  $('btn-copy-token').addEventListener('click', async (event) => {
    await navigator.clipboard.writeText($('session-token').textContent).catch(() => {});
    event.target.textContent = 'Copied!';
    setTimeout(() => { event.target.textContent = 'Copy'; }, 1500);
  });
  $('btn-copy-recovery').addEventListener('click', async (event) => {
    await navigator.clipboard.writeText($('recovery-code-value').textContent).catch(() => {});
    event.target.textContent = 'Copied!';
    setTimeout(() => { event.target.textContent = 'Copy recovery code'; }, 1500);
  });
  $('btn-recovery-saved').addEventListener('click', () => {
    $('recovery-code-value').textContent = '';
    showDashboard(usernameInput.value.trim());
  });
  $('btn-logout').addEventListener('click', async () => {
    await api('/api/auth/logout', { method: 'POST', body: {} }).catch(() => {});
    backToAuth('Logged out.');
  });
  $('btn-revoke').addEventListener('click', async () => {
    const confirmed = window.confirm(
      'Revoke your authorized device and its paired passkey? ' +
      'The account returns to unregistered state and you can register a new pair.');
    if (!confirmed) return;
    const { ok, data } = await api('/api/devices/revoke', { method: 'POST', body: {} })
      .catch(() => ({ ok: false, data: {} }));
    if (ok) {
      backToAuth('Authorized device and paired passkey revoked. ' +
        'Register a new passkey + authorized device pair to sign in again.');
    } else {
      setBox('dashboard-error', describeError(data.errorCode, data.error));
    }
  });
  $('btn-recover-signed-in').addEventListener('click', async () => {
    const username = $('user-display').textContent.trim();
    // Signed-in gate: no recovery code needed; the auth cookie authorizes it.
    await startCeremony('recover', '/api/recover/options', { username });
  });

  // Restore an existing signed-in session, if any.
  api('/api/auth/me').then(({ ok, data }) => {
    if (ok) {
      const me = data.user || data;
      if (me.username) usernameInput.value = me.username;
      showDashboard(me.username);
    }
  }).catch(() => { /* not signed in */ });
});
