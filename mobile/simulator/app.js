// Authorized-device simulator (development PoC only).
//
// Simulates ONLY the authorized-device factor of the dual-signature design:
// a software P-256 key that enrolls (register/recover) and signs device
// approvals (login). It does not do the passkey step and it does not
// simulate proximity — the phone system's cross-device ceremony handles
// that. The server accepts platform:'simulator' / attestationType:'simulated'
// only when started with ALLOW_SIMULATED_BLE=true; server rejections are
// displayed verbatim here.
//
// WARNING (PoC only): the device private key is stored as an EXPORTABLE JWK
// in localStorage, per username. A real phone keeps this key non-exportable
// in secure hardware. Never use this simulator for a real account.
'use strict';

document.addEventListener('DOMContentLoaded', () => {
  const $ = (id) => document.getElementById(id);
  const screens = {
    connect: $('connect-screen'),
    processing: $('processing-screen'),
    enroll: $('enroll-screen'),
    approve: $('approve-screen'),
    success: $('success-screen'),
  };
  const appLogs = $('app-logs');

  const ERROR_MESSAGES = {
    NO_AUTHORIZED_DEVICE: 'No authorized device is bound to this account.',
    DEVICE_APPROVAL_REQUIRED: 'Device approval is still required.',
    DEVICE_APPROVAL_TIMEOUT: 'Device approval timed out.',
    DEVICE_REVOKED: 'This authorized device has been revoked.',
    DEVICE_SIGNATURE_INVALID: 'The server rejected the device signature.',
    MATCH_CODE_MISMATCH: 'The selected match code did not match the browser code.',
    RECOVERY_CODE_INVALID: 'The recovery code was invalid.',
    SESSION_EXPIRED: 'The session expired (120 seconds). Start again from the browser.',
    ATTESTATION_INVALID:
      'The server rejected the simulated attestation. The simulator only works ' +
      'when the server runs with ALLOW_SIMULATED_BLE=true.',
    PASSKEY_VERIFICATION_FAILED: 'The passkey step failed verification.',
    AUTH_REQUIRED: 'Authentication is required.',
  };
  function describeError(errorCode, serverMessage) {
    const known = errorCode && ERROR_MESSAGES[errorCode];
    if (known) return `${known} (${errorCode})`;
    if (serverMessage) return errorCode ? `${serverMessage} (${errorCode})` : serverMessage;
    return errorCode ? `Server rejected the request (${errorCode}).` : 'Server rejected the request.';
  }

  // ---- base64url ----
  function bytesToB64url(buffer) {
    const bytes = new Uint8Array(buffer);
    let binary = '';
    for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
    return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  // ---- Stored simulator device keys (exportable JWK — PoC simulator only) ----
  const storageKey = (username) => `dual-signature-simulator-device:${username}`;
  const pendingKey = (username) => `dual-signature-simulator-pending:${username}`;
  function loadDevice(username) {
    try {
      const raw = localStorage.getItem(storageKey(username));
      return raw ? JSON.parse(raw) : null;
    } catch (e) { return null; }
  }
  function saveDevice(record) {
    localStorage.setItem(storageKey(record.username), JSON.stringify(record));
    renderStoredDevices();
  }
  function renderStoredDevices() {
    const list = $('stored-devices-list');
    list.innerHTML = '';
    const records = [];
    for (let i = 0; i < localStorage.length; i++) {
      const key = localStorage.key(i);
      if (key && key.startsWith('dual-signature-simulator-device:')) {
        try { records.push(JSON.parse(localStorage.getItem(key))); } catch (e) { /* skip */ }
      }
    }
    if (!records.length) {
      list.innerHTML = '<p class="helper-text">None yet — enroll during registration.</p>';
      return;
    }
    records.forEach((record) => {
      const row = document.createElement('div');
      row.className = 'stored-device-row';
      const label = document.createElement('span');
      label.textContent = `${record.username} · device ${String(record.deviceId).slice(0, 8)}…`;
      const del = document.createElement('button');
      del.className = 'btn btn-danger btn-sm';
      del.textContent = 'Delete key';
      del.addEventListener('click', () => {
        localStorage.removeItem(storageKey(record.username));
        renderStoredDevices();
        logApp('Storage', `Deleted simulator device key for ${record.username}.`, 'warning');
      });
      row.append(label, del);
      list.appendChild(row);
    });
  }

  // ---- UI helpers ----
  function showScreen(name) {
    Object.entries(screens).forEach(([key, screen]) =>
      screen.classList.toggle('hidden', key !== name));
  }
  function setBanner(id, text) {
    const el = $(id);
    el.textContent = text || '';
    el.classList.toggle('hidden', !text);
  }
  function logApp(source, msg, type = 'system') {
    const line = document.createElement('div');
    line.className = `app-log-line ${type}`;
    const strong = document.createElement('strong');
    strong.textContent = source;
    line.append(`[${new Date().toLocaleTimeString()}] `, strong, `: ${msg}`);
    appLogs.appendChild(line);
    appLogs.scrollTop = appLogs.scrollHeight;
  }

  // ---- Session state ----
  let ws = null;
  let session = null; // {sessionId, psk, host, port, username, ceremonyType}
  let sessionInfo = null; // server session-info (c1/c2/origin/matchCode/…)
  let selectedMatchCode = null;
  let pendingRecord = null; // freshly enrolled key awaiting server acceptance
  let sentAction = null; // 'enroll' | 'approval'
  let settled = false;

  if (!(window.crypto && window.crypto.subtle)) {
    setBanner('connect-error',
      'WebCrypto is unavailable here. Open the simulator via HTTPS or http://127.0.0.1 / localhost.');
    $('btn-connect-token').disabled = true;
  }

  // Best-effort heads-up if this origin's server has the simulator disabled.
  // The attempt is still allowed so the server's own rejection is displayed.
  fetch('/api/config')
    .then((res) => res.json())
    .then((config) => {
      if (config && config.simulatorEnabled === false) {
        setBanner('simulator-disabled-banner',
          'This server reports the simulator is DISABLED (simulatorEnabled=false). ' +
          'Enrollment/approval will be rejected unless the server is restarted ' +
          'with ALLOW_SIMULATED_BLE=true.');
      }
    })
    .catch(() => { /* config endpoint may not be on this origin */ });

  renderStoredDevices();

  // ---- Token / QR parsing ----
  // Contract QR token: sessionId:psk:host:port:username:ceremonyType
  function parseToken(raw) {
    const parts = String(raw).trim().split(':');
    if (parts.length < 6) throw new Error('Invalid token format.');
    const ceremonyType = parts[parts.length - 1];
    if (!['register', 'recover', 'login'].includes(ceremonyType)) {
      throw new Error(`Unknown ceremony type "${ceremonyType}".`);
    }
    return {
      sessionId: parts[0],
      psk: parts[1],
      host: parts[2],
      port: parts[3],
      username: parts.slice(4, -1).join(':'),
      ceremonyType,
    };
  }
  function parseQrData(data) {
    const trimmed = String(data).trim();
    if (!trimmed.startsWith('{')) return parseToken(trimmed);
    // Legacy JSON QR payload fallback.
    const payload = JSON.parse(trimmed);
    const url = new URL(payload.tunnelUrl);
    return {
      sessionId: payload.sessionId,
      psk: payload.psk,
      host: url.hostname,
      port: url.port || '80',
      username: payload.username,
      ceremonyType: payload.type === 'registration' ? 'register' : payload.type,
    };
  }

  $('btn-connect-token').addEventListener('click', () => {
    setBanner('connect-error', '');
    try {
      session = parseToken($('token-input').value);
    } catch (err) {
      setBanner('connect-error', err.message);
      return;
    }
    connectToSession();
  });

  // ---- Camera QR scanning (jsQR) ----
  let videoStream = null;
  let scanInterval = null;
  async function startQrScan() {
    $('video-container').classList.remove('hidden');
    $('btn-start-scan').classList.add('hidden');
    setBanner('connect-error', '');
    try {
      videoStream = await navigator.mediaDevices.getUserMedia({
        video: { facingMode: 'environment' },
      });
      const video = $('video-preview');
      video.srcObject = videoStream;
      video.setAttribute('playsinline', true);
      await video.play();
      const canvas = $('video-canvas');
      const ctx = canvas.getContext('2d');
      scanInterval = setInterval(() => {
        if (video.readyState !== video.HAVE_CURRENT_DATA) return;
        canvas.width = video.videoWidth;
        canvas.height = video.videoHeight;
        ctx.drawImage(video, 0, 0, canvas.width, canvas.height);
        const image = ctx.getImageData(0, 0, canvas.width, canvas.height);
        const code = window.jsQR(image.data, image.width, image.height, {
          inversionAttempts: 'dontInvert',
        });
        if (code) {
          stopQrScan();
          try {
            session = parseQrData(code.data);
            connectToSession();
          } catch (err) {
            setBanner('connect-error', `Could not parse that QR code: ${err.message}`);
          }
        }
      }, 300);
    } catch (err) {
      setBanner('connect-error', 'Camera unavailable. Paste the session token instead.');
      stopQrScan();
    }
  }
  function stopQrScan() {
    if (scanInterval) { clearInterval(scanInterval); scanInterval = null; }
    if (videoStream) { videoStream.getTracks().forEach((t) => t.stop()); videoStream = null; }
    $('video-container').classList.add('hidden');
    $('btn-start-scan').classList.remove('hidden');
  }
  $('btn-start-scan').addEventListener('click', startQrScan);
  $('btn-stop-scan').addEventListener('click', stopQrScan);

  // ---- Session WebSocket ----
  function connectToSession() {
    sessionInfo = null;
    selectedMatchCode = null;
    pendingRecord = null;
    sentAction = null;
    settled = false;
    showScreen('processing');
    $('processing-title').textContent = 'Connecting…';
    $('processing-msg').textContent =
      `Opening session for ${session.username} (${session.ceremonyType})…`;
    const protocol = window.location.protocol === 'https:' ? 'wss' : 'ws';
    const url = `${protocol}://${session.host}:${session.port}` +
      `/tunnel/${session.sessionId}?role=mobile&device-type=simulator`;
    logApp('Session', `Connecting to ${session.host}:${session.port}…`);
    ws = new WebSocket(url);
    ws.onopen = () => {
      $('processing-msg').textContent = 'Connected. Waiting for session details from the server…';
      logApp('Session', 'Connected. Waiting for session-info.');
    };
    ws.onmessage = (event) => {
      let msg;
      try { msg = JSON.parse(event.data); } catch (e) { return; }
      handleServerEvent(msg);
    };
    ws.onclose = () => {
      if (settled) return;
      if (!sessionInfo) {
        showServerRejection(
          'The server closed the connection before sending session details. ' +
          'The simulator is probably disabled on this server — it only works ' +
          'with ALLOW_SIMULATED_BLE=true — or the session already expired.');
      } else if (sentAction) {
        logApp('Session', 'Connection closed after sending; check the browser for the result.', 'warning');
      } else {
        showServerRejection('The server closed the session connection.');
      }
    };
    ws.onerror = () => logApp('Session', 'WebSocket error.', 'error');
  }

  function closeSocket() {
    if (ws) { try { ws.close(); } catch (e) { /* already closed */ } ws = null; }
  }

  function showServerRejection(message) {
    settled = true;
    // A rejected enrollment must not replace the previously stored key.
    if (pendingRecord) {
      localStorage.removeItem(pendingKey(pendingRecord.username));
      pendingRecord = null;
    }
    logApp('Server', message, 'error');
    showScreen('connect');
    setBanner('connect-error', `Server rejection: ${message}`);
  }

  function handleServerEvent(msg) {
    switch (msg.event) {
      case 'session-info':
        sessionInfo = msg;
        if (msg.username) session.username = msg.username;
        if (msg.ceremonyType) session.ceremonyType = msg.ceremonyType;
        logApp('Session',
          `Session details received (${session.ceremonyType} for ${session.username}).`, 'crypto');
        if (session.ceremonyType === 'login') showApproval();
        else showEnroll();
        break;
      case 'peer-status':
        logApp('Session', msg.browserConnected
          ? 'Browser is connected to this session.'
          : 'Browser is not connected yet.');
        break;
      case 'device-enrolled':
        // Server-assigned deviceId (if it differs from the one we sent) wins.
        if (pendingRecord && msg.deviceId) pendingRecord.deviceId = msg.deviceId;
        promotePendingRecord('Server confirmed device enrollment.');
        break;
      case 'device-approval-received':
        settleSuccess('Approval accepted',
          'The server received the device approval. Check the browser for the final result.');
        break;
      case 'registration-complete':
        promotePendingRecord('Registration complete.');
        break;
      case 'login-complete':
        settleSuccess('Sign-in complete', 'The browser is now signed in.');
        break;
      case 'session-error':
        showServerRejection(describeError(msg.errorCode, msg.error));
        break;
      default:
        break;
    }
  }

  function settleSuccess(title, message) {
    settled = true;
    $('success-title').textContent = title;
    $('success-msg').textContent = message;
    $('btn-promote-pending').classList.add('hidden');
    showScreen('success');
    logApp('Server', message, 'crypto');
  }

  function promotePendingRecord(message) {
    if (pendingRecord) {
      saveDevice(pendingRecord);
      localStorage.removeItem(pendingKey(pendingRecord.username));
      logApp('Storage',
        `Saved simulator device key for ${pendingRecord.username} ` +
        `(device ${String(pendingRecord.deviceId).slice(0, 8)}…, exportable JWK, PoC only).`,
        'crypto');
      pendingRecord = null;
    }
    settleSuccess('Device bound', `${message} This simulator is now the authorized device ` +
      'for the account. Save the recovery code shown in the browser.');
  }

  // ---- Enroll (register / recover): fresh software P-256 key ----
  function showEnroll() {
    $('enroll-title').textContent = session.ceremonyType === 'recover'
      ? 'Recover: bind this simulator as the new authorized device?'
      : 'Bind this simulator as authorized device?';
    $('enroll-user').textContent = session.username;
    $('enroll-origin').textContent = sessionInfo.origin || '—';
    $('enroll-ceremony').textContent = session.ceremonyType;
    $('enroll-session').textContent = `${session.sessionId.slice(0, 8)}…`;
    setBanner('enroll-error', '');
    $('btn-enroll').disabled = false;
    showScreen('enroll');
  }

  $('btn-enroll').addEventListener('click', async () => {
    $('btn-enroll').disabled = true;
    setBanner('enroll-error', '');
    try {
      // Extractable so the JWK can be stored — PoC simulator only.
      const keyPair = await crypto.subtle.generateKey(
        { name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
      const spki = await crypto.subtle.exportKey('spki', keyPair.publicKey);
      const privateKeyJwk = await crypto.subtle.exportKey('jwk', keyPair.privateKey);
      const deviceId = bytesToB64url(crypto.getRandomValues(new Uint8Array(16)));
      pendingRecord = {
        username: session.username,
        deviceId,
        privateKeyJwk, // exportable JWK — PoC simulator only, see header warning
        publicKeySpki: bytesToB64url(spki),
        createdAt: new Date().toISOString(),
        warning: 'PoC simulator software key (exportable JWK). Not secure hardware.',
      };
      localStorage.setItem(pendingKey(session.username), JSON.stringify(pendingRecord));
      sentAction = 'enroll';
      ws.send(JSON.stringify({
        v: 1,
        event: 'device-enroll',
        sessionId: session.sessionId,
        platform: 'simulator',
        // Client-proposed id; if the server assigns its own it echoes it in
        // device-enrolled and that value replaces this one before saving.
        deviceId,
        devicePublicKey: bytesToB64url(spki), // SPKI DER, base64url
        name: 'PoC Simulator (software key)',
        model: 'WebCrypto simulator',
        attestationType: 'simulated',
        securityLevel: 'simulated',
        attestation: {},
      }));
      logApp('Enroll', 'Sent device-enroll with simulated attestation. ' +
        'If the server flag is off it will reject this.', 'crypto');
      $('success-title').textContent = 'Enrollment sent';
      $('success-msg').textContent =
        'Waiting for the server to accept the simulated device and for the ' +
        'passkey step to finish in the browser…';
      // The contract sends device-enrolled to the browser; if no event
      // reaches this simulator, let the user confirm completion manually
      // rather than losing the freshly enrolled key.
      $('btn-promote-pending').classList.remove('hidden');
      showScreen('success');
    } catch (err) {
      setBanner('enroll-error', `Enrollment failed: ${err.message || err}`);
      $('btn-enroll').disabled = false;
    }
  });
  $('btn-enroll-reject').addEventListener('click', () => resetToConnect('Enrollment denied.'));
  $('btn-promote-pending').addEventListener('click', () =>
    promotePendingRecord('Confirmed from the browser result.'));

  // ---- Approve (login): match-code selection + device signature ----
  function showApproval() {
    const record = loadDevice(session.username);
    $('meta-user').textContent = session.username;
    $('meta-origin').textContent = sessionInfo.origin || '—';
    $('meta-session').textContent = `${session.sessionId.slice(0, 8)}…`;
    $('meta-device').textContent = record
      ? `simulator device ${String(record.deviceId).slice(0, 8)}…`
      : 'none stored for this username';
    setBanner('approve-error', '');
    selectedMatchCode = null;
    renderMatchChoices();
    updateApproveButton(record);
    if (!record) {
      setBanner('approve-error',
        `No simulator device key is stored for "${session.username}". ` +
        'Enroll this simulator during registration/recovery first — approvals ' +
        'must be signed by the bound authorized device.');
    }
    showScreen('approve');
  }

  // The correct code arrives in session-info but is never displayed: the
  // user must pick the code shown in the browser from decoys, exactly like
  // the phone app, so a blind approval cannot succeed by tapping through.
  function renderMatchChoices() {
    const container = $('match-choices');
    container.innerHTML = '';
    const correct = String(sessionInfo.matchCode || '').padStart(2, '0');
    const choices = new Set([correct]);
    while (choices.size < 3) {
      choices.add(String(Math.floor(Math.random() * 100)).padStart(2, '0'));
    }
    [...choices]
      .sort(() => Math.random() - 0.5)
      .forEach((code) => {
        const button = document.createElement('button');
        button.className = 'match-choice';
        button.textContent = code;
        button.addEventListener('click', () => {
          selectedMatchCode = code;
          container.querySelectorAll('.match-choice').forEach((el) =>
            el.classList.toggle('selected', el === button));
          updateApproveButton(loadDevice(session.username));
        });
        container.appendChild(button);
      });
  }

  function updateApproveButton(record) {
    const button = $('btn-approve');
    if (!record) {
      button.disabled = true;
      button.textContent = 'No stored device key';
    } else if (!selectedMatchCode) {
      button.disabled = true;
      button.textContent = 'Select the match code first';
    } else {
      button.disabled = false;
      button.textContent = `Approve with code ${selectedMatchCode}`;
    }
  }

  $('btn-approve').addEventListener('click', async () => {
    const record = loadDevice(session.username);
    if (!record || !selectedMatchCode) return;
    $('btn-approve').disabled = true;
    setBanner('approve-error', '');
    try {
      if (!sessionInfo.c1 || !sessionInfo.c2 || !sessionInfo.origin) {
        throw new Error('Session details are incomplete (missing challenge/origin).');
      }
      const privateKey = await crypto.subtle.importKey(
        'jwk', record.privateKeyJwk,
        { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
      const timestamp = Math.floor(Date.now() / 1000);
      // Contract preimage:
      // UTF8("device-approval/v1") || UTF8(c1) || UTF8(c2) ||
      // UTF8(sessionId) || UTF8(origin) || UTF8(String(timestamp))
      const preimage = new TextEncoder().encode(
        'device-approval/v1' + sessionInfo.c1 + sessionInfo.c2 +
        session.sessionId + sessionInfo.origin + String(timestamp));
      // WebCrypto ECDSA returns raw r||s (64 bytes) — the contract wire format.
      const signature = await crypto.subtle.sign(
        { name: 'ECDSA', hash: { name: 'SHA-256' } }, privateKey, preimage);
      if (signature.byteLength !== 64) {
        throw new Error(`Unexpected signature length ${signature.byteLength}.`);
      }
      sentAction = 'approval';
      ws.send(JSON.stringify({
        v: 1,
        event: 'device-approval',
        sessionId: session.sessionId,
        platform: 'simulator',
        deviceId: record.deviceId,
        timestamp,
        matchCode: selectedMatchCode,
        signature: bytesToB64url(signature),
        // attestationAssertion omitted: simulated approvals only, and only
        // accepted when the server flag is on.
      }));
      logApp('Approval', 'Sent device-approval signed by the simulator device key.', 'crypto');
      $('success-title').textContent = 'Approval sent';
      $('success-msg').textContent =
        'Waiting for the server. If the simulator is disabled on the server, ' +
        'its rejection will be shown here.';
      $('btn-promote-pending').classList.add('hidden');
      showScreen('success');
    } catch (err) {
      setBanner('approve-error', `Approval failed: ${err.message || err}`);
      updateApproveButton(record);
    }
  });
  $('btn-reject').addEventListener('click', () => resetToConnect('Approval denied.'));
  $('btn-cancel-processing').addEventListener('click', () => resetToConnect('Cancelled.'));
  $('btn-done').addEventListener('click', () => resetToConnect(''));

  function resetToConnect(message) {
    settled = true;
    closeSocket();
    session = null;
    sessionInfo = null;
    pendingRecord = null;
    sentAction = null;
    selectedMatchCode = null;
    $('token-input').value = '';
    setBanner('connect-error', message || '');
    renderStoredDevices();
    showScreen('connect');
  }
});
