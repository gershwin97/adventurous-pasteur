'use strict';

/**
 * Dual-signature relying-party backend.
 *
 * Sign-in requires BOTH:
 *   1. a synced passkey assertion (WebAuthn, hybrid/cross-device ceremony —
 *      the system FIDO stack performs caBLE proximity on the phone), and
 *   2. an approval signature from the ONE authorized device bound to the
 *      account (Secure Enclave / StrongBox key + platform attestation),
 *      gated by a 2-digit number-matching code.
 * Passkey and device are registered, replaced and revoked as a pair;
 * exactly one active pair per account. There is no BLE scanning or
 * proximity logic in this backend — it runs on Linux/Windows/macOS alike.
 *
 * Protocol: see docs / protocol-spec-v2 (QR token, WS events, HTTP API,
 * error codes). Storage: atomic JSON file (lib/store.js).
 */

const express = require('express');
const http = require('http');
const WebSocket = require('ws');
const path = require('path');
const os = require('os');
const crypto = require('crypto');
require('dotenv').config();

const {
  generateRegistrationOptions,
  verifyRegistrationResponse,
  generateAuthenticationOptions,
  verifyAuthenticationResponse,
} = require('@simplewebauthn/server');

const { JsonStore } = require('./lib/store');
const { ApiError } = require('./lib/errors');
const attestation = require('./lib/attestation');
const approval = require('./lib/approval');
const { APPLE_APP_ATTESTATION_ROOT_CA_PEM } = require('./lib/appAttest');

const RP_NAME = 'FIDO Passkey PoC Portal';
const AUTH_COOKIE = 'auth_token';
const RECOVERY_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'; // no 0/O/1/I

function nowSeconds() {
  return Math.floor(Date.now() / 1000);
}

function sha256Hex(data) {
  return crypto.createHash('sha256').update(data).digest('hex');
}

function timingSafeStringEqual(a, b) {
  const ba = Buffer.from(String(a));
  const bb = Buffer.from(String(b));
  return ba.length === bb.length && crypto.timingSafeEqual(ba, bb);
}

function generateRecoveryCode() {
  const bytes = crypto.randomBytes(64);
  let chars = '';
  for (const byte of bytes) {
    // Rejection sampling to avoid modulo bias (256 % 32 === 0, so in fact
    // every byte is usable; keep the guard for alphabet changes).
    if (byte >= 256 - (256 % RECOVERY_ALPHABET.length)) continue;
    chars += RECOVERY_ALPHABET[byte % RECOVERY_ALPHABET.length];
    if (chars.length === 16) break;
  }
  return chars.match(/.{4}/g).join('-');
}

function normalizeRecoveryCode(code) {
  return String(code || '').toUpperCase().replace(/[^A-Z0-9]/g, '');
}

function hashRecoveryCode(code) {
  return sha256Hex(Buffer.from(normalizeRecoveryCode(code), 'utf8'));
}

function resolveConfig(options = {}) {
  const env = process.env;
  const appAttestOpts = options.appAttest || {};
  return {
    port: options.port || Number(env.PORT) || 3000,
    dbPath:
      options.dbPath ||
      env.DB_PATH ||
      path.join(__dirname, env.NODE_ENV === 'test' ? 'db.test.json' : 'db.json'),
    // Simulator (software device key) is a development bypass: default OFF,
    // enabled only by the exact string 'true'.
    simulatorEnabled:
      options.simulatorEnabled !== undefined
        ? Boolean(options.simulatorEnabled)
        : env.ALLOW_SIMULATED_BLE === 'true',
    sessionTtlSeconds: options.sessionTtlSeconds || 120,
    authSessionTtlSeconds: options.authSessionTtlSeconds || 7 * 24 * 3600,
    rpId: options.rpId || env.RP_ID || null,
    rpOrigin: options.rpOrigin || env.RP_ORIGIN || null,
    appAttest: {
      teamId: appAttestOpts.teamId || env.APP_ATTEST_TEAM_ID || null,
      bundleId: appAttestOpts.bundleId || env.APP_ATTEST_BUNDLE_ID || null,
      rootPem:
        appAttestOpts.rootPem ||
        env.APP_ATTEST_ROOT_CA_PEM ||
        APPLE_APP_ATTESTATION_ROOT_CA_PEM,
      allowDevelopment:
        appAttestOpts.allowDevelopment !== undefined
          ? Boolean(appAttestOpts.allowDevelopment)
          : env.APP_ATTEST_ALLOW_DEVELOPMENT !== 'false',
    },
    logger: options.logger || console,
  };
}

function createServer(options = {}) {
  const config = resolveConfig(options);
  const store = new JsonStore(config.dbPath);
  const log = config.logger;

  // Ceremony sessions (register / recover / login), in memory, TTL-bound.
  // sessionId -> session object (see createSession).
  const sessions = new Map();

  const app = express();
  app.disable('x-powered-by');
  app.use(express.json({ limit: '256kb' }));
  app.use((req, res, next) => {
    log.log(`[HTTP] ${req.method} ${req.path}`);
    next();
  });
  // Browser portal + mobile simulator (static; authorization happens on the
  // phone / simulator over the session WebSocket, never in these pages).
  app.use(express.static(path.join(__dirname, '../browser')));
  app.use('/mobile', express.static(path.join(__dirname, '../mobile/simulator')));

  /* ----------------------------- helpers ----------------------------- */

  function sendError(res, err) {
    const status = err.status || 500;
    const errorCode = err.errorCode || 'INTERNAL_ERROR';
    if (status >= 500) log.error('[Error]', err);
    res.status(status).json({ errorCode, error: err.message || 'Internal error' });
  }

  function asyncRoute(handler) {
    return (req, res) => {
      Promise.resolve(handler(req, res)).catch((err) => sendError(res, err));
    };
  }

  function requestOriginAndRpId(req) {
    if (config.rpOrigin) {
      const url = new URL(config.rpOrigin);
      return { origin: url.origin, rpId: config.rpId || url.hostname };
    }
    const host = req.get('host') || 'localhost';
    const proto =
      req.get('x-forwarded-proto') || (req.secure ? 'https' : 'http');
    return {
      origin: `${proto.split(',')[0].trim()}://${host}`,
      rpId: config.rpId || host.split(':')[0],
    };
  }

  function parseCookies(req) {
    const header = req.get('cookie') || '';
    const cookies = {};
    for (const part of header.split(';')) {
      const idx = part.indexOf('=');
      if (idx > 0) cookies[part.slice(0, idx).trim()] = part.slice(idx + 1).trim();
    }
    return cookies;
  }

  function setAuthCookie(req, res, token) {
    const secure =
      (req.get('x-forwarded-proto') || '').includes('https') || req.secure;
    res.setHeader(
      'Set-Cookie',
      `${AUTH_COOKIE}=${token}; HttpOnly; Path=/; SameSite=Lax; ` +
        `Max-Age=${config.authSessionTtlSeconds}${secure ? '; Secure' : ''}`
    );
  }

  function clearAuthCookie(res) {
    res.setHeader(
      'Set-Cookie',
      `${AUTH_COOKIE}=; HttpOnly; Path=/; SameSite=Lax; Max-Age=0`
    );
  }

  /* --------------------------- DB lookups ---------------------------- */

  const db = () => store.data;
  const findUserByName = (username) =>
    db().users.find((u) => u.username === username) || null;
  const findUserById = (userId) =>
    db().users.find((u) => u.userId === userId) || null;
  const activeCredential = (userId) =>
    db().credentials.find((c) => c.userId === userId && c.status === 'active') || null;
  const activeDevice = (userId) =>
    db().devices.find((d) => d.userId === userId && d.status === 'active') || null;
  const activeRecoveryCode = (userId) =>
    db().recoveryCodes.find((r) => r.userId === userId && r.status === 'active') || null;

  function ensureUser(username) {
    let user = findUserByName(username);
    if (!user) {
      user = {
        userId: crypto.randomBytes(16).toString('hex'),
        username,
        userHandle: crypto.randomBytes(16).toString('base64url'),
        createdAt: nowSeconds(),
      };
      store.transact((data) => data.users.push(user));
    }
    return user;
  }

  function createAuthSession(userId) {
    const token = crypto.randomBytes(32).toString('hex');
    const record = {
      id: crypto.randomBytes(16).toString('hex'),
      userId,
      tokenHash: sha256Hex(Buffer.from(token, 'utf8')),
      createdAt: nowSeconds(),
      expiresAt: nowSeconds() + config.authSessionTtlSeconds,
    };
    store.transact((data) => {
      data.authSessions = data.authSessions.filter(
        (s) => s.expiresAt > nowSeconds()
      );
      data.authSessions.push(record);
    });
    return token;
  }

  function authenticate(req) {
    const token = parseCookies(req)[AUTH_COOKIE];
    if (!token) return null;
    const tokenHash = sha256Hex(Buffer.from(token, 'utf8'));
    const record = db().authSessions.find((s) => s.tokenHash === tokenHash);
    if (!record || record.expiresAt <= nowSeconds()) return null;
    const user = findUserById(record.userId);
    return user ? { user, authSession: record } : null;
  }

  function requireAuth(req) {
    const auth = authenticate(req);
    if (!auth) {
      throw new ApiError('AUTH_REQUIRED', 'You need to be signed in to do that', 401);
    }
    return auth;
  }

  /* ------------------------- ceremony sessions ------------------------ */

  function createSession({ ceremonyType, user, origin, rpId, gate }) {
    const sessionId = crypto.randomBytes(16).toString('hex');
    const completionToken = crypto.randomBytes(32).toString('hex');
    const session = {
      sessionId,
      ceremonyType, // register | recover | login
      userId: user.userId,
      username: user.username,
      origin,
      rpId,
      c1: null, // WebAuthn challenge (base64url), set by options handler
      c2: ceremonyType === 'login' ? crypto.randomBytes(32).toString('hex') : null,
      enrollmentChallenge:
        ceremonyType === 'login' ? null : crypto.randomBytes(32).toString('hex'),
      matchCode:
        ceremonyType === 'login'
          ? String(crypto.randomInt(0, 100)).padStart(2, '0')
          : null,
      psk: crypto.randomBytes(32).toString('hex'),
      completionTokenHash: sha256Hex(Buffer.from(completionToken, 'utf8')),
      gate: gate || { type: 'none' }, // recover gate: {type:'recovery',recoveryCodeId} | {type:'auth'}
      status: 'pending', // pending | complete | rejected | expired
      errorCode: null,
      error: null,
      passkeyOk: false,
      deviceOk: false,
      pendingCredential: null,
      pendingDevice: null,
      recoveryCodePlain: null,
      recoveryCodeDisclosed: false,
      authTokenPlain: null,
      browserSocket: null,
      mobileSocket: null,
      mobileDeviceType: null,
      createdAt: nowSeconds(),
      expiresAt: nowSeconds() + config.sessionTtlSeconds,
      expiryTimer: null,
      cleanupTimer: null,
    };
    session.expiryTimer = setTimeout(() => expireSession(session), config.sessionTtlSeconds * 1000);
    // Retain terminal sessions a while so the browser can poll the outcome
    // (and collect the one-time recovery code / auth cookie).
    session.cleanupTimer = setTimeout(
      () => destroySession(session),
      (config.sessionTtlSeconds + 300) * 1000
    );
    if (session.expiryTimer.unref) session.expiryTimer.unref();
    if (session.cleanupTimer.unref) session.cleanupTimer.unref();
    sessions.set(sessionId, session);
    return { session, completionToken };
  }

  function destroySession(session) {
    if (session.expiryTimer) clearTimeout(session.expiryTimer);
    if (session.cleanupTimer) clearTimeout(session.cleanupTimer);
    for (const ws of [session.browserSocket, session.mobileSocket]) {
      if (ws) {
        try { ws.close(); } catch (e) { /* already closed */ }
      }
    }
    session.recoveryCodePlain = null;
    session.authTokenPlain = null;
    sessions.delete(session.sessionId);
  }

  function expireSession(session) {
    if (session.status !== 'pending') return;
    session.status = 'expired';
    // Passkey done but the device never approved: that is the approval
    // timeout the design calls out; everything else is a plain expiry.
    if (session.ceremonyType === 'login' && session.passkeyOk && !session.deviceOk) {
      session.errorCode = 'DEVICE_APPROVAL_TIMEOUT';
      session.error = 'The authorized device did not approve in time';
    } else {
      session.errorCode = 'SESSION_EXPIRED';
      session.error = 'This session expired; start again';
    }
    log.log(`[Session] ${session.sessionId.slice(0, 8)} expired (${session.errorCode})`);
    sendToBoth(session, {
      v: 1, event: 'session-error',
      errorCode: session.errorCode, error: session.error,
    });
  }

  function rejectSession(session, errorCode, error) {
    if (session.status !== 'pending') return;
    session.status = 'rejected';
    session.errorCode = errorCode;
    session.error = error;
    log.log(
      `[Session] ${session.sessionId.slice(0, 8)} rejected (${errorCode}): ${error}`
    );
    sendToBoth(session, { v: 1, event: 'session-error', errorCode, error });
  }

  function getPendingSession(sessionId, ceremonyTypes) {
    const session = sessions.get(sessionId);
    if (!session) {
      throw new ApiError('SESSION_EXPIRED', 'Unknown or expired session; start again', 404);
    }
    if (ceremonyTypes && !ceremonyTypes.includes(session.ceremonyType)) {
      throw new ApiError('SESSION_EXPIRED', 'Session is not for this ceremony', 400);
    }
    if (session.status === 'expired') {
      throw new ApiError(session.errorCode || 'SESSION_EXPIRED', session.error, 410);
    }
    if (session.status === 'rejected') {
      throw new ApiError(session.errorCode, session.error, 409);
    }
    if (session.status === 'complete') {
      throw new ApiError('SESSION_EXPIRED', 'Session already consumed; start again', 409);
    }
    if (nowSeconds() > session.expiresAt) {
      expireSession(session);
      throw new ApiError(session.errorCode || 'SESSION_EXPIRED', session.error, 410);
    }
    return session;
  }

  function validUsername(username) {
    return (
      typeof username === 'string' &&
      username.trim().length >= 1 &&
      username.trim().length <= 64 &&
      !/[\s:\x00-\x1f\x7f]/.test(username.trim())
    );
  }

  function requireUsername(body) {
    const username = body && typeof body.username === 'string' ? body.username.trim() : '';
    if (!validUsername(username)) {
      throw new ApiError(
        'INVALID_REQUEST',
        'A valid username is required (1-64 chars, no spaces or colons)',
        400
      );
    }
    return username;
  }

  /* ----------------------- pair completion --------------------------- */

  /**
   * Atomically installs the pending passkey+device as the account's one
   * active pair, revoking any previous pair and rotating the recovery code.
   * Neither half is active before this point.
   */
  function completePair(session) {
    const user = findUserById(session.userId);
    const pairId = crypto.randomBytes(16).toString('hex');
    const now = nowSeconds();
    const recoveryCode = generateRecoveryCode();
    const credential = {
      ...session.pendingCredential,
      userId: user.userId,
      username: user.username,
      pairId,
      status: 'active',
      createdAt: now,
      revokedAt: null,
    };
    const device = {
      ...session.pendingDevice,
      userId: user.userId,
      username: user.username,
      pairId,
      status: 'active',
      createdAt: now,
      revokedAt: null,
    };
    store.transact((data) => {
      for (const cred of data.credentials) {
        if (cred.userId === user.userId && cred.status === 'active') {
          cred.status = 'revoked';
          cred.revokedAt = now;
        }
      }
      for (const dev of data.devices) {
        if (dev.userId === user.userId && dev.status === 'active') {
          dev.status = 'revoked';
          dev.revokedAt = now;
        }
      }
      for (const code of data.recoveryCodes) {
        if (code.userId === user.userId && code.status === 'active') {
          // The gate code is consumed by this successful replacement; any
          // other outstanding code is invalidated by the rotation.
          const isGateCode =
            session.gate.type === 'recovery' && code.id === session.gate.recoveryCodeId;
          code.status = isGateCode ? 'used' : 'invalidated';
          code.usedAt = now;
        }
      }
      data.credentials.push(credential);
      data.devices.push(device);
      data.recoveryCodes.push({
        id: crypto.randomBytes(16).toString('hex'),
        userId: user.userId,
        codeHash: hashRecoveryCode(recoveryCode),
        status: 'active',
        createdAt: now,
        usedAt: null,
      });
    });
    session.pendingCredential = null;
    session.pendingDevice = null;
    session.status = 'complete';
    session.recoveryCodePlain = recoveryCode;
    session.recoveryCodeDisclosed = false;
    session.authTokenPlain = createAuthSession(user.userId);
    log.log(
      `[Session] ${session.sessionId.slice(0, 8)} pair registered for ${user.username} ` +
        `(device ${device.deviceId.slice(0, 8)}…, platform ${device.platform})`
    );
    sendToBoth(session, { v: 1, event: 'registration-complete' });
    return { recoveryCode, device };
  }

  function completeLogin(session) {
    session.status = 'complete';
    session.authTokenPlain = createAuthSession(session.userId);
    log.log(
      `[Session] ${session.sessionId.slice(0, 8)} login complete for ${session.username}`
    );
    sendToBoth(session, { v: 1, event: 'login-complete' });
  }

  function maybeComplete(session) {
    if (session.status !== 'pending' || !session.passkeyOk || !session.deviceOk) {
      return false;
    }
    if (session.ceremonyType === 'login') completeLogin(session);
    else completePair(session);
    return true;
  }

  /* ------------------------------ HTTP ------------------------------- */

  app.get('/api/config', (req, res) => {
    const ipAddresses = [];
    const interfaces = os.networkInterfaces();
    for (const name of Object.keys(interfaces)) {
      for (const iface of interfaces[name] || []) {
        if (iface.family === 'IPv4' && !iface.internal) {
          ipAddresses.push({ address: iface.address, name });
        }
      }
    }
    const address = server.listening ? server.address() : null;
    res.json({
      ipAddresses,
      port: address && address.port ? address.port : config.port,
      simulatorEnabled: config.simulatorEnabled,
    });
  });

  async function registrationOptions(req, res, ceremonyType, gate) {
    const username = requireUsername(req.body);
    const { origin, rpId } = requestOriginAndRpId(req);
    const user = ensureUser(username);
    const options = await generateRegistrationOptions({
      rpName: RP_NAME,
      rpID: rpId,
      userName: username,
      userID: Buffer.from(user.userHandle, 'base64url'),
      attestationType: 'direct',
      authenticatorSelection: {
        residentKey: 'required',
        userVerification: 'required',
      },
      supportedAlgorithmIDs: [-7, -257],
      timeout: config.sessionTtlSeconds * 1000,
    });
    const { session, completionToken } = createSession({
      ceremonyType, user, origin, rpId, gate,
    });
    session.c1 = options.challenge;
    const publicKey = {
      ...options,
      user: { ...options.user, id: user.userHandle },
      hints: ['hybrid'], // cross-device only: phone completes the ceremony
    };
    res.json({
      v: 1,
      publicKey,
      sessionId: session.sessionId,
      psk: session.psk,
      origin,
      username,
      ceremonyType,
      enrollmentChallenge: session.enrollmentChallenge,
      completionToken,
      expiresAt: session.expiresAt,
    });
  }

  app.post('/api/register/options', asyncRoute(async (req, res) => {
    const username = requireUsername(req.body);
    const existing = findUserByName(username);
    if (existing && activeCredential(existing.userId) && activeDevice(existing.userId)) {
      // Replacing an active pair must go through the recovery gate, never
      // plain registration.
      throw new ApiError(
        'ACCOUNT_ALREADY_REGISTERED',
        'This account already has a passkey and authorized device. ' +
          'Sign in, or use recovery with your recovery code to replace the pair.',
        409
      );
    }
    await registrationOptions(req, res, 'register', { type: 'none' });
  }));

  app.post('/api/recover/options', asyncRoute(async (req, res) => {
    const username = requireUsername(req.body);
    const user = findUserByName(username);
    const recoveryCode =
      req.body && typeof req.body.recoveryCode === 'string'
        ? req.body.recoveryCode.trim()
        : '';
    let gate = null;
    if (recoveryCode) {
      const record = user ? activeRecoveryCode(user.userId) : null;
      const presented = hashRecoveryCode(recoveryCode);
      if (!record || !timingSafeStringEqual(presented, record.codeHash)) {
        throw new ApiError(
          'RECOVERY_CODE_INVALID',
          'That recovery code is not valid for this account',
          401
        );
      }
      // Not consumed yet: only a successful pair replacement consumes it,
      // so an abandoned recovery attempt does not burn the code.
      gate = { type: 'recovery', recoveryCodeId: record.id };
    } else {
      const auth = authenticate(req);
      if (!auth || !user || auth.user.userId !== user.userId) {
        throw new ApiError(
          'AUTH_REQUIRED',
          'Recovery requires your recovery code or a signed-in session',
          401
        );
      }
      gate = { type: 'auth' };
    }
    await registrationOptions(req, res, 'recover', gate);
  }));

  app.post('/api/register/verify', asyncRoute(async (req, res) => {
    const { sessionId, credential } = req.body || {};
    if (!sessionId || !credential) {
      throw new ApiError('INVALID_REQUEST', 'sessionId and credential are required', 400);
    }
    const session = getPendingSession(sessionId, ['register', 'recover']);
    if (session.passkeyOk) {
      throw new ApiError('SESSION_EXPIRED', 'Passkey step already consumed for this session', 409);
    }
    let verification;
    try {
      verification = await verifyRegistrationResponse({
        response: credential,
        expectedChallenge: session.c1,
        expectedOrigin: session.origin,
        expectedRPID: session.rpId,
        requireUserVerification: true,
      });
    } catch (err) {
      rejectSession(session, 'PASSKEY_VERIFICATION_FAILED', err.message);
      throw new ApiError('PASSKEY_VERIFICATION_FAILED', err.message, 400);
    }
    if (!verification.verified || !verification.registrationInfo) {
      rejectSession(session, 'PASSKEY_VERIFICATION_FAILED', 'Passkey registration verification failed');
      throw new ApiError('PASSKEY_VERIFICATION_FAILED', 'Passkey registration verification failed', 400);
    }
    const info = verification.registrationInfo;
    session.pendingCredential = {
      credentialId: Buffer.from(info.credentialID).toString('base64url'),
      publicKey: Buffer.from(info.credentialPublicKey).toString('base64url'),
      signCount: info.counter || 0,
      be: info.credentialDeviceType === 'multiDevice',
      bs: Boolean(info.credentialBackedUp),
      aaguid: info.aaguid || null,
      transports:
        credential.response && Array.isArray(credential.response.transports) &&
        credential.response.transports.length
          ? credential.response.transports
          : ['hybrid'],
      fmt: info.fmt || null,
    };
    session.passkeyOk = true;
    if (maybeComplete(session)) {
      session.recoveryCodeDisclosed = true;
      const recoveryCode = session.recoveryCodePlain;
      session.recoveryCodePlain = null;
      setAuthCookie(req, res, session.authTokenPlain);
      return res.json({ status: 'complete', recoveryCode });
    }
    return res.status(202).json({
      status: 'awaiting_device',
      errorCode: 'DEVICE_APPROVAL_REQUIRED',
      error: 'Passkey verified; waiting for the authorized device to enroll',
    });
  }));

  app.post('/api/auth/login-options', asyncRoute(async (req, res) => {
    const username = requireUsername(req.body);
    const user = findUserByName(username);
    const credential = user ? activeCredential(user.userId) : null;
    const device = user ? activeDevice(user.userId) : null;
    if (!user || !credential || !device) {
      // Same answer whether the account, passkey or device is missing: a
      // synced passkey alone can never sign in.
      throw new ApiError(
        'NO_AUTHORIZED_DEVICE',
        'No authorized device is bound to this account, so sign-in is refused. ' +
          'Register (or recover) to bind an authorized device.',
        403
      );
    }
    const { origin, rpId } = requestOriginAndRpId(req);
    const options = await generateAuthenticationOptions({
      rpID: rpId,
      allowCredentials: [
        {
          id: Buffer.from(credential.credentialId, 'base64url'),
          transports: ['hybrid'],
        },
      ],
      userVerification: 'required',
      timeout: config.sessionTtlSeconds * 1000,
    });
    const { session, completionToken } = createSession({
      ceremonyType: 'login', user, origin, rpId,
    });
    session.c1 = options.challenge;
    res.json({
      v: 1,
      publicKey: { ...options, hints: ['hybrid'] },
      sessionId: session.sessionId,
      psk: session.psk,
      origin,
      username,
      ceremonyType: 'login',
      matchCode: session.matchCode,
      completionToken,
      expiresAt: session.expiresAt,
    });
  }));

  app.post('/api/auth/verify-assertion', asyncRoute(async (req, res) => {
    const { sessionId, assertion } = req.body || {};
    if (!sessionId || !assertion) {
      throw new ApiError('INVALID_REQUEST', 'sessionId and assertion are required', 400);
    }
    const session = getPendingSession(sessionId, ['login']);
    if (session.passkeyOk) {
      throw new ApiError('SESSION_EXPIRED', 'Passkey step already consumed for this session', 409);
    }
    const credential = activeCredential(session.userId);
    const device = activeDevice(session.userId);
    if (!credential || !device) {
      rejectSession(session, 'NO_AUTHORIZED_DEVICE', 'No authorized device is bound to this account');
      throw new ApiError('NO_AUTHORIZED_DEVICE', 'No authorized device is bound to this account', 403);
    }
    if (assertion.id !== credential.credentialId) {
      rejectSession(
        session, 'PASSKEY_VERIFICATION_FAILED',
        'Assertion credential is not the active paired passkey'
      );
      throw new ApiError(
        'PASSKEY_VERIFICATION_FAILED',
        'Assertion credential is not the active paired passkey',
        400
      );
    }
    let verification;
    try {
      verification = await verifyAuthenticationResponse({
        response: assertion,
        expectedChallenge: session.c1,
        expectedOrigin: session.origin,
        expectedRPID: session.rpId,
        authenticator: {
          credentialID: Buffer.from(credential.credentialId, 'base64url'),
          credentialPublicKey: Buffer.from(credential.publicKey, 'base64url'),
          counter: credential.signCount || 0,
          transports: ['hybrid'],
        },
        requireUserVerification: true,
      });
    } catch (err) {
      rejectSession(session, 'PASSKEY_VERIFICATION_FAILED', err.message);
      throw new ApiError('PASSKEY_VERIFICATION_FAILED', err.message, 400);
    }
    if (!verification.verified) {
      rejectSession(session, 'PASSKEY_VERIFICATION_FAILED', 'Passkey assertion verification failed');
      throw new ApiError('PASSKEY_VERIFICATION_FAILED', 'Passkey assertion verification failed', 400);
    }
    const userHandle =
      assertion.response && assertion.response.userHandle
        ? assertion.response.userHandle
        : null;
    const user = findUserById(session.userId);
    if (userHandle && user && userHandle !== user.userHandle) {
      rejectSession(session, 'PASSKEY_VERIFICATION_FAILED', 'Assertion user handle mismatch');
      throw new ApiError('PASSKEY_VERIFICATION_FAILED', 'Assertion user handle mismatch', 400);
    }
    store.transact((data) => {
      const record = data.credentials.find(
        (c) => c.credentialId === credential.credentialId && c.status === 'active'
      );
      if (record) {
        record.signCount = verification.authenticationInfo.newCounter;
        record.be = verification.authenticationInfo.credentialDeviceType === 'multiDevice';
        record.bs = Boolean(verification.authenticationInfo.credentialBackedUp);
      }
    });
    session.passkeyOk = true;
    if (maybeComplete(session)) {
      setAuthCookie(req, res, session.authTokenPlain);
      return res.json({ status: 'complete' });
    }
    return res.status(202).json({
      status: 'awaiting_device',
      errorCode: 'DEVICE_APPROVAL_REQUIRED',
      error: 'Passkey verified; waiting for approval from the authorized device',
    });
  }));

  app.get('/api/auth/session-status', (req, res) => {
    try {
      const { sessionId, completionToken } = req.query;
      const session = sessions.get(sessionId);
      if (!session) {
        throw new ApiError('SESSION_EXPIRED', 'Unknown or expired session; start again', 404);
      }
      // The completion token (issued only to the browser that started the
      // ceremony) gates status, the one-time recovery code and the auth
      // cookie handoff when the device half finished the ceremony.
      const presented = sha256Hex(Buffer.from(String(completionToken || ''), 'utf8'));
      if (!timingSafeStringEqual(presented, session.completionTokenHash)) {
        throw new ApiError('AUTH_REQUIRED', 'Valid completionToken is required', 401);
      }
      if (session.status === 'pending' && nowSeconds() > session.expiresAt) {
        expireSession(session);
      }
      const body = {
        status:
          session.status === 'pending'
            ? session.passkeyOk && !session.deviceOk
              ? 'awaiting_device'
              : 'pending'
            : session.status,
        ceremonyType: session.ceremonyType,
        username: session.username,
        passkeyOk: session.passkeyOk,
        deviceOk: session.deviceOk,
      };
      if (session.errorCode) {
        body.errorCode = session.errorCode;
        body.error = session.error;
      }
      if (session.status === 'complete') {
        if (session.authTokenPlain) setAuthCookie(req, res, session.authTokenPlain);
        if (session.recoveryCodePlain && !session.recoveryCodeDisclosed) {
          body.recoveryCode = session.recoveryCodePlain;
          session.recoveryCodeDisclosed = true;
          session.recoveryCodePlain = null;
        }
      }
      res.json(body);
    } catch (err) {
      sendError(res, err);
    }
  });

  app.post('/api/devices/revoke', (req, res) => {
    try {
      const { user } = requireAuth(req);
      const device = activeDevice(user.userId);
      const credential = activeCredential(user.userId);
      if (!device || !credential) {
        throw new ApiError('NO_AUTHORIZED_DEVICE', 'No authorized device is bound to this account', 404);
      }
      const requestedId = req.body && req.body.deviceId;
      if (requestedId && requestedId !== device.deviceId) {
        throw new ApiError('DEVICE_REVOKED', 'That device is not the active authorized device', 404);
      }
      const now = nowSeconds();
      store.transact((data) => {
        for (const cred of data.credentials) {
          if (cred.userId === user.userId && cred.status === 'active') {
            cred.status = 'revoked';
            cred.revokedAt = now;
          }
        }
        for (const dev of data.devices) {
          if (dev.userId === user.userId && dev.status === 'active') {
            dev.status = 'revoked';
            dev.revokedAt = now;
          }
        }
        for (const code of data.recoveryCodes) {
          if (code.userId === user.userId && code.status === 'active') {
            code.status = 'invalidated';
            code.usedAt = now;
          }
        }
        data.authSessions = data.authSessions.filter((s) => s.userId !== user.userId);
      });
      // In-flight ceremonies for this account are void.
      for (const session of sessions.values()) {
        if (session.userId === user.userId && session.status === 'pending') {
          rejectSession(session, 'DEVICE_REVOKED', 'The authorized device was revoked');
        }
      }
      clearAuthCookie(res);
      log.log(`[Devices] Pair revoked for ${user.username}`);
      res.json({ status: 'revoked' });
    } catch (err) {
      sendError(res, err);
    }
  });

  app.post('/api/auth/logout', (req, res) => {
    const token = parseCookies(req)[AUTH_COOKIE];
    if (token) {
      const tokenHash = sha256Hex(Buffer.from(token, 'utf8'));
      store.transact((data) => {
        data.authSessions = data.authSessions.filter((s) => s.tokenHash !== tokenHash);
      });
    }
    clearAuthCookie(res);
    res.json({ status: 'logged_out' });
  });

  app.get('/api/auth/me', (req, res) => {
    try {
      const { user } = requireAuth(req);
      const device = activeDevice(user.userId);
      const credential = activeCredential(user.userId);
      res.json({
        username: user.username,
        userId: user.userId,
        device: device
          ? {
              deviceId: device.deviceId,
              platform: device.platform,
              name: device.name,
              model: device.model,
              attestationType: device.attestationType,
              securityLevel: device.securityLevel,
              status: device.status,
              createdAt: device.createdAt,
            }
          : null,
        credential: credential
          ? {
              credentialId: credential.credentialId,
              be: credential.be,
              bs: credential.bs,
              aaguid: credential.aaguid,
              status: credential.status,
              createdAt: credential.createdAt,
            }
          : null,
      });
    } catch (err) {
      sendError(res, err);
    }
  });

  app.use('/api', (req, res) => {
    res.status(404).json({
      errorCode: 'NOT_FOUND',
      error: `No such API endpoint: ${req.method} ${req.path}`,
    });
  });

  // JSON body parse errors etc. still answer in the contract error shape.
  app.use((err, req, res, next) => {
    if (res.headersSent) return next(err);
    sendError(
      res,
      err.type === 'entity.parse.failed' || err instanceof SyntaxError
        ? new ApiError('INVALID_REQUEST', 'Request body is not valid JSON', 400)
        : err
    );
  });

  /* --------------------------- WebSocket ----------------------------- */

  const server = http.createServer(app);
  const wss = new WebSocket.Server({ noServer: true });

  server.on('upgrade', (request, socket, head) => {
    const pathname = request.url.split('?')[0];
    if (pathname.startsWith('/tunnel/')) {
      wss.handleUpgrade(request, socket, head, (ws) => {
        wss.emit('connection', ws, request);
      });
    } else {
      socket.destroy();
    }
  });

  function wsSend(ws, obj) {
    if (ws && ws.readyState === WebSocket.OPEN) {
      ws.send(JSON.stringify(obj));
    }
  }

  function sendToBoth(session, obj) {
    wsSend(session.browserSocket, obj);
    wsSend(session.mobileSocket, obj);
  }

  function sendPeerStatus(session) {
    sendToBoth(session, {
      v: 1,
      event: 'peer-status',
      browserConnected: Boolean(
        session.browserSocket && session.browserSocket.readyState === WebSocket.OPEN
      ),
      mobileConnected: Boolean(
        session.mobileSocket && session.mobileSocket.readyState === WebSocket.OPEN
      ),
    });
  }

  function sessionInfo(session) {
    const info = {
      v: 1,
      event: 'session-info',
      sessionId: session.sessionId,
      ceremonyType: session.ceremonyType,
      username: session.username,
      origin: session.origin,
      c1: session.c1,
    };
    if (session.ceremonyType === 'login') {
      info.c2 = session.c2;
      info.matchCode = session.matchCode;
    } else {
      info.enrollmentChallenge = session.enrollmentChallenge;
    }
    return info;
  }

  function validateDeviceEnrollPayload(payload, session) {
    const bad = (msg) => new ApiError('INVALID_REQUEST', msg, 400);
    if (payload.v !== 1) throw bad('device-enroll requires v:1');
    if (payload.sessionId !== session.sessionId) throw bad('device-enroll sessionId mismatch');
    if (!attestation.PLATFORMS.includes(payload.platform)) {
      throw bad(`platform must be one of ${attestation.PLATFORMS.join('|')}`);
    }
    if (!attestation.ATTESTATION_TYPES.includes(payload.attestationType)) {
      throw bad(`attestationType must be one of ${attestation.ATTESTATION_TYPES.join('|')}`);
    }
    if (!attestation.SECURITY_LEVELS.includes(payload.securityLevel)) {
      throw bad(`securityLevel must be one of ${attestation.SECURITY_LEVELS.join('|')}`);
    }
    let devicePublicKey;
    try {
      devicePublicKey = approval.parseDevicePublicKey(payload.devicePublicKey);
    } catch (err) {
      throw bad(err.message);
    }
    return devicePublicKey;
  }

  function handleDeviceEnroll(session, ws, payload) {
    if (session.ceremonyType === 'login') {
      throw new ApiError('INVALID_REQUEST', 'device-enroll is not valid during login', 400);
    }
    if (session.status !== 'pending') {
      // Replay / late enrollment: tell the sender, leave the session alone.
      wsSend(ws, {
        v: 1, event: 'session-error',
        errorCode: session.errorCode || 'SESSION_EXPIRED',
        error: session.error || 'Session already consumed',
      });
      return;
    }
    if (session.deviceOk) {
      wsSend(ws, {
        v: 1, event: 'session-error', errorCode: 'SESSION_EXPIRED',
        error: 'Device already enrolled for this session (enrollment challenge is one-time)',
      });
      return;
    }
    try {
      const devicePublicKey = validateDeviceEnrollPayload(payload, session);
      const attested = attestation.verifyEnrollmentAttestation({
        payload,
        enrollmentChallengeHex: session.enrollmentChallenge,
        config,
      });
      // Client may propose a deviceId (simulator); the server-assigned /
      // confirmed value is echoed in device-enrolled and is authoritative.
      let deviceId =
        typeof payload.deviceId === 'string' &&
        /^[A-Za-z0-9_-]{8,128}$/.test(payload.deviceId) &&
        !db().devices.some((d) => d.deviceId === payload.deviceId)
          ? payload.deviceId
          : crypto.randomBytes(16).toString('hex');
      session.pendingDevice = {
        deviceId,
        platform: payload.platform,
        publicKey: devicePublicKey,
        attestationType: payload.attestationType,
        securityLevel: payload.securityLevel,
        name: typeof payload.name === 'string' ? payload.name.slice(0, 128) : null,
        model: typeof payload.model === 'string' ? payload.model.slice(0, 128) : null,
        attestKeyId: attested.attestKeyId || null,
        attestPublicKey: attested.attestPublicKey || null,
        attestCounter: attested.attestCounter || 0,
        environment: attested.environment || null,
      };
      session.deviceOk = true;
      log.log(
        `[Session] ${session.sessionId.slice(0, 8)} device enrolled ` +
          `(${payload.platform}/${payload.attestationType}) for ${session.username}`
      );
      sendToBoth(session, { v: 1, event: 'device-enrolled', deviceId });
      maybeComplete(session);
    } catch (err) {
      const apiErr =
        err instanceof ApiError
          ? err
          : new ApiError('ATTESTATION_INVALID', err.message, 403);
      rejectSession(session, apiErr.errorCode, apiErr.message);
    }
  }

  function handleDeviceApproval(session, ws, payload) {
    if (session.ceremonyType !== 'login') {
      throw new ApiError('INVALID_REQUEST', 'device-approval is only valid during login', 400);
    }
    if (session.status !== 'pending' || session.deviceOk) {
      // Replay of a consumed approval (C2 is one-time). Report to the
      // sender only; a duplicate must not kill a login that is still
      // waiting for its passkey half.
      wsSend(ws, {
        v: 1, event: 'session-error',
        errorCode: session.status === 'rejected' ? session.errorCode : 'SESSION_EXPIRED',
        error:
          session.status === 'rejected'
            ? session.error
            : 'Approval already consumed for this session (challenge is one-time)',
      });
      return;
    }
    try {
      const bad = (msg) => new ApiError('INVALID_REQUEST', msg, 400);
      if (payload.v !== 1) throw bad('device-approval requires v:1');
      if (payload.sessionId !== session.sessionId) throw bad('device-approval sessionId mismatch');
      if (!attestation.PLATFORMS.includes(payload.platform)) {
        throw bad(`platform must be one of ${attestation.PLATFORMS.join('|')}`);
      }
      if (!Number.isInteger(payload.timestamp)) throw bad('timestamp must be Unix seconds');
      if (typeof payload.matchCode !== 'string' || !/^\d{2}$/.test(payload.matchCode)) {
        throw bad('matchCode must be a 2-digit string');
      }
      if (typeof payload.signature !== 'string' || !payload.signature) {
        throw bad('signature is required');
      }

      const device = activeDevice(session.userId);
      if (!device) {
        throw new ApiError(
          'NO_AUTHORIZED_DEVICE',
          'No authorized device is bound to this account',
          403
        );
      }
      if (payload.deviceId && payload.deviceId !== device.deviceId) {
        throw new ApiError(
          'DEVICE_REVOKED',
          'Approving device is not the active authorized device (revoked or replaced)',
          403
        );
      }
      if (payload.matchCode !== session.matchCode) {
        throw new ApiError(
          'MATCH_CODE_MISMATCH',
          'The match code selected on the device did not match the browser code',
          403
        );
      }
      if (Math.abs(nowSeconds() - payload.timestamp) > config.sessionTtlSeconds) {
        throw new ApiError(
          'SESSION_EXPIRED',
          'Approval timestamp is outside the allowed window',
          410
        );
      }
      // Simulator-flag / reserved-Android eligibility before signature work,
      // so those rejections are explicit rather than signature failures.
      attestation.checkApprovalAttestationEligibility({ payload, device, config });

      const fields = {
        c1: session.c1,
        c2: session.c2,
        sessionId: session.sessionId,
        origin: session.origin,
        timestamp: payload.timestamp,
      };
      const signatureOk = approval.verifyApprovalSignature({
        devicePublicKey: device.publicKey,
        signatureBase64url: payload.signature,
        fields,
      });
      if (!signatureOk) {
        throw new ApiError(
          'DEVICE_SIGNATURE_INVALID',
          'Authorized-device signature verification failed',
          403
        );
      }
      const { newCounter } = attestation.verifyApprovalAttestation({
        payload,
        device,
        digest: approval.approvalDigest(fields),
        config,
      });
      if (newCounter !== null) {
        store.transact((data) => {
          const record = data.devices.find(
            (d) => d.deviceId === device.deviceId && d.status === 'active'
          );
          if (record) record.attestCounter = newCounter;
        });
      }
      session.deviceOk = true;
      log.log(
        `[Session] ${session.sessionId.slice(0, 8)} device approval accepted ` +
          `(${device.platform}) for ${session.username}`
      );
      sendToBoth(session, { v: 1, event: 'device-approval-received' });
      maybeComplete(session);
    } catch (err) {
      const apiErr =
        err instanceof ApiError
          ? err
          : new ApiError('DEVICE_SIGNATURE_INVALID', err.message, 403);
      rejectSession(session, apiErr.errorCode, apiErr.message);
    }
  }

  wss.on('connection', (ws, request) => {
    const [pathname, query = ''] = request.url.split('?');
    const sessionId = pathname.split('/')[2];
    const params = new URLSearchParams(query);
    const role = params.get('role');
    const deviceType = params.get('device-type');
    const session = sessions.get(sessionId);
    if (!session || (role !== 'browser' && role !== 'mobile')) {
      ws.close(1008, 'Unknown session or role');
      return;
    }
    log.log(
      `[Tunnel] ${role} connected to session ${sessionId.slice(0, 8)}` +
        (deviceType ? ` (device-type=${deviceType})` : '')
    );
    if (role === 'browser') {
      session.browserSocket = ws;
    } else {
      session.mobileSocket = ws;
      session.mobileDeviceType = deviceType;
      wsSend(ws, sessionInfo(session));
    }
    sendPeerStatus(session);

    ws.on('message', (message) => {
      let payload;
      try {
        payload = JSON.parse(message.toString());
      } catch (e) {
        return; // ignore malformed frames
      }
      try {
        if (role === 'mobile' && payload.event === 'device-enroll') {
          handleDeviceEnroll(session, ws, payload);
        } else if (role === 'mobile' && payload.event === 'device-approval') {
          handleDeviceApproval(session, ws, payload);
        } else if (payload.event === 'relay' || payload.ciphertext) {
          // Legacy encrypted relay: opaque forwarding only. It cannot
          // affect the ceremony state machine; device events above are
          // authoritative.
          const target = role === 'browser' ? session.mobileSocket : session.browserSocket;
          if (target && target.readyState === WebSocket.OPEN) {
            target.send(JSON.stringify(payload));
          } else {
            wsSend(ws, { v: 1, event: 'error', error: 'Peer is disconnected' });
          }
        }
        // Unknown events (including legacy proximity events) are ignored:
        // proximity is performed by the system hybrid ceremony, not here.
      } catch (err) {
        const apiErr =
          err instanceof ApiError
            ? err
            : new ApiError('INVALID_REQUEST', err.message, 400);
        wsSend(ws, {
          v: 1, event: 'session-error',
          errorCode: apiErr.errorCode, error: apiErr.message,
        });
      }
    });

    ws.on('close', () => {
      if (session.browserSocket === ws) session.browserSocket = null;
      if (session.mobileSocket === ws) session.mobileSocket = null;
      sendPeerStatus(session);
    });
  });

  function close() {
    for (const session of [...sessions.values()]) destroySession(session);
    for (const client of wss.clients) {
      try { client.terminate(); } catch (e) { /* already gone */ }
    }
    return new Promise((resolve) => {
      if (!server.listening) return resolve();
      server.close(() => resolve());
      if (server.closeAllConnections) server.closeAllConnections();
    });
  }

  return { app, server, wss, store, config, sessions, close };
}

if (require.main === module) {
  const { server, config } = createServer();
  server.listen(config.port, () => {
    console.log('\n======================================================');
    console.log(' Dual-signature Passkey RP & Tunnel Server running on:');
    console.log(` - Browser Portal: http://localhost:${config.port}`);
    console.log(` - Mobile Simulator: http://localhost:${config.port}/mobile`);
    console.log(
      ` - Simulator device: ${config.simulatorEnabled ? 'ENABLED (development only)' : 'disabled'}`
    );
    console.log(
      ` - App Attest: ${config.appAttest.teamId && config.appAttest.bundleId
        ? `configured (${config.appAttest.teamId}.${config.appAttest.bundleId})`
        : 'NOT configured (set APP_ATTEST_TEAM_ID / APP_ATTEST_BUNDLE_ID)'}`
    );
    console.log('======================================================\n');
  });
}

module.exports = { createServer, resolveConfig };
