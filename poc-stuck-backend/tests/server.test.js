'use strict';

process.env.NODE_ENV = 'test';
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const cryptoHelper = require('../cryptoHelper');
const { JsonStore } = require('../lib/store');
const {
  SoftwarePasskey,
  SoftwareDevice,
  startTestServer,
  httpRequest,
  connectWs,
  mobileWs,
  browserWs,
  registerPair,
  login,
} = require('./helpers');

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/* Legacy unit tests, kept: the AES-256-GCM tunnel helper still ships. */
describe('E2EE Cryptography Helper (AES-256-GCM)', () => {
  const psk = crypto.randomBytes(32).toString('hex');

  test('should encrypt and decrypt a message successfully', () => {
    const secretMessage = 'fido2-assertion-challenge-options';
    const encrypted = cryptoHelper.encrypt(secretMessage, psk);
    expect(encrypted).toHaveProperty('iv');
    expect(encrypted).toHaveProperty('tag');
    expect(encrypted).toHaveProperty('ciphertext');
    expect(cryptoHelper.decrypt(encrypted, psk)).toBe(secretMessage);
  });

  test('should throw error when decrypting with incorrect PSK', () => {
    const encrypted = cryptoHelper.encrypt('sensitive-data', psk);
    const badPsk = crypto.randomBytes(32).toString('hex');
    expect(() => cryptoHelper.decrypt(encrypted, badPsk)).toThrow();
  });

  test('should throw error when encrypted payload is tampered', () => {
    const encrypted = cryptoHelper.encrypt('sensitive-data', psk);
    const tampered = {
      ...encrypted,
      ciphertext: encrypted.ciphertext.substring(0, encrypted.ciphertext.length - 2) + '00',
    };
    expect(() => cryptoHelper.decrypt(tampered, psk)).toThrow();
  });
});

describe('JSON atomic store', () => {
  test('migrates legacy format, revoking unpaired credentials', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'store-test-'));
    const dbPath = path.join(dir, 'db.json');
    fs.writeFileSync(
      dbPath,
      JSON.stringify({
        users: {},
        credentials: {
          alice: {
            credentialID: Buffer.from('legacy-cred').toString('base64'),
            publicKey: Buffer.from('legacy-key').toString('base64'),
            counter: 3,
          },
        },
      })
    );
    const store = new JsonStore(dbPath);
    expect(Array.isArray(store.data.users)).toBe(true);
    expect(store.data.users[0].username).toBe('alice');
    expect(store.data.credentials[0].status).toBe('revoked');
    expect(store.data.devices).toEqual([]);
    // Atomic save leaves no temp files behind and valid JSON on disk.
    store.transact((data) => data.users.push({ userId: 'x', username: 'bob' }));
    expect(fs.readdirSync(dir)).toEqual(['db.json']);
    expect(JSON.parse(fs.readFileSync(dbPath, 'utf8')).users).toHaveLength(2);
    fs.rmSync(dir, { recursive: true, force: true });
  });
});

describe('Dual-signature backend (simulator enabled)', () => {
  let ctx;
  let alice; // {passkey, device, recoveryCode, cookie}

  beforeAll(async () => {
    ctx = await startTestServer({ simulatorEnabled: true });
  });
  afterAll(async () => {
    await ctx.shutdown();
  });

  test('GET /api/config reports simulatorEnabled', async () => {
    const res = await httpRequest(ctx.base, 'GET', '/api/config');
    expect(res.status).toBe(200);
    expect(res.json.simulatorEnabled).toBe(true);
    expect(Array.isArray(res.json.ipAddresses)).toBe(true);
    expect(res.json.port).toBe(ctx.port);
  });

  test('login with no authorized device is refused (NO_AUTHORIZED_DEVICE)', async () => {
    const res = await httpRequest(ctx.base, 'POST', '/api/auth/login-options', {
      body: { username: 'nobody' },
    });
    expect(res.status).toBe(403);
    expect(res.json.errorCode).toBe('NO_AUTHORIZED_DEVICE');
  });

  test('paired registration, passkey first: awaiting device, then complete', async () => {
    const passkey = new SoftwarePasskey();
    const device = new SoftwareDevice();
    const optionsRes = await httpRequest(ctx.base, 'POST', '/api/register/options', {
      body: { username: 'alice' },
    });
    expect(optionsRes.status).toBe(200);
    const options = optionsRes.json;
    expect(options.v).toBe(1);
    expect(options.ceremonyType).toBe('register');
    expect(options.publicKey.hints).toEqual(['hybrid']);
    expect(options.publicKey.authenticatorSelection.residentKey).toBe('required');
    expect(options.publicKey.authenticatorSelection.userVerification).toBe('required');
    expect(options.sessionId).toMatch(/^[0-9a-f]{32}$/);
    expect(options.psk).toMatch(/^[0-9a-f]{64}$/);
    expect(options.enrollmentChallenge).toMatch(/^[0-9a-f]{64}$/);
    expect(options.completionToken).toBeTruthy();
    expect(options.expiresAt).toBeGreaterThan(Math.floor(Date.now() / 1000));

    const browser = browserWs(ctx, options.sessionId);
    const mobile = mobileWs(ctx, options.sessionId);
    await Promise.all([browser.opened, mobile.opened]);
    const sessionInfo = await mobile.nextEvent('session-info');
    expect(sessionInfo.ceremonyType).toBe('register');
    expect(sessionInfo.username).toBe('alice');
    expect(sessionInfo.enrollmentChallenge).toBe(options.enrollmentChallenge);
    expect(sessionInfo.c2).toBeUndefined();
    expect(sessionInfo.matchCode).toBeUndefined();

    const verifyRes = await httpRequest(ctx.base, 'POST', '/api/register/verify', {
      body: {
        sessionId: options.sessionId,
        credential: passkey.registration({
          challenge: options.publicKey.challenge,
          origin: ctx.origin,
          rpId: ctx.rpId,
          userHandle: options.publicKey.user.id,
        }),
      },
    });
    // Passkey alone does not complete registration.
    expect(verifyRes.status).toBe(202);
    expect(verifyRes.json.status).toBe('awaiting_device');
    expect(verifyRes.json.errorCode).toBe('DEVICE_APPROVAL_REQUIRED');
    expect(verifyRes.cookie).toBeNull();

    const awaiting = await httpRequest(
      ctx.base, 'GET',
      `/api/auth/session-status?sessionId=${options.sessionId}&completionToken=${options.completionToken}`
    );
    expect(awaiting.json.status).toBe('awaiting_device');
    expect(awaiting.json.passkeyOk).toBe(true);
    expect(awaiting.json.deviceOk).toBe(false);

    mobile.send(device.enrollPayload(options.sessionId));
    const enrolled = await browser.nextEvent('device-enrolled');
    expect(enrolled.deviceId).toBe(device.deviceId);
    await browser.nextEvent('registration-complete');

    const status = await httpRequest(
      ctx.base, 'GET',
      `/api/auth/session-status?sessionId=${options.sessionId}&completionToken=${options.completionToken}`
    );
    expect(status.json.status).toBe('complete');
    expect(status.json.recoveryCode).toMatch(/^[A-Z2-9]{4}(-[A-Z2-9]{4}){3}$/);
    expect(status.cookie).toMatch(/^auth_token=/);

    // Recovery code is disclosed exactly once.
    const again = await httpRequest(
      ctx.base, 'GET',
      `/api/auth/session-status?sessionId=${options.sessionId}&completionToken=${options.completionToken}`
    );
    expect(again.json.status).toBe('complete');
    expect(again.json.recoveryCode).toBeUndefined();

    const me = await httpRequest(ctx.base, 'GET', '/api/auth/me', { cookie: status.cookie });
    expect(me.status).toBe(200);
    expect(me.json.username).toBe('alice');
    expect(me.json.device.deviceId).toBe(device.deviceId);
    expect(me.json.device.platform).toBe('simulator');
    expect(me.json.credential.be).toBe(true);
    expect(me.json.credential.bs).toBe(true);

    alice = { passkey, device, recoveryCode: status.json.recoveryCode, cookie: status.cookie };
    browser.close();
    mobile.close();
  });

  test('paired registration, device first: HTTP verify completes with recovery code', async () => {
    const result = await registerPair(ctx, 'bob', { order: 'device-first' });
    expect(result.verifyRes.status).toBe(200);
    expect(result.verifyRes.json.status).toBe('complete');
    expect(result.recoveryCode).toBeTruthy();
    expect(result.cookie).toMatch(/^auth_token=/);
    // Already disclosed in the HTTP response: not repeated by session-status.
    expect(result.statusRes.json.status).toBe('complete');
    expect(result.statusRes.json.recoveryCode).toBeUndefined();

    const db = JSON.parse(fs.readFileSync(ctx.dbPath, 'utf8'));
    const bob = db.users.find((u) => u.username === 'bob');
    expect(db.credentials.filter((c) => c.userId === bob.userId && c.status === 'active'))
      .toHaveLength(1);
    expect(db.devices.filter((d) => d.userId === bob.userId && d.status === 'active'))
      .toHaveLength(1);
    // Recovery code stored only as a hash; auth token only as a hash.
    expect(JSON.stringify(db)).not.toContain(result.recoveryCode.replace(/-/g, ''));
    expect(db.recoveryCodes[0].codeHash).toMatch(/^[0-9a-f]{64}$/);
    expect(db.authSessions.every((s) => /^[0-9a-f]{64}$/.test(s.tokenHash))).toBe(true);
  });

  test('plain registration for an account with an active pair is rejected', async () => {
    const res = await httpRequest(ctx.base, 'POST', '/api/register/options', {
      body: { username: 'alice' },
    });
    expect(res.status).toBe(409);
    expect(res.json.errorCode).toBe('ACCOUNT_ALREADY_REGISTERED');
  });

  test('dual login, passkey first: passkey-only awaits device approval', async () => {
    const optionsRes = await httpRequest(ctx.base, 'POST', '/api/auth/login-options', {
      body: { username: 'alice' },
    });
    expect(optionsRes.status).toBe(200);
    const options = optionsRes.json;
    expect(options.ceremonyType).toBe('login');
    expect(options.publicKey.hints).toEqual(['hybrid']);
    expect(options.publicKey.allowCredentials).toHaveLength(1);
    expect(options.publicKey.allowCredentials[0].id).toBe(alice.passkey.credentialIdB64url);
    expect(options.publicKey.allowCredentials[0].transports).toEqual(['hybrid']);
    expect(options.matchCode).toMatch(/^\d{2}$/);

    const browser = browserWs(ctx, options.sessionId);
    const mobile = mobileWs(ctx, options.sessionId);
    await Promise.all([browser.opened, mobile.opened]);
    const sessionInfo = await mobile.nextEvent('session-info');
    expect(sessionInfo.c1).toBe(options.publicKey.challenge);
    expect(sessionInfo.c2).toMatch(/^[0-9a-f]{64}$/);
    expect(sessionInfo.matchCode).toBe(options.matchCode);
    expect(sessionInfo.enrollmentChallenge).toBeUndefined();

    const verifyRes = await httpRequest(ctx.base, 'POST', '/api/auth/verify-assertion', {
      body: {
        sessionId: options.sessionId,
        assertion: alice.passkey.assertion({
          challenge: options.publicKey.challenge,
          origin: ctx.origin,
          rpId: ctx.rpId,
        }),
      },
    });
    // Synced passkey alone is not enough.
    expect(verifyRes.status).toBe(202);
    expect(verifyRes.json.errorCode).toBe('DEVICE_APPROVAL_REQUIRED');
    expect(verifyRes.cookie).toBeNull();

    const awaiting = await httpRequest(
      ctx.base, 'GET',
      `/api/auth/session-status?sessionId=${options.sessionId}&completionToken=${options.completionToken}`
    );
    expect(awaiting.json.status).toBe('awaiting_device');

    mobile.send(
      alice.device.approvalPayload({
        sessionId: options.sessionId,
        c1: sessionInfo.c1,
        c2: sessionInfo.c2,
        origin: sessionInfo.origin,
        matchCode: options.matchCode,
      })
    );
    await browser.nextEvent('device-approval-received');
    await browser.nextEvent('login-complete');

    const status = await httpRequest(
      ctx.base, 'GET',
      `/api/auth/session-status?sessionId=${options.sessionId}&completionToken=${options.completionToken}`
    );
    expect(status.json.status).toBe('complete');
    expect(status.cookie).toMatch(/^auth_token=/);
    const me = await httpRequest(ctx.base, 'GET', '/api/auth/me', { cookie: status.cookie });
    expect(me.json.username).toBe('alice');
    browser.close();
    mobile.close();
  });

  test('dual login, device first: HTTP verify completes', async () => {
    const result = await login(ctx, 'alice', {
      passkey: alice.passkey,
      device: alice.device,
      order: 'device-first',
    });
    expect(result.verifyRes.status).toBe(200);
    expect(result.verifyRes.json.status).toBe('complete');
    expect(result.cookie).toMatch(/^auth_token=/);
    expect(result.statusRes.json.status).toBe('complete');
  });

  test('wrong device signature is rejected (DEVICE_SIGNATURE_INVALID)', async () => {
    const options = (
      await httpRequest(ctx.base, 'POST', '/api/auth/login-options', {
        body: { username: 'alice' },
      })
    ).json;
    const mobile = mobileWs(ctx, options.sessionId);
    await mobile.opened;
    const sessionInfo = await mobile.nextEvent('session-info');
    const impostor = new SoftwareDevice();
    // Signed by the wrong key, but claiming the bound deviceId.
    mobile.send(
      impostor.approvalPayload({
        sessionId: options.sessionId,
        c1: sessionInfo.c1,
        c2: sessionInfo.c2,
        origin: sessionInfo.origin,
        matchCode: options.matchCode,
        deviceId: alice.device.deviceId,
      })
    );
    const err = await mobile.nextEvent('session-error');
    expect(err.errorCode).toBe('DEVICE_SIGNATURE_INVALID');
    const status = await httpRequest(
      ctx.base, 'GET',
      `/api/auth/session-status?sessionId=${options.sessionId}&completionToken=${options.completionToken}`
    );
    expect(status.json.status).toBe('rejected');
    expect(status.json.errorCode).toBe('DEVICE_SIGNATURE_INVALID');
    mobile.close();
  });

  test('match code mismatch is rejected (MATCH_CODE_MISMATCH)', async () => {
    const options = (
      await httpRequest(ctx.base, 'POST', '/api/auth/login-options', {
        body: { username: 'alice' },
      })
    ).json;
    const mobile = mobileWs(ctx, options.sessionId);
    await mobile.opened;
    const sessionInfo = await mobile.nextEvent('session-info');
    const wrongCode = options.matchCode === '00' ? '01' : '00';
    mobile.send(
      alice.device.approvalPayload({
        sessionId: options.sessionId,
        c1: sessionInfo.c1,
        c2: sessionInfo.c2,
        origin: sessionInfo.origin,
        matchCode: wrongCode,
      })
    );
    const err = await mobile.nextEvent('session-error');
    expect(err.errorCode).toBe('MATCH_CODE_MISMATCH');
    mobile.close();
  });

  test('approval replay is rejected; C2 is one-time', async () => {
    const options = (
      await httpRequest(ctx.base, 'POST', '/api/auth/login-options', {
        body: { username: 'alice' },
      })
    ).json;
    const mobile = mobileWs(ctx, options.sessionId);
    await mobile.opened;
    const sessionInfo = await mobile.nextEvent('session-info');
    const payload = alice.device.approvalPayload({
      sessionId: options.sessionId,
      c1: sessionInfo.c1,
      c2: sessionInfo.c2,
      origin: sessionInfo.origin,
      matchCode: options.matchCode,
    });
    mobile.send(payload);
    await mobile.nextEvent('device-approval-received');
    // Exact replay before the passkey half: consumed challenge.
    mobile.send(payload);
    const replayErr = await mobile.nextEvent('session-error');
    expect(replayErr.errorCode).toBe('SESSION_EXPIRED');
    // The legitimate login can still finish via the passkey half.
    const verifyRes = await httpRequest(ctx.base, 'POST', '/api/auth/verify-assertion', {
      body: {
        sessionId: options.sessionId,
        assertion: alice.passkey.assertion({
          challenge: options.publicKey.challenge,
          origin: ctx.origin,
          rpId: ctx.rpId,
        }),
      },
    });
    expect(verifyRes.status).toBe(200);
    expect(verifyRes.json.status).toBe('complete');
    // Replay after completion is also rejected.
    mobile.send(payload);
    const afterErr = await mobile.nextEvent('session-error');
    expect(afterErr.errorCode).toBe('SESSION_EXPIRED');
    mobile.close();
  });

  test('stale approval timestamp is rejected', async () => {
    const options = (
      await httpRequest(ctx.base, 'POST', '/api/auth/login-options', {
        body: { username: 'alice' },
      })
    ).json;
    const mobile = mobileWs(ctx, options.sessionId);
    await mobile.opened;
    const sessionInfo = await mobile.nextEvent('session-info');
    mobile.send(
      alice.device.approvalPayload({
        sessionId: options.sessionId,
        c1: sessionInfo.c1,
        c2: sessionInfo.c2,
        origin: sessionInfo.origin,
        matchCode: options.matchCode,
        timestamp: Math.floor(Date.now() / 1000) - 1000,
      })
    );
    const err = await mobile.nextEvent('session-error');
    expect(err.errorCode).toBe('SESSION_EXPIRED');
    mobile.close();
  });

  test('passkey assertion cannot be replayed into a new session', async () => {
    const first = (
      await httpRequest(ctx.base, 'POST', '/api/auth/login-options', {
        body: { username: 'alice' },
      })
    ).json;
    const assertion = alice.passkey.assertion({
      challenge: first.publicKey.challenge,
      origin: ctx.origin,
      rpId: ctx.rpId,
    });
    const second = (
      await httpRequest(ctx.base, 'POST', '/api/auth/login-options', {
        body: { username: 'alice' },
      })
    ).json;
    const res = await httpRequest(ctx.base, 'POST', '/api/auth/verify-assertion', {
      body: { sessionId: second.sessionId, assertion },
    });
    expect(res.status).toBe(400);
    expect(res.json.errorCode).toBe('PASSKEY_VERIFICATION_FAILED');
  });

  test('session-status requires the completion token', async () => {
    const options = (
      await httpRequest(ctx.base, 'POST', '/api/auth/login-options', {
        body: { username: 'alice' },
      })
    ).json;
    const wrong = await httpRequest(
      ctx.base, 'GET',
      `/api/auth/session-status?sessionId=${options.sessionId}&completionToken=${'0'.repeat(64)}`
    );
    expect(wrong.status).toBe(401);
    expect(wrong.json.errorCode).toBe('AUTH_REQUIRED');
    const unknown = await httpRequest(
      ctx.base, 'GET',
      `/api/auth/session-status?sessionId=${'f'.repeat(32)}&completionToken=x`
    );
    expect(unknown.status).toBe(404);
    expect(unknown.json.errorCode).toBe('SESSION_EXPIRED');
  });

  test('recovery: code gate, rotation, old pair fully revoked', async () => {
    const carol = await registerPair(ctx, 'carol', {});
    const oldRecoveryCode = carol.recoveryCode;

    const wrongCode = await httpRequest(ctx.base, 'POST', '/api/recover/options', {
      body: { username: 'carol', recoveryCode: 'AAAA-BBBB-CCCC-DDDD' },
    });
    expect(wrongCode.status).toBe(401);
    expect(wrongCode.json.errorCode).toBe('RECOVERY_CODE_INVALID');

    const noGate = await httpRequest(ctx.base, 'POST', '/api/recover/options', {
      body: { username: 'carol' },
    });
    expect(noGate.status).toBe(401);
    expect(noGate.json.errorCode).toBe('AUTH_REQUIRED');

    // Starting recovery does not consume the code until replacement succeeds.
    const abandoned = await httpRequest(ctx.base, 'POST', '/api/recover/options', {
      body: { username: 'carol', recoveryCode: oldRecoveryCode },
    });
    expect(abandoned.status).toBe(200);
    expect(abandoned.json.ceremonyType).toBe('recover');

    const optionsRes = await httpRequest(ctx.base, 'POST', '/api/recover/options', {
      body: { username: 'carol', recoveryCode: oldRecoveryCode.toLowerCase() },
    });
    expect(optionsRes.status).toBe(200);
    const options = optionsRes.json;

    const newPasskey = new SoftwarePasskey();
    const newDevice = new SoftwareDevice();
    const mobile = mobileWs(ctx, options.sessionId);
    await mobile.opened;
    await mobile.nextEvent('session-info');
    const verifyRes = await httpRequest(ctx.base, 'POST', '/api/register/verify', {
      body: {
        sessionId: options.sessionId,
        credential: newPasskey.registration({
          challenge: options.publicKey.challenge,
          origin: ctx.origin,
          rpId: ctx.rpId,
          userHandle: options.publicKey.user.id,
        }),
      },
    });
    expect(verifyRes.status).toBe(202);
    mobile.send(newDevice.enrollPayload(options.sessionId));
    await mobile.nextEvent('device-enrolled');
    const status = await httpRequest(
      ctx.base, 'GET',
      `/api/auth/session-status?sessionId=${options.sessionId}&completionToken=${options.completionToken}`
    );
    expect(status.json.status).toBe('complete');
    const newRecoveryCode = status.json.recoveryCode;
    expect(newRecoveryCode).toBeTruthy();
    expect(newRecoveryCode).not.toBe(oldRecoveryCode);
    mobile.close();

    // Old code is dead after rotation.
    const oldCodeAgain = await httpRequest(ctx.base, 'POST', '/api/recover/options', {
      body: { username: 'carol', recoveryCode: oldRecoveryCode },
    });
    expect(oldCodeAgain.status).toBe(401);
    expect(oldCodeAgain.json.errorCode).toBe('RECOVERY_CODE_INVALID');

    // Strictly one active pair remains.
    const db = JSON.parse(fs.readFileSync(ctx.dbPath, 'utf8'));
    const carolUser = db.users.find((u) => u.username === 'carol');
    expect(db.credentials.filter((c) => c.userId === carolUser.userId && c.status === 'active'))
      .toHaveLength(1);
    expect(db.devices.filter((d) => d.userId === carolUser.userId && d.status === 'active'))
      .toHaveLength(1);
    expect(db.devices.filter((d) => d.userId === carolUser.userId && d.status === 'revoked'))
      .toHaveLength(1);

    // Old device approval is refused as revoked.
    const loginOptions = (
      await httpRequest(ctx.base, 'POST', '/api/auth/login-options', {
        body: { username: 'carol' },
      })
    ).json;
    expect(loginOptions.publicKey.allowCredentials[0].id).toBe(newPasskey.credentialIdB64url);
    const mobile2 = mobileWs(ctx, loginOptions.sessionId);
    await mobile2.opened;
    const info2 = await mobile2.nextEvent('session-info');
    mobile2.send(
      carol.device.approvalPayload({
        sessionId: loginOptions.sessionId,
        c1: info2.c1,
        c2: info2.c2,
        origin: info2.origin,
        matchCode: loginOptions.matchCode,
      })
    );
    const revokedErr = await mobile2.nextEvent('session-error');
    expect(revokedErr.errorCode).toBe('DEVICE_REVOKED');
    mobile2.close();

    // Old passkey assertion is refused.
    const loginOptions2 = (
      await httpRequest(ctx.base, 'POST', '/api/auth/login-options', {
        body: { username: 'carol' },
      })
    ).json;
    const oldAssertion = await httpRequest(ctx.base, 'POST', '/api/auth/verify-assertion', {
      body: {
        sessionId: loginOptions2.sessionId,
        assertion: carol.passkey.assertion({
          challenge: loginOptions2.publicKey.challenge,
          origin: ctx.origin,
          rpId: ctx.rpId,
        }),
      },
    });
    expect(oldAssertion.status).toBe(400);
    expect(oldAssertion.json.errorCode).toBe('PASSKEY_VERIFICATION_FAILED');

    // New pair logs in.
    const relogin = await login(ctx, 'carol', { passkey: newPasskey, device: newDevice });
    expect(relogin.statusRes.json.status).toBe('complete');
  });

  test('revoke: pair revoked, sessions killed, plain re-register allowed', async () => {
    const dave = await registerPair(ctx, 'dave', {});
    const unauthenticated = await httpRequest(ctx.base, 'POST', '/api/devices/revoke', {
      body: {},
    });
    expect(unauthenticated.status).toBe(401);
    expect(unauthenticated.json.errorCode).toBe('AUTH_REQUIRED');

    const revoke = await httpRequest(ctx.base, 'POST', '/api/devices/revoke', {
      body: {},
      cookie: dave.cookie,
    });
    expect(revoke.status).toBe(200);
    expect(revoke.json.status).toBe('revoked');

    const me = await httpRequest(ctx.base, 'GET', '/api/auth/me', { cookie: dave.cookie });
    expect(me.status).toBe(401);

    const loginOptions = await httpRequest(ctx.base, 'POST', '/api/auth/login-options', {
      body: { username: 'dave' },
    });
    expect(loginOptions.status).toBe(403);
    expect(loginOptions.json.errorCode).toBe('NO_AUTHORIZED_DEVICE');

    // Back to unregistered state: a fresh pair can register plainly.
    const again = await registerPair(ctx, 'dave', {});
    expect(again.statusRes.json.status).toBe('complete');
  });

  test('mock Android enrollment: schema accepted, verifier explicitly not implemented', async () => {
    const options = (
      await httpRequest(ctx.base, 'POST', '/api/register/options', {
        body: { username: 'erin' },
      })
    ).json;
    const androidDevice = new SoftwareDevice();
    const mobile = mobileWs(ctx, options.sessionId, 'android');
    await mobile.opened;
    await mobile.nextEvent('session-info');
    mobile.send(
      androidDevice.enrollPayload(options.sessionId, {
        platform: 'android',
        attestationType: 'key-attestation',
        securityLevel: 'strongbox',
        attestation: { keyId: 'mock', attestationObject: 'bW9jaw==' },
      })
    );
    const err = await mobile.nextEvent('session-error');
    expect(err.errorCode).toBe('ATTESTATION_INVALID');
    expect(err.error).toMatch(/not implemented/i);
    const status = await httpRequest(
      ctx.base, 'GET',
      `/api/auth/session-status?sessionId=${options.sessionId}&completionToken=${options.completionToken}`
    );
    expect(status.json.status).toBe('rejected');
    mobile.close();
  });

  test('mock Android approval: explicitly not implemented', async () => {
    const options = (
      await httpRequest(ctx.base, 'POST', '/api/auth/login-options', {
        body: { username: 'alice' },
      })
    ).json;
    const mobile = mobileWs(ctx, options.sessionId, 'android');
    await mobile.opened;
    const sessionInfo = await mobile.nextEvent('session-info');
    mobile.send(
      alice.device.approvalPayload({
        sessionId: options.sessionId,
        c1: sessionInfo.c1,
        c2: sessionInfo.c2,
        origin: sessionInfo.origin,
        matchCode: options.matchCode,
        platform: 'android',
      })
    );
    const err = await mobile.nextEvent('session-error');
    expect(err.errorCode).toBe('ATTESTATION_INVALID');
    expect(err.error).toMatch(/not implemented/i);
    mobile.close();
  });

  test('invalid enrollment schema is rejected', async () => {
    const options = (
      await httpRequest(ctx.base, 'POST', '/api/register/options', {
        body: { username: 'frank' },
      })
    ).json;
    const mobile = mobileWs(ctx, options.sessionId);
    await mobile.opened;
    await mobile.nextEvent('session-info');
    mobile.send(new SoftwareDevice().enrollPayload(options.sessionId, { platform: 'windows' }));
    const err = await mobile.nextEvent('session-error');
    expect(err.errorCode).toBe('INVALID_REQUEST');
    mobile.close();
  });

  test('legacy encrypted relay still forwards within a session; unknown session refused', async () => {
    const options = (
      await httpRequest(ctx.base, 'POST', '/api/auth/login-options', {
        body: { username: 'alice' },
      })
    ).json;
    const browser = browserWs(ctx, options.sessionId);
    const mobile = mobileWs(ctx, options.sessionId);
    await Promise.all([browser.opened, mobile.opened]);
    await mobile.nextEvent('session-info');
    browser.send({ v: 1, event: 'relay', ciphertext: 'abc', iv: 'x', tag: 'y' });
    const relayed = await mobile.next((m) => m.event === 'relay');
    expect(relayed.ciphertext).toBe('abc');
    mobile.send({ v: 1, event: 'relay', ciphertext: 'def' });
    const back = await browser.next((m) => m.event === 'relay');
    expect(back.ciphertext).toBe('def');
    browser.close();
    mobile.close();

    const stranger = connectWs(
      `ws://127.0.0.1:${ctx.port}/tunnel/${'a'.repeat(32)}?role=browser`
    );
    await expect(stranger.closed).resolves.toBe(1008);
  });
});

describe('Simulator flag off', () => {
  test('simulator enrollment and approval are rejected when ALLOW_SIMULATED_BLE is off', async () => {
    // Create a pair with the simulator on, then restart on the same DB with
    // the flag off: approval must be refused.
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'dual-sig-flag-'));
    const dbPath = path.join(dir, 'db.json');
    const onCtx = await startTestServer({ simulatorEnabled: true, dbPath });
    const pair = await registerPair(onCtx, 'grace', {});
    await onCtx.shutdown();

    const offCtx = await startTestServer({ simulatorEnabled: false, dbPath });
    try {
      const config = await httpRequest(offCtx.base, 'GET', '/api/config');
      expect(config.json.simulatorEnabled).toBe(false);

      // Enrollment rejected.
      const regOptions = (
        await httpRequest(offCtx.base, 'POST', '/api/register/options', {
          body: { username: 'heidi' },
        })
      ).json;
      const mobile = mobileWs(offCtx, regOptions.sessionId);
      await mobile.opened;
      await mobile.nextEvent('session-info');
      mobile.send(new SoftwareDevice().enrollPayload(regOptions.sessionId));
      const enrollErr = await mobile.nextEvent('session-error');
      expect(enrollErr.errorCode).toBe('ATTESTATION_INVALID');
      expect(enrollErr.error).toMatch(/simulator is disabled/i);
      mobile.close();

      // Approval rejected.
      const loginOptions = (
        await httpRequest(offCtx.base, 'POST', '/api/auth/login-options', {
          body: { username: 'grace' },
        })
      ).json;
      const mobile2 = mobileWs(offCtx, loginOptions.sessionId);
      await mobile2.opened;
      const info = await mobile2.nextEvent('session-info');
      mobile2.send(
        pair.device.approvalPayload({
          sessionId: loginOptions.sessionId,
          c1: info.c1,
          c2: info.c2,
          origin: info.origin,
          matchCode: loginOptions.matchCode,
        })
      );
      const approvalErr = await mobile2.nextEvent('session-error');
      expect(approvalErr.errorCode).toBe('ATTESTATION_INVALID');
      expect(approvalErr.error).toMatch(/simulator is disabled/i);
      mobile2.close();
    } finally {
      await offCtx.shutdown();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe('Session TTL', () => {
  let ctx;
  beforeAll(async () => {
    ctx = await startTestServer({ simulatorEnabled: true, sessionTtlSeconds: 1 });
  });
  afterAll(async () => {
    await ctx.shutdown();
  });

  test('registration session expires (SESSION_EXPIRED)', async () => {
    const options = (
      await httpRequest(ctx.base, 'POST', '/api/register/options', {
        body: { username: 'ivan' },
      })
    ).json;
    await sleep(1300);
    const status = await httpRequest(
      ctx.base, 'GET',
      `/api/auth/session-status?sessionId=${options.sessionId}&completionToken=${options.completionToken}`
    );
    expect(status.json.status).toBe('expired');
    expect(status.json.errorCode).toBe('SESSION_EXPIRED');
    const verify = await httpRequest(ctx.base, 'POST', '/api/register/verify', {
      body: { sessionId: options.sessionId, credential: {} },
    });
    expect(verify.status).toBe(410);
    expect(verify.json.errorCode).toBe('SESSION_EXPIRED');
  });

  test('passkey-only login times out awaiting device (DEVICE_APPROVAL_TIMEOUT)', async () => {
    const pair = await registerPair(ctx, 'judy', {});
    const options = (
      await httpRequest(ctx.base, 'POST', '/api/auth/login-options', {
        body: { username: 'judy' },
      })
    ).json;
    const verify = await httpRequest(ctx.base, 'POST', '/api/auth/verify-assertion', {
      body: {
        sessionId: options.sessionId,
        assertion: pair.passkey.assertion({
          challenge: options.publicKey.challenge,
          origin: ctx.origin,
          rpId: ctx.rpId,
        }),
      },
    });
    expect(verify.status).toBe(202);
    await sleep(1300);
    const status = await httpRequest(
      ctx.base, 'GET',
      `/api/auth/session-status?sessionId=${options.sessionId}&completionToken=${options.completionToken}`
    );
    expect(status.json.status).toBe('expired');
    expect(status.json.errorCode).toBe('DEVICE_APPROVAL_TIMEOUT');
  });
});
