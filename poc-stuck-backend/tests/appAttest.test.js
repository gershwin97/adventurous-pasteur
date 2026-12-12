'use strict';

process.env.NODE_ENV = 'test';
const crypto = require('crypto');
const cbor = require('../lib/cbor');
const appAttest = require('../lib/appAttest');
const {
  SoftwarePasskey,
  SoftwareDevice,
  AppAttestFixture,
  startTestServer,
  httpRequest,
  mobileWs,
  sha256,
} = require('./helpers');

describe('CBOR codec', () => {
  test('round-trips attestation-shaped values', () => {
    const value = new Map([
      ['fmt', 'apple-appattest'],
      ['attStmt', new Map([['x5c', [Buffer.from([1, 2, 3]), Buffer.from([4, 5])]]])],
      ['authData', Buffer.alloc(37, 7)],
      [-7, -257],
      ['flag', true],
      ['nothing', null],
    ]);
    const decoded = cbor.decode(cbor.encode(value));
    expect(decoded.get('fmt')).toBe('apple-appattest');
    expect(decoded.get('attStmt').get('x5c')[0]).toEqual(Buffer.from([1, 2, 3]));
    expect(decoded.get(-7)).toBe(-257);
    expect(decoded.get('flag')).toBe(true);
    expect(decoded.get('nothing')).toBeNull();
  });

  test('rejects trailing bytes and indefinite lengths', () => {
    expect(() => cbor.decode(Buffer.from([0x01, 0x02]))).toThrow(/trailing/);
    expect(() => cbor.decode(Buffer.from([0x5f, 0xff]))).toThrow();
    expect(() => cbor.decode(Buffer.from([0xa1, 0x61, 0x61]))).toThrow();
  });
});

describe('Pinned Apple App Attestation Root CA', () => {
  test('parses and is the Apple root', () => {
    const cert = new crypto.X509Certificate(appAttest.APPLE_APP_ATTESTATION_ROOT_CA_PEM);
    expect(cert.subject).toContain('Apple App Attestation Root CA');
    expect(cert.issuer).toContain('Apple App Attestation Root CA');
    expect(cert.checkIssued(cert)).toBe(true);
    expect(cert.verify(cert.publicKey)).toBe(true);
    expect(new Date(cert.validTo).getFullYear()).toBeGreaterThanOrEqual(2045);
  });
});

describe('App Attest verification (fixture hierarchy)', () => {
  const fixture = new AppAttestFixture({});
  const enrollmentChallengeHex = crypto.randomBytes(32).toString('hex');

  function verify(attestation, overrides = {}) {
    return appAttest.verifyAttestation({
      keyId: attestation.keyId,
      attestationObject: attestation.attestationObjectBytes,
      clientDataHash: attestation.clientDataHash,
      teamId: fixture.teamId,
      bundleId: fixture.bundleId,
      rootPem: fixture.rootPem,
      ...overrides,
    });
  }

  test('accepts a valid production attestation', () => {
    const attestation = fixture.makeAttestation({ enrollmentChallengeHex });
    const result = verify(attestation);
    expect(result.environment).toBe('production');
    expect(result.counter).toBe(0);
    expect(result.keyId.equals(attestation.keyIdBytes)).toBe(true);
    // keyId = SHA-256(uncompressed credential public key)
    const jwk = attestation.credKey.publicKey.export({ format: 'jwk' });
    const point = Buffer.concat([
      Buffer.from([0x04]),
      Buffer.from(jwk.x, 'base64url'),
      Buffer.from(jwk.y, 'base64url'),
    ]);
    expect(sha256(point).equals(result.keyId)).toBe(true);
  });

  test('development aaguid accepted only when allowed', () => {
    const attestation = fixture.makeAttestation({
      enrollmentChallengeHex,
      environment: 'development',
    });
    expect(verify(attestation).environment).toBe('development');
    expect(() => verify(attestation, { allowDevelopment: false })).toThrow(/Development/);
  });

  test('rejects a leaf signed by a rogue issuer (chain)', () => {
    const rogue = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const attestation = fixture.makeAttestation({
      enrollmentChallengeHex,
      issuerPrivateKey: rogue.privateKey,
    });
    expect(() => verify(attestation)).toThrow(/chain/i);
  });

  test('rejects nonce mismatch (challenge not bound)', () => {
    const attestation = fixture.makeAttestation({
      enrollmentChallengeHex,
      nonceOverride: crypto.randomBytes(32),
    });
    expect(() => verify(attestation)).toThrow(/nonce/i);
  });

  test('rejects wrong clientDataHash', () => {
    const attestation = fixture.makeAttestation({ enrollmentChallengeHex });
    expect(() =>
      verify(attestation, { clientDataHash: crypto.randomBytes(32) })
    ).toThrow(/nonce/i);
  });

  test('rejects keyId that does not match the credential key', () => {
    const attestation = fixture.makeAttestation({ enrollmentChallengeHex });
    const other = fixture.makeAttestation({ enrollmentChallengeHex });
    expect(() => verify(attestation, { keyId: other.keyId })).toThrow(/keyId/);
  });

  test('rejects wrong team/bundle (rpIdHash)', () => {
    const attestation = fixture.makeAttestation({ enrollmentChallengeHex });
    expect(() => verify(attestation, { bundleId: 'com.evil.app' })).toThrow(/rpIdHash/);
    expect(() => verify(attestation, { teamId: 'WRONGTEAM1' })).toThrow(/rpIdHash/);
  });

  test('rejects non-zero attestation counter', () => {
    const attestation = fixture.makeAttestation({ enrollmentChallengeHex, counter: 5 });
    expect(() => verify(attestation)).toThrow(/counter/);
  });

  test('assertion: valid, counter monotonic, digest-bound', () => {
    const attestation = fixture.makeAttestation({ enrollmentChallengeHex });
    const { publicKeySpki } = verify(attestation);
    const clientDataHash = sha256(Buffer.from('approval-digest'));
    const assertion = fixture.makeAssertion({
      credKey: attestation.credKey,
      clientDataHash,
      counter: 1,
    });
    const result = appAttest.verifyAssertion({
      assertionObject: assertion.assertionObjectBytes,
      clientDataHash,
      publicKeySpki,
      teamId: fixture.teamId,
      bundleId: fixture.bundleId,
      previousCounter: 0,
    });
    expect(result.counter).toBe(1);

    // Same counter again = replay / cloned app.
    expect(() =>
      appAttest.verifyAssertion({
        assertionObject: assertion.assertionObjectBytes,
        clientDataHash,
        publicKeySpki,
        teamId: fixture.teamId,
        bundleId: fixture.bundleId,
        previousCounter: 1,
      })
    ).toThrow(/counter/);

    // Assertion over a different digest does not verify for this one.
    expect(() =>
      appAttest.verifyAssertion({
        assertionObject: assertion.assertionObjectBytes,
        clientDataHash: sha256(Buffer.from('other')),
        publicKeySpki,
        teamId: fixture.teamId,
        bundleId: fixture.bundleId,
        previousCounter: 0,
      })
    ).toThrow(/signature/);
  });
});

describe('App Attest end-to-end through the backend', () => {
  const fixture = new AppAttestFixture({});
  let ctx;
  let passkey;
  let device; // software key standing in for the Secure Enclave device key
  let deviceId;
  let credKey;

  beforeAll(async () => {
    ctx = await startTestServer({
      simulatorEnabled: false,
      appAttest: {
        teamId: fixture.teamId,
        bundleId: fixture.bundleId,
        rootPem: fixture.rootPem,
        allowDevelopment: true,
      },
    });
  });
  afterAll(async () => {
    await ctx.shutdown();
  });

  function iosEnrollPayload(sessionId, attestation) {
    return {
      v: 1,
      event: 'device-enroll',
      sessionId,
      platform: 'ios',
      devicePublicKey: device.publicKeySpkiB64url,
      name: 'Test iPhone',
      model: 'iPhone16,1',
      attestationType: 'app-attest',
      securityLevel: 'secure-enclave',
      attestation: {
        keyId: attestation.keyId,
        attestationObject: attestation.attestationObject,
      },
    };
  }

  test('iOS paired registration with real attestation verification', async () => {
    passkey = new SoftwarePasskey();
    device = new SoftwareDevice();
    const options = (
      await httpRequest(ctx.base, 'POST', '/api/register/options', {
        body: { username: 'ios-user' },
      })
    ).json;
    const mobile = mobileWs(ctx, options.sessionId, 'ios');
    await mobile.opened;
    const sessionInfo = await mobile.nextEvent('session-info');

    const attestation = fixture.makeAttestation({
      enrollmentChallengeHex: sessionInfo.enrollmentChallenge,
    });
    credKey = attestation.credKey;
    mobile.send(iosEnrollPayload(options.sessionId, attestation));
    const enrolled = await mobile.nextEvent('device-enrolled');
    deviceId = enrolled.deviceId;
    expect(deviceId).toBeTruthy();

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
    expect(verifyRes.status).toBe(200);
    expect(verifyRes.json.status).toBe('complete');
    expect(verifyRes.json.recoveryCode).toBeTruthy();
    mobile.close();
  });

  async function iosLoginApproval(counter) {
    const options = (
      await httpRequest(ctx.base, 'POST', '/api/auth/login-options', {
        body: { username: 'ios-user' },
      })
    ).json;
    const mobile = mobileWs(ctx, options.sessionId, 'ios');
    await mobile.opened;
    const sessionInfo = await mobile.nextEvent('session-info');
    const timestamp = Math.floor(Date.now() / 1000);
    const preimage = Buffer.from(
      `device-approval/v1${sessionInfo.c1}${sessionInfo.c2}${options.sessionId}` +
        `${sessionInfo.origin}${String(timestamp)}`,
      'utf8'
    );
    const digest = sha256(preimage);
    const assertion = fixture.makeAssertion({ credKey, clientDataHash: digest, counter });
    const payload = device.approvalPayload({
      sessionId: options.sessionId,
      c1: sessionInfo.c1,
      c2: sessionInfo.c2,
      origin: sessionInfo.origin,
      matchCode: options.matchCode,
      timestamp,
      platform: 'ios',
      deviceId,
      attestationAssertion: {
        assertionObject: assertion.assertionObject,
        clientDataHash: assertion.clientDataHash,
      },
    });
    mobile.send(payload);
    return { options, mobile };
  }

  test('iOS dual login with App Attest assertion (counter 1)', async () => {
    const { options, mobile } = await iosLoginApproval(1);
    await mobile.nextEvent('device-approval-received');
    const verifyRes = await httpRequest(ctx.base, 'POST', '/api/auth/verify-assertion', {
      body: {
        sessionId: options.sessionId,
        assertion: passkey.assertion({
          challenge: options.publicKey.challenge,
          origin: ctx.origin,
          rpId: ctx.rpId,
        }),
      },
    });
    expect(verifyRes.status).toBe(200);
    expect(verifyRes.json.status).toBe('complete');
    expect(verifyRes.cookie).toMatch(/^auth_token=/);
    mobile.close();
  });

  test('assertion counter replay is rejected (ATTESTATION_INVALID)', async () => {
    const { mobile } = await iosLoginApproval(1); // counter must exceed 1
    const err = await mobile.nextEvent('session-error');
    expect(err.errorCode).toBe('ATTESTATION_INVALID');
    expect(err.error).toMatch(/counter/);
    mobile.close();
  });

  test('tampered attestation enrollment is rejected', async () => {
    const options = (
      await httpRequest(ctx.base, 'POST', '/api/register/options', {
        body: { username: 'ios-tampered' },
      })
    ).json;
    const mobile = mobileWs(ctx, options.sessionId, 'ios');
    await mobile.opened;
    const sessionInfo = await mobile.nextEvent('session-info');
    const attestation = fixture.makeAttestation({
      enrollmentChallengeHex: sessionInfo.enrollmentChallenge,
      nonceOverride: crypto.randomBytes(32),
    });
    mobile.send(iosEnrollPayload(options.sessionId, attestation));
    const err = await mobile.nextEvent('session-error');
    expect(err.errorCode).toBe('ATTESTATION_INVALID');
    mobile.close();
  });

  test('attestation for a different bundle is rejected', async () => {
    const options = (
      await httpRequest(ctx.base, 'POST', '/api/register/options', {
        body: { username: 'ios-wrong-bundle' },
      })
    ).json;
    const mobile = mobileWs(ctx, options.sessionId, 'ios');
    await mobile.opened;
    const sessionInfo = await mobile.nextEvent('session-info');
    const attestation = fixture.makeAttestation({
      enrollmentChallengeHex: sessionInfo.enrollmentChallenge,
      bundleId: 'com.evil.app',
    });
    mobile.send(iosEnrollPayload(options.sessionId, attestation));
    const err = await mobile.nextEvent('session-error');
    expect(err.errorCode).toBe('ATTESTATION_INVALID');
    expect(err.error).toMatch(/rpIdHash/);
    mobile.close();
  });
});
