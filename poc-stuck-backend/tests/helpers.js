'use strict';

/**
 * Test fixtures: a software passkey authenticator (fmt=none registration,
 * ES256 assertions), a software authorized device, and a fixture Apple
 * App Attest hierarchy (root -> intermediate -> credential cert with the
 * nonce extension) so the real verification code runs end to end without
 * Apple hardware. The fixture root is injected via createServer options;
 * production uses the pinned Apple root.
 */

const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const WebSocket = require('ws');
const cbor = require('../lib/cbor');
const { createServer } = require('../server');

const sha256 = (data) => crypto.createHash('sha256').update(data).digest();
const b64url = (buf) => Buffer.from(buf).toString('base64url');

function ecKeyPair() {
  return crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
}

function cosePublicKey(publicKey) {
  const jwk = publicKey.export({ format: 'jwk' });
  return cbor.encode(
    new Map([
      [1, 2], // kty EC2
      [3, -7], // alg ES256
      [-1, 1], // crv P-256
      [-2, Buffer.from(jwk.x, 'base64url')],
      [-3, Buffer.from(jwk.y, 'base64url')],
    ])
  );
}

function ecPoint(publicKey) {
  const jwk = publicKey.export({ format: 'jwk' });
  return Buffer.concat([
    Buffer.from([0x04]),
    Buffer.from(jwk.x, 'base64url'),
    Buffer.from(jwk.y, 'base64url'),
  ]);
}

/* ------------------------- software passkey ------------------------- */

class SoftwarePasskey {
  constructor() {
    const { publicKey, privateKey } = ecKeyPair();
    this.publicKey = publicKey;
    this.privateKey = privateKey;
    this.credentialId = crypto.randomBytes(16);
    this.credentialIdB64url = b64url(this.credentialId);
    this.counter = 0;
    this.userHandle = null;
  }

  registration({ challenge, origin, rpId, userHandle }) {
    this.userHandle = userHandle;
    const clientDataJSON = Buffer.from(
      JSON.stringify({ type: 'webauthn.create', challenge, origin, crossOrigin: false }),
      'utf8'
    );
    const credIdLen = Buffer.alloc(2);
    credIdLen.writeUInt16BE(this.credentialId.length, 0);
    const counter = Buffer.alloc(4);
    // flags: UP | UV | BE | BS | AT (synced, backed-up passkey)
    const authData = Buffer.concat([
      sha256(Buffer.from(rpId, 'utf8')),
      Buffer.from([0x01 | 0x04 | 0x08 | 0x10 | 0x40]),
      counter,
      Buffer.alloc(16), // aaguid
      credIdLen,
      this.credentialId,
      cosePublicKey(this.publicKey),
    ]);
    const attestationObject = cbor.encode(
      new Map([
        ['fmt', 'none'],
        ['attStmt', new Map()],
        ['authData', authData],
      ])
    );
    return {
      id: this.credentialIdB64url,
      rawId: this.credentialIdB64url,
      type: 'public-key',
      authenticatorAttachment: 'cross-platform',
      clientExtensionResults: { credProps: { rk: true } },
      response: {
        clientDataJSON: b64url(clientDataJSON),
        attestationObject: b64url(attestationObject),
        transports: ['hybrid'],
      },
    };
  }

  assertion({ challenge, origin, rpId }) {
    this.counter += 1;
    const clientDataJSON = Buffer.from(
      JSON.stringify({ type: 'webauthn.get', challenge, origin, crossOrigin: false }),
      'utf8'
    );
    const counter = Buffer.alloc(4);
    counter.writeUInt32BE(this.counter, 0);
    const authData = Buffer.concat([
      sha256(Buffer.from(rpId, 'utf8')),
      Buffer.from([0x01 | 0x04 | 0x08 | 0x10]), // UP | UV | BE | BS
      counter,
    ]);
    const signature = crypto.sign(
      'sha256',
      Buffer.concat([authData, sha256(clientDataJSON)]),
      this.privateKey
    );
    return {
      id: this.credentialIdB64url,
      rawId: this.credentialIdB64url,
      type: 'public-key',
      authenticatorAttachment: 'cross-platform',
      clientExtensionResults: {},
      response: {
        clientDataJSON: b64url(clientDataJSON),
        authenticatorData: b64url(authData),
        signature: b64url(signature),
        userHandle: this.userHandle,
      },
    };
  }
}

/* ------------------------ software device --------------------------- */

class SoftwareDevice {
  constructor() {
    const { publicKey, privateKey } = ecKeyPair();
    this.publicKey = publicKey;
    this.privateKey = privateKey;
    this.deviceId = crypto.randomBytes(16).toString('hex');
    this.publicKeySpkiB64url = publicKey
      .export({ type: 'spki', format: 'der' })
      .toString('base64url');
  }

  enrollPayload(sessionId, overrides = {}) {
    return {
      v: 1,
      event: 'device-enroll',
      sessionId,
      platform: 'simulator',
      deviceId: this.deviceId,
      devicePublicKey: this.publicKeySpkiB64url,
      name: 'Test Simulator',
      model: 'software',
      attestationType: 'simulated',
      securityLevel: 'simulated',
      attestation: {},
      ...overrides,
    };
  }

  approvalPayload({ sessionId, c1, c2, origin, matchCode, timestamp, ...overrides }) {
    const ts = timestamp !== undefined ? timestamp : Math.floor(Date.now() / 1000);
    const preimage = Buffer.from(
      `device-approval/v1${c1}${c2}${sessionId}${origin}${String(ts)}`,
      'utf8'
    );
    const signature = crypto.sign('sha256', preimage, {
      key: this.privateKey,
      dsaEncoding: 'ieee-p1363',
    });
    return {
      v: 1,
      event: 'device-approval',
      sessionId,
      platform: 'simulator',
      deviceId: this.deviceId,
      timestamp: ts,
      matchCode,
      signature: b64url(signature),
      ...overrides,
    };
  }
}

/* --------------------- DER builder for certs ------------------------ */

function derLength(length) {
  if (length < 128) return Buffer.from([length]);
  const bytes = [];
  let n = length;
  while (n > 0) {
    bytes.unshift(n & 0xff);
    n >>= 8;
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}
function tlv(tag, content) {
  return Buffer.concat([Buffer.from([tag]), derLength(content.length), content]);
}
const seq = (...parts) => tlv(0x30, Buffer.concat(parts));
const set = (...parts) => tlv(0x31, Buffer.concat(parts));
const octetString = (content) => tlv(0x04, content);
const bitString = (content) => tlv(0x03, Buffer.concat([Buffer.from([0]), content]));
const utf8String = (s) => tlv(0x0c, Buffer.from(s, 'utf8'));
const explicit = (n, content) => tlv(0xa0 + n, content);
function derInteger(n) {
  let bytes = [];
  let value = n;
  do {
    bytes.unshift(value & 0xff);
    value >>= 8;
  } while (value > 0);
  if (bytes[0] & 0x80) bytes.unshift(0);
  return tlv(0x02, Buffer.from(bytes));
}
function derOid(dotted) {
  const parts = dotted.split('.').map(Number);
  const bytes = [parts[0] * 40 + parts[1]];
  for (const part of parts.slice(2)) {
    const encoded = [part & 0x7f];
    let value = part >> 7;
    while (value > 0) {
      encoded.unshift(0x80 | (value & 0x7f));
      value >>= 7;
    }
    bytes.push(...encoded);
  }
  return tlv(0x06, Buffer.from(bytes));
}
function derUtcTime(date) {
  const pad = (n) => String(n).padStart(2, '0');
  const s =
    pad(date.getUTCFullYear() % 100) + pad(date.getUTCMonth() + 1) +
    pad(date.getUTCDate()) + pad(date.getUTCHours()) +
    pad(date.getUTCMinutes()) + pad(date.getUTCSeconds()) + 'Z';
  return tlv(0x17, Buffer.from(s, 'ascii'));
}
const derName = (cn) => seq(set(seq(derOid('2.5.4.3'), utf8String(cn))));
const ECDSA_SHA256 = seq(derOid('1.2.840.10045.4.3.2'));

function makeCertificate({
  subjectCN,
  issuerCN,
  subjectPublicKey,
  issuerPrivateKey,
  serial = 1,
  isCA = false,
  nonce = null,
  notBefore = new Date(Date.now() - 3600_000),
  notAfter = new Date(Date.now() + 365 * 24 * 3600_000),
}) {
  const extensions = [
    // basicConstraints
    seq(
      derOid('2.5.29.19'),
      octetString(isCA ? seq(tlv(0x01, Buffer.from([0xff]))) : seq())
    ),
  ];
  if (nonce) {
    // App Attest nonce extension: SEQUENCE { [1] { OCTET STRING nonce } }
    extensions.push(
      seq(
        derOid('1.2.840.113635.100.8.2'),
        octetString(seq(explicit(1, octetString(nonce))))
      )
    );
  }
  const tbs = seq(
    explicit(0, derInteger(2)),
    derInteger(serial),
    ECDSA_SHA256,
    derName(issuerCN),
    seq(derUtcTime(notBefore), derUtcTime(notAfter)),
    derName(subjectCN),
    subjectPublicKey.export({ type: 'spki', format: 'der' }),
    explicit(3, seq(...extensions))
  );
  const signature = crypto.sign('sha256', tbs, issuerPrivateKey);
  return seq(tbs, ECDSA_SHA256, bitString(signature));
}

function derToPem(der) {
  const b64 = der.toString('base64').match(/.{1,64}/g).join('\n');
  return `-----BEGIN CERTIFICATE-----\n${b64}\n-----END CERTIFICATE-----\n`;
}

/* -------------------- App Attest fixture ---------------------------- */

class AppAttestFixture {
  constructor({ teamId = 'TEAMID1234', bundleId = 'com.example.authenticator' } = {}) {
    this.teamId = teamId;
    this.bundleId = bundleId;
    this.rootKey = ecKeyPair();
    this.intermediateKey = ecKeyPair();
    this.rootDer = makeCertificate({
      subjectCN: 'Fixture App Attestation Root CA',
      issuerCN: 'Fixture App Attestation Root CA',
      subjectPublicKey: this.rootKey.publicKey,
      issuerPrivateKey: this.rootKey.privateKey,
      serial: 1001,
      isCA: true,
    });
    this.rootPem = derToPem(this.rootDer);
    this.intermediateDer = makeCertificate({
      subjectCN: 'Fixture App Attestation Intermediate',
      issuerCN: 'Fixture App Attestation Root CA',
      subjectPublicKey: this.intermediateKey.publicKey,
      issuerPrivateKey: this.rootKey.privateKey,
      serial: 1002,
      isCA: true,
    });
  }

  rpIdHash(teamId = this.teamId, bundleId = this.bundleId) {
    return sha256(Buffer.from(`${teamId}.${bundleId}`, 'utf8'));
  }

  /**
   * Builds an attestation like DCAppAttestService.attestKey would return.
   * Options allow tampering for negative tests.
   */
  makeAttestation({
    enrollmentChallengeHex,
    environment = 'production',
    counter = 0,
    teamId,
    bundleId,
    nonceOverride = null,
    issuerPrivateKey = null, // sign leaf with a rogue key
  } = {}) {
    const credKey = ecKeyPair();
    const keyId = sha256(ecPoint(credKey.publicKey));
    const clientDataHash = sha256(Buffer.from(enrollmentChallengeHex, 'hex'));
    const aaguid =
      environment === 'development'
        ? Buffer.from('appattestdevelop', 'ascii')
        : Buffer.concat([Buffer.from('appattest', 'ascii'), Buffer.alloc(7)]);
    const counterBuf = Buffer.alloc(4);
    counterBuf.writeUInt32BE(counter, 0);
    const credIdLen = Buffer.alloc(2);
    credIdLen.writeUInt16BE(keyId.length, 0);
    const authData = Buffer.concat([
      this.rpIdHash(teamId, bundleId),
      Buffer.from([0x40]), // AT flag
      counterBuf,
      aaguid,
      credIdLen,
      keyId,
      cosePublicKey(credKey.publicKey),
    ]);
    const nonce = nonceOverride || sha256(Buffer.concat([authData, clientDataHash]));
    const leafDer = makeCertificate({
      subjectCN: 'Fixture App Attest Credential',
      issuerCN: 'Fixture App Attestation Intermediate',
      subjectPublicKey: credKey.publicKey,
      issuerPrivateKey: issuerPrivateKey || this.intermediateKey.privateKey,
      serial: 1003,
      nonce,
    });
    const attestationObject = cbor.encode(
      new Map([
        ['fmt', 'apple-appattest'],
        [
          'attStmt',
          new Map([
            ['x5c', [leafDer, this.intermediateDer]],
            ['receipt', Buffer.from('fixture-receipt')],
          ]),
        ],
        ['authData', authData],
      ])
    );
    return {
      keyId: keyId.toString('base64'), // Apple sends standard base64
      keyIdBytes: keyId,
      attestationObject: attestationObject.toString('base64'),
      attestationObjectBytes: attestationObject,
      clientDataHash,
      credKey,
    };
  }

  makeAssertion({ credKey, clientDataHash, counter, teamId, bundleId }) {
    const counterBuf = Buffer.alloc(4);
    counterBuf.writeUInt32BE(counter, 0);
    const authData = Buffer.concat([
      this.rpIdHash(teamId, bundleId),
      Buffer.from([0x01]),
      counterBuf,
    ]);
    const signature = crypto.sign(
      'sha256',
      Buffer.concat([authData, clientDataHash]),
      credKey.privateKey
    );
    const assertionObject = cbor.encode(
      new Map([
        ['signature', signature],
        ['authenticatorData', authData],
      ])
    );
    return {
      assertionObject: assertionObject.toString('base64'),
      assertionObjectBytes: assertionObject,
      clientDataHash: b64url(clientDataHash),
    };
  }
}

/* ------------------------ server harness ---------------------------- */

const silentLogger = { log: () => {}, error: () => {} };

async function startTestServer(options = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'dual-sig-test-'));
  const dbPath = options.dbPath || path.join(dir, 'db.json');
  const instance = createServer({
    logger: silentLogger,
    simulatorEnabled: true,
    ...options,
    dbPath,
  });
  await new Promise((resolve) => instance.server.listen(0, '127.0.0.1', resolve));
  const port = instance.server.address().port;
  const base = `http://127.0.0.1:${port}`;
  return {
    ...instance,
    dbPath,
    dir,
    port,
    base,
    origin: base,
    rpId: '127.0.0.1',
    async shutdown() {
      await instance.close();
      fs.rmSync(dir, { recursive: true, force: true });
    },
  };
}

async function httpRequest(base, method, requestPath, { body, cookie } = {}) {
  const res = await fetch(`${base}${requestPath}`, {
    method,
    headers: {
      ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}),
      ...(cookie ? { Cookie: cookie } : {}),
    },
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  let json = null;
  try {
    json = await res.json();
  } catch (e) {
    /* non-JSON */
  }
  const setCookie = res.headers.get('set-cookie');
  return {
    status: res.status,
    json,
    setCookie,
    cookie: setCookie ? setCookie.split(';')[0] : null,
  };
}

function connectWs(url) {
  const ws = new WebSocket(url);
  const buffer = [];
  const waiters = [];
  ws.on('message', (data) => {
    let msg;
    try {
      msg = JSON.parse(data.toString());
    } catch (e) {
      return;
    }
    const idx = waiters.findIndex((w) => w.predicate(msg));
    if (idx >= 0) {
      const [waiter] = waiters.splice(idx, 1);
      waiter.resolve(msg);
    } else {
      buffer.push(msg);
    }
  });
  return {
    ws,
    buffer,
    opened: new Promise((resolve, reject) => {
      ws.on('open', resolve);
      ws.on('error', reject);
    }),
    closed: new Promise((resolve) => ws.on('close', (code) => resolve(code))),
    send(obj) {
      ws.send(JSON.stringify(obj));
    },
    next(predicate, timeoutMs = 5000) {
      const idx = buffer.findIndex(predicate);
      if (idx >= 0) return Promise.resolve(buffer.splice(idx, 1)[0]);
      return new Promise((resolve, reject) => {
        const waiter = {
          predicate,
          resolve: (msg) => {
            clearTimeout(waiter.timer);
            resolve(msg);
          },
        };
        waiter.timer = setTimeout(() => {
          const i = waiters.indexOf(waiter);
          if (i >= 0) {
            waiters.splice(i, 1);
            reject(new Error('Timed out waiting for WS message'));
          }
        }, timeoutMs);
        waiters.push(waiter);
      });
    },
    nextEvent(event, timeoutMs) {
      return this.next((m) => m.event === event, timeoutMs);
    },
    close() {
      try { ws.close(); } catch (e) { /* noop */ }
    },
  };
}

function mobileWs(ctx, sessionId, deviceType = 'simulator') {
  return connectWs(
    `ws://127.0.0.1:${ctx.port}/tunnel/${sessionId}?role=mobile&device-type=${deviceType}`
  );
}
function browserWs(ctx, sessionId) {
  return connectWs(`ws://127.0.0.1:${ctx.port}/tunnel/${sessionId}?role=browser`);
}

/**
 * Drives a full paired registration (simulator device). order:
 * 'passkey-first' | 'device-first'. Returns ceremony artifacts.
 */
async function registerPair(ctx, username, { passkey, device, order = 'passkey-first' } = {}) {
  const pk = passkey || new SoftwarePasskey();
  const dev = device || new SoftwareDevice();
  const optionsRes = await httpRequest(ctx.base, 'POST', '/api/register/options', {
    body: { username },
  });
  if (optionsRes.status !== 200) {
    throw new Error(`register/options failed: ${JSON.stringify(optionsRes.json)}`);
  }
  const options = optionsRes.json;
  const browser = browserWs(ctx, options.sessionId);
  const mobile = mobileWs(ctx, options.sessionId);
  await Promise.all([browser.opened, mobile.opened]);
  const sessionInfo = await mobile.nextEvent('session-info');

  const doPasskey = () =>
    httpRequest(ctx.base, 'POST', '/api/register/verify', {
      body: {
        sessionId: options.sessionId,
        credential: pk.registration({
          challenge: options.publicKey.challenge,
          origin: ctx.origin,
          rpId: ctx.rpId,
          userHandle: options.publicKey.user.id,
        }),
      },
    });
  const doDevice = async () => {
    mobile.send(dev.enrollPayload(options.sessionId));
    return mobile.nextEvent('device-enrolled');
  };

  let verifyRes;
  if (order === 'device-first') {
    await doDevice();
    verifyRes = await doPasskey();
  } else {
    verifyRes = await doPasskey();
    await doDevice();
  }
  const statusRes = await httpRequest(
    ctx.base,
    'GET',
    `/api/auth/session-status?sessionId=${options.sessionId}&completionToken=${options.completionToken}`
  );
  browser.close();
  mobile.close();
  return {
    passkey: pk,
    device: dev,
    options,
    sessionInfo,
    verifyRes,
    statusRes,
    recoveryCode: verifyRes.json.recoveryCode || statusRes.json.recoveryCode,
    cookie: verifyRes.cookie || statusRes.cookie,
  };
}

/** Drives a full dual-signature login (simulator device). */
async function login(ctx, username, { passkey, device, order = 'passkey-first' } = {}) {
  const optionsRes = await httpRequest(ctx.base, 'POST', '/api/auth/login-options', {
    body: { username },
  });
  if (optionsRes.status !== 200) {
    throw new Error(`login-options failed: ${JSON.stringify(optionsRes.json)}`);
  }
  const options = optionsRes.json;
  const browser = browserWs(ctx, options.sessionId);
  const mobile = mobileWs(ctx, options.sessionId);
  await Promise.all([browser.opened, mobile.opened]);
  const sessionInfo = await mobile.nextEvent('session-info');

  const doPasskey = () =>
    httpRequest(ctx.base, 'POST', '/api/auth/verify-assertion', {
      body: {
        sessionId: options.sessionId,
        assertion: passkey.assertion({
          challenge: options.publicKey.challenge,
          origin: ctx.origin,
          rpId: ctx.rpId,
        }),
      },
    });
  const doDevice = async () => {
    mobile.send(
      device.approvalPayload({
        sessionId: options.sessionId,
        c1: sessionInfo.c1,
        c2: sessionInfo.c2,
        origin: sessionInfo.origin,
        matchCode: options.matchCode,
      })
    );
    return mobile.nextEvent('device-approval-received');
  };

  let verifyRes;
  if (order === 'device-first') {
    await doDevice();
    verifyRes = await doPasskey();
  } else {
    verifyRes = await doPasskey();
    await doDevice();
  }
  const statusRes = await httpRequest(
    ctx.base,
    'GET',
    `/api/auth/session-status?sessionId=${options.sessionId}&completionToken=${options.completionToken}`
  );
  browser.close();
  mobile.close();
  return {
    options,
    sessionInfo,
    verifyRes,
    statusRes,
    cookie: verifyRes.cookie || statusRes.cookie,
  };
}

module.exports = {
  SoftwarePasskey,
  SoftwareDevice,
  AppAttestFixture,
  startTestServer,
  httpRequest,
  connectWs,
  mobileWs,
  browserWs,
  registerPair,
  login,
  sha256,
  b64url,
  ecKeyPair,
};
