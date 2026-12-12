'use strict';

const crypto = require('crypto');
const cbor = require('./cbor');

/**
 * Apple App Attest server-side validation, implemented with Node crypto plus
 * a minimal CBOR decoder (./cbor.js) and a minimal ASN.1 reader (below, only
 * used to extract the nonce extension from the credential certificate).
 *
 * Follows Apple's "Validating apps that connect to your server" steps:
 * attestation — verify the x5c chain up to the pinned Apple App Attestation
 * Root CA, recompute the nonce SHA-256(authData || clientDataHash) and match
 * it against the credential certificate's nonce extension
 * (OID 1.2.840.113635.100.8.2), match keyId = SHA-256(credential public key),
 * check rpIdHash = SHA-256(teamId + "." + bundleId), counter == 0, aaguid
 * appattest / appattestdevelop, and that the attested credential ID equals
 * the keyId.
 * assertion — verify the ECDSA signature with the attested public key over
 * SHA-256(authData || clientDataHash), rpIdHash, and a strictly increasing
 * counter (clone detection).
 *
 * The root CA below was fetched from Apple's official certificate authority
 * page: https://www.apple.com/certificateauthority/Apple_App_Attestation_Root_CA.pem
 * (subject "Apple App Attestation Root CA", Apple Inc., valid 2020–2045).
 * It can be overridden (tests inject a fixture root) via the rootPem option
 * or the APP_ATTEST_ROOT_CA_PEM environment variable.
 */

const APPLE_APP_ATTESTATION_ROOT_CA_PEM = `-----BEGIN CERTIFICATE-----
MIICITCCAaegAwIBAgIQC/O+DvHN0uD7jG5yH2IXmDAKBggqhkjOPQQDAzBSMSYw
JAYDVQQDDB1BcHBsZSBBcHAgQXR0ZXN0YXRpb24gUm9vdCBDQTETMBEGA1UECgwK
QXBwbGUgSW5jLjETMBEGA1UECAwKQ2FsaWZvcm5pYTAeFw0yMDAzMTgxODMyNTNa
Fw00NTAzMTUwMDAwMDBaMFIxJjAkBgNVBAMMHUFwcGxlIEFwcCBBdHRlc3RhdGlv
biBSb290IENBMRMwEQYDVQQKDApBcHBsZSBJbmMuMRMwEQYDVQQIDApDYWxpZm9y
bmlhMHYwEAYHKoZIzj0CAQYFK4EEACIDYgAERTHhmLW07ATaFQIEVwTtT4dyctdh
NbJhFs/Ii2FdCgAHGbpphY3+d8qjuDngIN3WVhQUBHAoMeQ/cLiP1sOUtgjqK9au
Yen1mMEvRq9Sk3Jm5X8U62H+xTD3FE9TgS41o0IwQDAPBgNVHRMBAf8EBTADAQH/
MB0GA1UdDgQWBBSskRBTM72+aEH/pwyp5frq5eWKoTAOBgNVHQ8BAf8EBAMCAQYw
CgYIKoZIzj0EAwMDaAAwZQIwQgFGnByvsiVbpTKwSga0kP0e8EeDS4+sQmTvb7vn
53O5+FRXgeLhpJ06ysC5PrOyAjEAp5U4xDgEgllF7En3VcE3iexZZtKeYnpqtijV
oyFraWVIyd/dganmrduC1bmTBGwD
-----END CERTIFICATE-----`;

const NONCE_EXTENSION_OID = '1.2.840.113635.100.8.2';
// aaguid is 16 bytes: "appattest" + 7 NUL bytes (production) or
// "appattestdevelop" (development).
const AAGUID_PRODUCTION = Buffer.concat([Buffer.from('appattest', 'ascii'), Buffer.alloc(7)]);
const AAGUID_DEVELOPMENT = Buffer.from('appattestdevelop', 'ascii');

class AttestationError extends Error {
  constructor(message) {
    super(message);
    this.name = 'AttestationError';
    this.errorCode = 'ATTESTATION_INVALID';
  }
}

function sha256(data) {
  return crypto.createHash('sha256').update(data).digest();
}

function timingSafeEqual(a, b) {
  return Buffer.isBuffer(a) && Buffer.isBuffer(b) && a.length === b.length &&
    crypto.timingSafeEqual(a, b);
}

/* ------------------------------------------------------------------ */
/* Minimal ASN.1 DER reader (definite lengths only).                   */
/* A node is {tag, constructed, headerLength, length, content, raw,    */
/* children?}. Only used to walk a certificate to its extensions.     */
/* ------------------------------------------------------------------ */

function readAsn1(buf, offset) {
  if (offset + 2 > buf.length) throw new AttestationError('Truncated ASN.1');
  const tag = buf[offset];
  let pos = offset + 1;
  // Multi-byte tags do not occur in the structures we walk.
  if ((tag & 0x1f) === 0x1f) throw new AttestationError('Unsupported ASN.1 tag');
  let length = buf[pos++];
  if (length & 0x80) {
    const numBytes = length & 0x7f;
    if (numBytes === 0 || numBytes > 4 || pos + numBytes > buf.length) {
      throw new AttestationError('Unsupported ASN.1 length');
    }
    length = 0;
    for (let i = 0; i < numBytes; i++) length = length * 256 + buf[pos++];
  }
  if (pos + length > buf.length) throw new AttestationError('Truncated ASN.1 value');
  return {
    tag,
    constructed: Boolean(tag & 0x20),
    headerLength: pos - offset,
    length,
    content: buf.subarray(pos, pos + length),
    raw: buf.subarray(offset, pos + length),
    end: pos + length,
  };
}

function asn1Children(node) {
  const children = [];
  let offset = 0;
  const buf = node.content;
  while (offset < buf.length) {
    const child = readAsn1(buf, offset);
    children.push(child);
    offset = child.end;
  }
  return children;
}

function decodeOid(content) {
  if (!content.length) throw new AttestationError('Empty OID');
  const parts = [Math.floor(content[0] / 40), content[0] % 40];
  let value = 0;
  for (let i = 1; i < content.length; i++) {
    value = value * 128 + (content[i] & 0x7f);
    if (!(content[i] & 0x80)) {
      parts.push(value);
      value = 0;
    }
  }
  return parts.join('.');
}

/**
 * Extracts the App Attest nonce from a credential certificate (DER).
 * Extension OID 1.2.840.113635.100.8.2 wraps a DER SEQUENCE containing a
 * [1] constructed tag wrapping an OCTET STRING holding the 32-byte nonce.
 */
function extractNonceFromCertificate(certDer) {
  const cert = readAsn1(certDer, 0);
  const certParts = asn1Children(cert); // [tbsCertificate, alg, signature]
  if (certParts.length !== 3) throw new AttestationError('Malformed certificate');
  const tbsChildren = asn1Children(certParts[0]);
  // extensions is the [3] explicit tag (0xa3) at the end of TBSCertificate.
  const extensionsWrapper = tbsChildren.find((n) => n.tag === 0xa3);
  if (!extensionsWrapper) throw new AttestationError('Certificate has no extensions');
  const extensionsSeq = asn1Children(extensionsWrapper)[0];
  if (!extensionsSeq || extensionsSeq.tag !== 0x30) {
    throw new AttestationError('Malformed certificate extensions');
  }
  for (const ext of asn1Children(extensionsSeq)) {
    const parts = asn1Children(ext); // [oid, critical?, value]
    if (!parts.length || parts[0].tag !== 0x06) continue;
    if (decodeOid(parts[0].content) !== NONCE_EXTENSION_OID) continue;
    const valueNode = parts[parts.length - 1];
    if (valueNode.tag !== 0x04) throw new AttestationError('Malformed nonce extension');
    // extnValue content is DER: SEQUENCE { [1] { OCTET STRING nonce } }
    const seq = readAsn1(valueNode.content, 0);
    if (seq.tag !== 0x30) throw new AttestationError('Malformed nonce extension');
    for (const inner of asn1Children(seq)) {
      if (inner.tag === 0xa1) {
        const octet = asn1Children(inner)[0];
        if (octet && octet.tag === 0x04) return Buffer.from(octet.content);
      }
      if (inner.tag === 0x04) return Buffer.from(inner.content);
    }
    throw new AttestationError('Nonce not found in extension');
  }
  throw new AttestationError('Certificate missing App Attest nonce extension');
}

/* ------------------------------------------------------------------ */
/* Authenticator data parsing (shared by attestation and assertion).   */
/* ------------------------------------------------------------------ */

function parseAuthData(authData) {
  if (!Buffer.isBuffer(authData) || authData.length < 37) {
    throw new AttestationError('Authenticator data too short');
  }
  const rpIdHash = authData.subarray(0, 32);
  const flags = authData[32];
  const counter = authData.readUInt32BE(33);
  const parsed = { rpIdHash: Buffer.from(rpIdHash), flags, counter };
  if (flags & 0x40) { // AT: attested credential data present
    if (authData.length < 55) throw new AttestationError('Attested credential data truncated');
    parsed.aaguid = Buffer.from(authData.subarray(37, 53));
    const credIdLength = authData.readUInt16BE(53);
    if (authData.length < 55 + credIdLength) {
      throw new AttestationError('Credential ID truncated');
    }
    parsed.credentialId = Buffer.from(authData.subarray(55, 55 + credIdLength));
    parsed.cosePublicKeyBytes = authData.subarray(55 + credIdLength);
  }
  return parsed;
}

function ecPointFromPublicKey(publicKey) {
  const jwk = publicKey.export({ format: 'jwk' });
  if (jwk.kty !== 'EC' || jwk.crv !== 'P-256') {
    throw new AttestationError('Public key is not EC P-256');
  }
  return Buffer.concat([
    Buffer.from([0x04]),
    Buffer.from(jwk.x, 'base64url'),
    Buffer.from(jwk.y, 'base64url'),
  ]);
}

function checkCertValidity(cert, now, label) {
  const from = new Date(cert.validFrom).getTime();
  const to = new Date(cert.validTo).getTime();
  if (Number.isNaN(from) || Number.isNaN(to) || now < from || now > to) {
    throw new AttestationError(`${label} certificate is not currently valid`);
  }
}

function expectedRpIdHash(teamId, bundleId) {
  if (!teamId || !bundleId) {
    throw new AttestationError(
      'App Attest is not configured on the server (APP_ATTEST_TEAM_ID / APP_ATTEST_BUNDLE_ID)'
    );
  }
  return sha256(Buffer.from(`${teamId}.${bundleId}`, 'utf8'));
}

/**
 * Verifies an App Attest attestation object.
 * @param {object} opts
 * @param {string} opts.keyId base64 (Apple) or base64url key identifier
 * @param {Buffer} opts.attestationObject CBOR attestation object bytes
 * @param {Buffer} opts.clientDataHash 32-byte hash the app passed to attestKey
 * @param {string} opts.teamId Apple Developer Team ID
 * @param {string} opts.bundleId app bundle identifier
 * @param {string} [opts.rootPem] trust anchor (defaults to pinned Apple root)
 * @param {boolean} [opts.allowDevelopment] accept appattestdevelop aaguid
 * @returns {{keyId: Buffer, publicKeySpki: Buffer, counter: number,
 *            environment: 'production'|'development'}}
 */
function verifyAttestation(opts) {
  const {
    keyId,
    attestationObject,
    clientDataHash,
    teamId,
    bundleId,
    rootPem = APPLE_APP_ATTESTATION_ROOT_CA_PEM,
    allowDevelopment = true,
    now = Date.now(),
  } = opts || {};
  if (!Buffer.isBuffer(attestationObject) || !Buffer.isBuffer(clientDataHash) ||
      clientDataHash.length !== 32) {
    throw new AttestationError('Malformed attestation input');
  }
  const keyIdBytes = Buffer.from(String(keyId || ''), 'base64');
  if (keyIdBytes.length !== 32) throw new AttestationError('Malformed keyId');

  let decoded;
  try {
    decoded = cbor.decode(attestationObject);
  } catch (err) {
    throw new AttestationError(`Attestation object is not valid CBOR: ${err.message}`);
  }
  if (!(decoded instanceof Map)) throw new AttestationError('Attestation object is not a map');
  if (decoded.get('fmt') !== 'apple-appattest') {
    throw new AttestationError('Unexpected attestation format');
  }
  const attStmt = decoded.get('attStmt');
  const authData = decoded.get('authData');
  if (!(attStmt instanceof Map) || !Buffer.isBuffer(authData)) {
    throw new AttestationError('Attestation object missing attStmt/authData');
  }
  const x5c = attStmt.get('x5c');
  if (!Array.isArray(x5c) || x5c.length < 1 || !x5c.every(Buffer.isBuffer)) {
    throw new AttestationError('Attestation x5c chain missing');
  }

  // 1. Certificate chain up to the pinned root.
  let root;
  const certs = [];
  try {
    root = new crypto.X509Certificate(rootPem);
    for (const der of x5c) certs.push(new crypto.X509Certificate(der));
  } catch (err) {
    throw new AttestationError(`Unparseable certificate in chain: ${err.message}`);
  }
  checkCertValidity(root, now, 'Root');
  for (let i = 0; i < certs.length; i++) {
    checkCertValidity(certs[i], now, i === 0 ? 'Credential' : 'Intermediate');
    const issuer = i + 1 < certs.length ? certs[i + 1] : root;
    let issued = false;
    let signatureOk = false;
    try {
      issued = certs[i].checkIssued(issuer);
      signatureOk = certs[i].verify(issuer.publicKey);
    } catch (err) {
      throw new AttestationError(`Certificate chain verification failed: ${err.message}`);
    }
    if (!issued || !signatureOk) {
      throw new AttestationError('Certificate chain does not lead to the Apple App Attestation root');
    }
  }
  const credCert = certs[0];

  // 2. Nonce: SHA-256(authData || clientDataHash) must match the extension.
  const nonce = sha256(Buffer.concat([authData, clientDataHash]));
  const certNonce = extractNonceFromCertificate(x5c[0]);
  if (!timingSafeEqual(nonce, certNonce)) {
    throw new AttestationError('Attestation nonce mismatch (challenge not bound)');
  }

  // 3. keyId must be SHA-256 of the credential public key (uncompressed point).
  let credPublicKey;
  try {
    credPublicKey = credCert.publicKey;
  } catch (err) {
    throw new AttestationError('Credential certificate has no usable public key');
  }
  const point = ecPointFromPublicKey(credPublicKey);
  if (!timingSafeEqual(sha256(point), keyIdBytes)) {
    throw new AttestationError('keyId does not match credential public key');
  }

  // 4. Authenticator data: rpIdHash, counter, aaguid, credential ID, COSE key.
  const parsed = parseAuthData(authData);
  if (!timingSafeEqual(parsed.rpIdHash, expectedRpIdHash(teamId, bundleId))) {
    throw new AttestationError('rpIdHash mismatch (wrong team/bundle)');
  }
  if (parsed.counter !== 0) {
    throw new AttestationError('Attestation counter must be 0');
  }
  let environment;
  if (parsed.aaguid && timingSafeEqual(parsed.aaguid, AAGUID_PRODUCTION)) {
    environment = 'production';
  } else if (parsed.aaguid && timingSafeEqual(parsed.aaguid, AAGUID_DEVELOPMENT)) {
    environment = 'development';
    if (!allowDevelopment) {
      throw new AttestationError('Development App Attest environment not accepted');
    }
  } else {
    throw new AttestationError('Unexpected aaguid (not an App Attest key)');
  }
  if (!parsed.credentialId || !timingSafeEqual(parsed.credentialId, keyIdBytes)) {
    throw new AttestationError('Attested credential ID does not equal keyId');
  }
  // The COSE public key in authData must be the same key as in the cert.
  let coseKey;
  try {
    coseKey = cbor.decode(Buffer.from(parsed.cosePublicKeyBytes));
  } catch (err) {
    throw new AttestationError('Attested COSE public key is not valid CBOR');
  }
  if (!(coseKey instanceof Map) || coseKey.get(1) !== 2 || coseKey.get(3) !== -7 ||
      coseKey.get(-1) !== 1 || !Buffer.isBuffer(coseKey.get(-2)) ||
      !Buffer.isBuffer(coseKey.get(-3))) {
    throw new AttestationError('Attested COSE public key is not EC2/ES256/P-256');
  }
  const cosePoint = Buffer.concat([
    Buffer.from([0x04]), coseKey.get(-2), coseKey.get(-3),
  ]);
  if (!timingSafeEqual(cosePoint, point)) {
    throw new AttestationError('COSE public key does not match credential certificate');
  }

  return {
    keyId: keyIdBytes,
    publicKeySpki: credPublicKey.export({ type: 'spki', format: 'der' }),
    counter: 0,
    environment,
  };
}

/**
 * Verifies an App Attest assertion.
 * @param {object} opts
 * @param {Buffer} opts.assertionObject CBOR assertion bytes
 * @param {Buffer} opts.clientDataHash 32-byte hash the app asserted over
 * @param {Buffer} opts.publicKeySpki attested public key (SPKI DER) from enrollment
 * @param {string} opts.teamId
 * @param {string} opts.bundleId
 * @param {number} opts.previousCounter last accepted counter for this key
 * @returns {{counter: number}}
 */
function verifyAssertion(opts) {
  const { assertionObject, clientDataHash, publicKeySpki, teamId, bundleId,
    previousCounter } = opts || {};
  if (!Buffer.isBuffer(assertionObject) || !Buffer.isBuffer(clientDataHash) ||
      clientDataHash.length !== 32 || !Buffer.isBuffer(publicKeySpki)) {
    throw new AttestationError('Malformed assertion input');
  }
  let decoded;
  try {
    decoded = cbor.decode(assertionObject);
  } catch (err) {
    throw new AttestationError(`Assertion object is not valid CBOR: ${err.message}`);
  }
  if (!(decoded instanceof Map)) throw new AttestationError('Assertion object is not a map');
  const signature = decoded.get('signature');
  const authData = decoded.get('authenticatorData');
  if (!Buffer.isBuffer(signature) || !Buffer.isBuffer(authData)) {
    throw new AttestationError('Assertion missing signature/authenticatorData');
  }
  const parsed = parseAuthData(authData);
  if (!timingSafeEqual(parsed.rpIdHash, expectedRpIdHash(teamId, bundleId))) {
    throw new AttestationError('Assertion rpIdHash mismatch (wrong team/bundle)');
  }
  if (typeof previousCounter === 'number' && parsed.counter <= previousCounter) {
    throw new AttestationError('Assertion counter did not increase (possible cloned app)');
  }
  let publicKey;
  try {
    publicKey = crypto.createPublicKey({ key: publicKeySpki, format: 'der', type: 'spki' });
  } catch (err) {
    throw new AttestationError('Stored attested public key is unusable');
  }
  // The Secure Enclave signs the digest SHA-256(authData || clientDataHash);
  // ECDSA-with-SHA256 verification over the concatenation checks exactly
  // that digest.
  let ok = false;
  try {
    ok = crypto.verify('sha256', Buffer.concat([authData, clientDataHash]), publicKey, signature);
  } catch (err) {
    ok = false;
  }
  if (!ok) throw new AttestationError('Assertion signature verification failed');
  return { counter: parsed.counter };
}

module.exports = {
  verifyAttestation,
  verifyAssertion,
  extractNonceFromCertificate,
  parseAuthData,
  AttestationError,
  APPLE_APP_ATTESTATION_ROOT_CA_PEM,
  NONCE_EXTENSION_OID,
};
