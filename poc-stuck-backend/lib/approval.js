'use strict';

const crypto = require('crypto');

/**
 * Authorized-device approval signature (protocol v1).
 *
 * preimage = UTF8("device-approval/v1") || UTF8(c1) || UTF8(c2) ||
 *            UTF8(sessionId) || UTF8(origin) || UTF8(String(timestamp))
 * digest   = SHA-256(preimage)   (also the App Attest clientDataHash)
 * signature: ECDSA P-256 with SHA-256 over the preimage, wire format raw
 *            r||s (64 bytes, base64url). Public key: SPKI DER base64url.
 * Binding c1 (WebAuthn challenge) into the device signature makes the two
 * signatures inseparable across ceremonies; origin/sessionId prevent
 * cross-site / cross-session relay.
 */

function approvalPreimage({ c1, c2, sessionId, origin, timestamp }) {
  return Buffer.from(
    `device-approval/v1${c1}${c2}${sessionId}${origin}${String(timestamp)}`,
    'utf8'
  );
}

function approvalDigest(fields) {
  return crypto.createHash('sha256').update(approvalPreimage(fields)).digest();
}

/** Parses/validates an SPKI DER P-256 public key (base64url). Throws on bad input. */
function parseDevicePublicKey(base64url) {
  if (typeof base64url !== 'string' || !/^[A-Za-z0-9_-]+$/.test(base64url)) {
    throw new Error('devicePublicKey must be base64url SPKI DER');
  }
  const der = Buffer.from(base64url, 'base64url');
  const key = crypto.createPublicKey({ key: der, format: 'der', type: 'spki' });
  const jwk = key.export({ format: 'jwk' });
  if (jwk.kty !== 'EC' || jwk.crv !== 'P-256') {
    throw new Error('devicePublicKey must be an EC P-256 key');
  }
  // Re-export canonically so stored form is stable.
  return key.export({ type: 'spki', format: 'der' }).toString('base64url');
}

function verifyApprovalSignature({ devicePublicKey, signatureBase64url, fields }) {
  if (typeof signatureBase64url !== 'string' ||
      !/^[A-Za-z0-9_-]+$/.test(signatureBase64url)) {
    return false;
  }
  const signature = Buffer.from(signatureBase64url, 'base64url');
  if (signature.length !== 64) return false; // raw r||s only; DER is rejected
  try {
    const key = crypto.createPublicKey({
      key: Buffer.from(devicePublicKey, 'base64url'),
      format: 'der',
      type: 'spki',
    });
    return crypto.verify(
      'sha256',
      approvalPreimage(fields),
      { key, dsaEncoding: 'ieee-p1363' },
      signature
    );
  } catch (err) {
    return false;
  }
}

module.exports = {
  approvalPreimage,
  approvalDigest,
  parseDevicePublicKey,
  verifyApprovalSignature,
};
