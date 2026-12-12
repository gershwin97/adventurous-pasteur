'use strict';

const crypto = require('crypto');
const appAttest = require('./appAttest');
const { ApiError } = require('./errors');

/**
 * Device attestation dispatch.
 *
 * The wire schema is platform-neutral (v:1, platform, attestationType,
 * securityLevel); verification is dispatched by attestationType:
 *  - 'app-attest'      iOS App Attest, fully verified (./appAttest.js)
 *  - 'simulated'       software simulator, only when the server was started
 *                      with ALLOW_SIMULATED_BLE=true (default off)
 *  - 'play-integrity'  Android: schema accepted, verifier RESERVED —
 *  - 'key-attestation' explicitly rejected as not implemented. No Android
 *                      device can enroll or approve until a verifier lands;
 *                      nothing is silently trusted.
 */

const PLATFORMS = ['ios', 'android', 'simulator'];
const ATTESTATION_TYPES = ['app-attest', 'play-integrity', 'key-attestation', 'simulated'];
const SECURITY_LEVELS = ['secure-enclave', 'strongbox', 'tee', 'simulated'];
const ANDROID_TYPES = ['play-integrity', 'key-attestation'];

function androidNotImplemented(attestationType) {
  return new ApiError(
    'ATTESTATION_INVALID',
    `Android attestation verifier not implemented (attestationType=${attestationType}); ` +
      'the payload schema is accepted but Android enrollment/approval is not yet supported',
    403
  );
}

function simulatorDisabled() {
  return new ApiError(
    'ATTESTATION_INVALID',
    'Simulated device rejected: simulator is disabled on this server ' +
      '(set ALLOW_SIMULATED_BLE=true for development only)',
    403
  );
}

function decodeBase64(value, field) {
  if (typeof value !== 'string' || !value) {
    throw new ApiError('ATTESTATION_INVALID', `Missing attestation field: ${field}`, 400);
  }
  // Apple sends standard base64; accept base64url too for robustness.
  const buf = Buffer.from(value, 'base64');
  if (!buf.length) {
    throw new ApiError('ATTESTATION_INVALID', `Empty attestation field: ${field}`, 400);
  }
  return buf;
}

/**
 * Verifies a device-enroll attestation.
 * @returns fields to persist on the device record (attestKeyId,
 *          attestPublicKey (SPKI DER base64url), attestCounter, environment)
 */
function verifyEnrollmentAttestation({ payload, enrollmentChallengeHex, config }) {
  const { platform, attestationType, securityLevel, attestation } = payload;

  if (ANDROID_TYPES.includes(attestationType) || platform === 'android') {
    throw androidNotImplemented(attestationType);
  }

  if (attestationType === 'simulated') {
    if (!config.simulatorEnabled) throw simulatorDisabled();
    if (platform !== 'simulator' || securityLevel !== 'simulated') {
      throw new ApiError(
        'ATTESTATION_INVALID',
        'Simulated attestation requires platform=simulator and securityLevel=simulated',
        400
      );
    }
    return { environment: 'simulated' };
  }

  if (attestationType === 'app-attest') {
    if (platform !== 'ios' || securityLevel !== 'secure-enclave') {
      throw new ApiError(
        'ATTESTATION_INVALID',
        'App Attest requires platform=ios and securityLevel=secure-enclave',
        400
      );
    }
    if (!attestation || typeof attestation !== 'object') {
      throw new ApiError('ATTESTATION_INVALID', 'Missing attestation object', 400);
    }
    // The iOS app passes clientDataHash = SHA-256(enrollment challenge bytes)
    // to attestKey; the challenge is issued hex-encoded in session-info.
    const clientDataHash = crypto
      .createHash('sha256')
      .update(Buffer.from(enrollmentChallengeHex, 'hex'))
      .digest();
    try {
      const result = appAttest.verifyAttestation({
        keyId: attestation.keyId,
        attestationObject: decodeBase64(attestation.attestationObject, 'attestationObject'),
        clientDataHash,
        teamId: config.appAttest.teamId,
        bundleId: config.appAttest.bundleId,
        rootPem: config.appAttest.rootPem,
        allowDevelopment: config.appAttest.allowDevelopment,
      });
      return {
        attestKeyId: result.keyId.toString('base64'),
        attestPublicKey: result.publicKeySpki.toString('base64url'),
        attestCounter: result.counter,
        environment: result.environment,
      };
    } catch (err) {
      if (err instanceof ApiError) throw err;
      throw new ApiError('ATTESTATION_INVALID', err.message, 403);
    }
  }

  throw new ApiError(
    'ATTESTATION_INVALID',
    `Unsupported attestationType: ${attestationType}`,
    400
  );
}

/**
 * Early eligibility check for a device-approval, before signature work:
 * catches simulator-flag-off and the reserved Android verifier explicitly.
 */
function checkApprovalAttestationEligibility({ payload, device, config }) {
  if (payload.platform === 'android' || ANDROID_TYPES.includes(device.attestationType)) {
    throw androidNotImplemented(device.attestationType);
  }
  if (device.attestationType === 'simulated' || payload.platform === 'simulator') {
    if (!config.simulatorEnabled) throw simulatorDisabled();
    if (device.attestationType !== 'simulated' || payload.platform !== 'simulator') {
      throw new ApiError(
        'DEVICE_SIGNATURE_INVALID',
        'Approval platform does not match the authorized device',
        403
      );
    }
    return;
  }
  if (device.attestationType === 'app-attest' && payload.platform !== 'ios') {
    throw new ApiError(
      'DEVICE_SIGNATURE_INVALID',
      'Approval platform does not match the authorized device',
      403
    );
  }
}

/**
 * Verifies the attestation assertion attached to a device-approval.
 * @param {Buffer} digest SHA-256 of the device-approval preimage; the App
 *        Attest assertion must be over exactly this clientDataHash.
 * @returns {{newCounter: number|null}} counter to persist (App Attest only)
 */
function verifyApprovalAttestation({ payload, device, digest, config }) {
  checkApprovalAttestationEligibility({ payload, device, config });

  if (device.attestationType === 'simulated') {
    // Flag already checked; simulated approvals carry no assertion.
    return { newCounter: null };
  }

  if (device.attestationType === 'app-attest') {
    const assertion = payload.attestationAssertion;
    if (!assertion || typeof assertion !== 'object') {
      throw new ApiError(
        'ATTESTATION_INVALID',
        'Missing attestationAssertion for App Attest device',
        400
      );
    }
    const claimedHash = decodeBase64(assertion.clientDataHash, 'clientDataHash');
    if (claimedHash.length !== digest.length ||
        !crypto.timingSafeEqual(claimedHash, digest)) {
      throw new ApiError(
        'ATTESTATION_INVALID',
        'Assertion clientDataHash does not match the approval digest',
        403
      );
    }
    try {
      const result = appAttest.verifyAssertion({
        assertionObject: decodeBase64(assertion.assertionObject, 'assertionObject'),
        clientDataHash: digest,
        publicKeySpki: Buffer.from(device.attestPublicKey || '', 'base64url'),
        teamId: config.appAttest.teamId,
        bundleId: config.appAttest.bundleId,
        previousCounter: device.attestCounter || 0,
      });
      return { newCounter: result.counter };
    } catch (err) {
      if (err instanceof ApiError) throw err;
      throw new ApiError('ATTESTATION_INVALID', err.message, 403);
    }
  }

  throw new ApiError(
    'ATTESTATION_INVALID',
    `Unsupported device attestationType: ${device.attestationType}`,
    400
  );
}

module.exports = {
  PLATFORMS,
  ATTESTATION_TYPES,
  SECURITY_LEVELS,
  verifyEnrollmentAttestation,
  checkApprovalAttestationEligibility,
  verifyApprovalAttestation,
};
