import Foundation
import DeviceCheck
import CryptoKit

/// App Attest (genuine-device / genuine-app proof) for the authorized device.
///
/// - Enrollment: `generateKey` + `attestKey` with
///   `clientDataHash = SHA-256(enrollmentChallenge bytes)` where the
///   challenge arrives hex-encoded in the `session-info` event.
/// - Login approval: `generateAssertion` with `clientDataHash` equal to the
///   SHA-256 digest of the device-approval preimage, so the assertion is
///   bound to exactly the same data the Secure Enclave key signed.
/// - The App Attest `keyId` is stored in the Keychain with
///   `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` (see `KeychainStore`).
///
/// A freshly attested key is kept in a "pending" slot and promoted to
/// "active" when the server confirms enrollment (`device-enrolled` /
/// `registration-complete`); assertions prefer the active key and fall back
/// to the pending one, so a re-bind whose confirmation never reaches the
/// phone still works, and a rejected re-bind does not destroy the previous
/// working keyId.
final class AppAttestManager {
    static let shared = AppAttestManager()

    private let service = DCAppAttestService.shared
    private let activeKeyIdAccount = "app-attest-key-id.active"
    private let pendingKeyIdAccount = "app-attest-key-id.pending"
    private let activeDeviceIdAccount = "device-id.active"
    private let pendingDeviceIdAccount = "device-id.pending"

    private init() {}

    enum AppAttestError: LocalizedError {
        case notSupported
        case noAttestedKey
        case underlying(Error)

        var errorDescription: String? {
            switch self {
            case .notSupported:
                return "App Attest is not supported on this device. A physical iPhone with the App Attest entitlement is required (not the Simulator)."
            case .noAttestedKey:
                return "No attested App Attest key exists on this phone. Bind this device first (register / recover)."
            case .underlying(let error):
                return "App Attest failed: \(error.localizedDescription)"
            }
        }
    }

    struct EnrollmentAttestation {
        let keyId: String
        /// Standard base64, per protocol contract (Apple attestation object).
        let attestationObjectBase64: String
    }

    struct ApprovalAssertion {
        /// Standard base64, per protocol contract (Apple assertion object).
        let assertionObjectBase64: String
        /// Base64url (no padding) of the clientDataHash that was asserted.
        let clientDataHashBase64URL: String
    }

    var isSupported: Bool { service.isSupported }

    /// Generates a new App Attest key and attests it against the server's
    /// enrollment challenge. The new keyId is stored as pending until the
    /// server confirms the enrollment.
    func attestForEnrollment(enrollmentChallengeHex: String) async throws -> EnrollmentAttestation {
        guard service.isSupported else { throw AppAttestError.notSupported }

        let challengeData = DeviceKeyManager.data(fromHex: enrollmentChallengeHex)
            ?? Data(enrollmentChallengeHex.utf8)
        let clientDataHash = Data(SHA256.hash(data: challengeData))

        let keyId: String = try await withCheckedThrowingContinuation { continuation in
            service.generateKey { keyId, error in
                if let keyId {
                    continuation.resume(returning: keyId)
                } else {
                    continuation.resume(throwing: AppAttestError.underlying(
                        error ?? NSError(domain: "AppAttest", code: -1)
                    ))
                }
            }
        }

        let attestationObject: Data = try await withCheckedThrowingContinuation { continuation in
            service.attestKey(keyId, clientDataHash: clientDataHash) { attestationObject, error in
                if let attestationObject {
                    continuation.resume(returning: attestationObject)
                } else {
                    continuation.resume(throwing: AppAttestError.underlying(
                        error ?? NSError(domain: "AppAttest", code: -2)
                    ))
                }
            }
        }

        KeychainStore.set(keyId, account: pendingKeyIdAccount)
        return EnrollmentAttestation(
            keyId: keyId,
            attestationObjectBase64: attestationObject.base64EncodedString()
        )
    }

    /// Generates an assertion over `clientDataHash` (the SHA-256 digest of
    /// the device-approval preimage) using the attested key.
    func assertion(clientDataHash: Data) async throws -> ApprovalAssertion {
        guard service.isSupported else { throw AppAttestError.notSupported }
        guard let keyId = KeychainStore.get(account: activeKeyIdAccount)
            ?? KeychainStore.get(account: pendingKeyIdAccount) else {
            throw AppAttestError.noAttestedKey
        }

        let assertionObject: Data = try await withCheckedThrowingContinuation { continuation in
            service.generateAssertion(keyId, clientDataHash: clientDataHash) { assertionObject, error in
                if let assertionObject {
                    continuation.resume(returning: assertionObject)
                } else {
                    continuation.resume(throwing: AppAttestError.underlying(
                        error ?? NSError(domain: "AppAttest", code: -3)
                    ))
                }
            }
        }

        return ApprovalAssertion(
            assertionObjectBase64: assertionObject.base64EncodedString(),
            clientDataHashBase64URL: DeviceKeyManager.base64URLEncode(clientDataHash)
        )
    }

    // MARK: - Enrollment confirmation / device identity

    /// Server-issued deviceId to include in `device-approval`, if known.
    var deviceId: String? {
        KeychainStore.get(account: activeDeviceIdAccount)
            ?? KeychainStore.get(account: pendingDeviceIdAccount)
    }

    /// Records a deviceId learned from the server and promotes the pending
    /// App Attest key to active.
    func confirmEnrollment(deviceId: String?) {
        if let pendingKeyId = KeychainStore.get(account: pendingKeyIdAccount) {
            KeychainStore.set(pendingKeyId, account: activeKeyIdAccount)
            KeychainStore.delete(account: pendingKeyIdAccount)
        }
        if let deviceId, !deviceId.isEmpty {
            KeychainStore.set(deviceId, account: activeDeviceIdAccount)
            KeychainStore.delete(account: pendingDeviceIdAccount)
        }
    }

    /// Forgets the attested key and device identity (used by the in-app
    /// "reset device binding" action together with deleting the Secure
    /// Enclave key).
    func reset() {
        for account in [activeKeyIdAccount, pendingKeyIdAccount, activeDeviceIdAccount, pendingDeviceIdAccount] {
            KeychainStore.delete(account: account)
        }
    }
}
