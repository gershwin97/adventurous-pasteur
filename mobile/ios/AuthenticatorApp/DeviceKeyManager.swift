import Foundation
import Security
import CryptoKit
import LocalAuthentication

// MARK: - Keychain helper (ThisDeviceOnly generic-password items)

/// Minimal Keychain wrapper for small string values that must never leave
/// this device (App Attest keyId, server-issued deviceId).
enum KeychainStore {
    private static let service = "gershwin.AuthenticatorApp.device-binding"

    static func set(_ value: String, account: String) {
        let baseQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account
        ]
        SecItemDelete(baseQuery as CFDictionary)

        var attributes = baseQuery
        attributes[kSecValueData as String] = Data(value.utf8)
        // ThisDeviceOnly: not synced via iCloud Keychain, not restored to a
        // different device from a backup.
        attributes[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        SecItemAdd(attributes as CFDictionary, nil)
    }

    static func get(account: String) -> String? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]
        var item: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &item) == errSecSuccess,
              let data = item as? Data else {
            return nil
        }
        return String(data: data, encoding: .utf8)
    }

    static func delete(account: String) {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account
        ]
        SecItemDelete(query as CFDictionary)
    }
}

// MARK: - Device key (Secure Enclave P-256)

/// The unique authorized-device key.
///
/// - P-256 key pair generated inside the Secure Enclave; the private key is
///   non-exportable and never leaves the chip.
/// - Access control: `kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly` +
///   `.privateKeyUsage` + `.biometryCurrentSet`, so every signature requires
///   Face ID / Touch ID with the currently enrolled biometry set (enrolling
///   a new face/finger invalidates use until re-binding).
/// - Wire formats per protocol contract v2: public key as SPKI DER
///   (base64url), signatures as raw `r || s` (64 bytes, base64url).
final class DeviceKeyManager {
    static let shared = DeviceKeyManager()

    private let keyTag = Data("gershwin.AuthenticatorApp.device-key.v1".utf8)

    private init() {}

    enum DeviceKeyError: LocalizedError {
        case accessControlCreationFailed
        case keyGenerationFailed(OSStatus)
        case keyNotFound
        case publicKeyExportFailed
        case signingFailed(String)
        case invalidSignatureEncoding

        var errorDescription: String? {
            switch self {
            case .accessControlCreationFailed:
                return "Could not create Secure Enclave access control. A device passcode and Face ID / Touch ID are required."
            case .keyGenerationFailed(let status):
                return "Secure Enclave key generation failed (OSStatus \(status)). A physical device with a passcode is required; the iOS Simulator has no Secure Enclave."
            case .keyNotFound:
                return "No authorized-device key exists on this phone. Bind this device first (register / recover)."
            case .publicKeyExportFailed:
                return "Could not export the device public key."
            case .signingFailed(let message):
                return "Device signature failed: \(message)"
            case .invalidSignatureEncoding:
                return "Device signature had an unexpected encoding."
            }
        }
    }

    var hasDeviceKey: Bool {
        (try? privateKeyReference(authenticationContext: nil)) != nil
    }

    /// Returns the existing device key, creating it in the Secure Enclave on
    /// first use. Re-binding (recover) reuses the same non-exportable key;
    /// freshness comes from the new App Attest key attested at enrollment.
    @discardableResult
    func ensureDeviceKey() throws -> SecKey {
        if let existing = try? privateKeyReference(authenticationContext: nil) {
            return existing
        }
        return try createDeviceKey()
    }

    /// Deletes the device key. After this the phone can no longer approve
    /// logins until it is bound again (register / recover).
    func deleteDeviceKey() {
        let query: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: keyTag,
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom
        ]
        SecItemDelete(query as CFDictionary)
    }

    private func createDeviceKey() throws -> SecKey {
        var accessControlError: Unmanaged<CFError>?
        guard let accessControl = SecAccessControlCreateWithFlags(
            kCFAllocatorDefault,
            kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
            [.privateKeyUsage, .biometryCurrentSet],
            &accessControlError
        ) else {
            throw DeviceKeyError.accessControlCreationFailed
        }

        let privateKeyAttributes: [String: Any] = [
            kSecAttrIsPermanent as String: true,
            kSecAttrApplicationTag as String: keyTag,
            kSecAttrAccessControl as String: accessControl
        ]
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 256,
            kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
            kSecPrivateKeyAttrs as String: privateKeyAttributes
        ]

        var generationError: Unmanaged<CFError>?
        guard let privateKey = SecKeyCreateRandomKey(attributes as CFDictionary, &generationError) else {
            let status = generationError.map { CFErrorGetCode($0.takeRetainedValue()) } ?? -1
            // A key already exists under this tag (e.g. reference lookup
            // failed transiently): reuse it instead of failing enrollment.
            if status == Int(errSecDuplicateItem),
               let existing = try? privateKeyReference(authenticationContext: nil) {
                return existing
            }
            throw DeviceKeyError.keyGenerationFailed(OSStatus(status))
        }
        return privateKey
    }

    private func privateKeyReference(authenticationContext: LAContext?) throws -> SecKey {
        var query: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: keyTag,
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecReturnRef as String: true
        ]
        if let authenticationContext {
            query[kSecUseAuthenticationContext as String] = authenticationContext
        }
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        guard status == errSecSuccess, let item else {
            throw DeviceKeyError.keyNotFound
        }
        // CFTypeRef from SecItemCopyMatching with kSecReturnRef is a SecKey.
        return item as! SecKey
    }

    /// SPKI DER encoding of the device public key, base64url (no padding).
    func publicKeySPKIBase64URL() throws -> String {
        let privateKey = try ensureDeviceKey()
        guard let publicKey = SecKeyCopyPublicKey(privateKey) else {
            throw DeviceKeyError.publicKeyExportFailed
        }
        var exportError: Unmanaged<CFError>?
        guard let x963 = SecKeyCopyExternalRepresentation(publicKey, &exportError) as Data?,
              x963.count == 65, x963.first == 0x04 else {
            throw DeviceKeyError.publicKeyExportFailed
        }
        // SubjectPublicKeyInfo prefix for id-ecPublicKey / prime256v1:
        // SEQUENCE { SEQUENCE { OID 1.2.840.10045.2.1, OID 1.2.840.10045.3.1.7 },
        //            BIT STRING (0 unused bits) || 0x04 || X || Y }
        let spkiPrefix: [UInt8] = [
            0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01,
            0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00
        ]
        var spki = Data(spkiPrefix)
        spki.append(x963)
        return Self.base64URLEncode(spki)
    }

    /// Builds the contract preimage for a login approval:
    /// `UTF8("device-approval/v1") || UTF8(c1) || UTF8(c2) ||
    ///  UTF8(sessionId) || UTF8(origin) || UTF8(String(timestamp))`
    static func approvalPreimage(c1: String, c2: String, sessionId: String, origin: String, timestamp: Int) -> Data {
        var preimage = Data()
        for part in ["device-approval/v1", c1, c2, sessionId, origin, String(timestamp)] {
            preimage.append(Data(part.utf8))
        }
        return preimage
    }

    /// Signs the approval preimage with the Secure Enclave key. The
    /// `.biometryCurrentSet` access control makes this present the Face ID /
    /// Touch ID prompt; `reason` is shown in that prompt.
    ///
    /// - Returns: raw `r || s` signature (64 bytes) and SHA-256(preimage),
    ///   which is also the App Attest assertion `clientDataHash`.
    func signApproval(preimage: Data, reason: String) throws -> (rawSignature: Data, digest: Data) {
        let context = LAContext()
        context.localizedReason = reason
        let privateKey = try privateKeyReference(authenticationContext: context)

        var signError: Unmanaged<CFError>?
        // .ecdsaSignatureMessageX962SHA256 hashes the message with SHA-256
        // internally, matching "ECDSA P-256 with SHA-256 over preimage".
        guard let derSignature = SecKeyCreateSignature(
            privateKey,
            .ecdsaSignatureMessageX962SHA256,
            preimage as CFData,
            &signError
        ) as Data? else {
            let message = signError.map { String(describing: $0.takeRetainedValue()) } ?? "unknown error"
            throw DeviceKeyError.signingFailed(message)
        }

        let rawSignature = try Self.rawSignature(fromDER: derSignature)
        let digest = Data(SHA256.hash(data: preimage))
        return (rawSignature, digest)
    }

    /// Converts an ASN.1 DER ECDSA signature to raw `r || s` (32 bytes each).
    static func rawSignature(fromDER der: Data) throws -> Data {
        let bytes = [UInt8](der)
        var offset = 0

        func readByte() throws -> UInt8 {
            guard offset < bytes.count else { throw DeviceKeyError.invalidSignatureEncoding }
            defer { offset += 1 }
            return bytes[offset]
        }
        func readInteger() throws -> Data {
            guard try readByte() == 0x02 else { throw DeviceKeyError.invalidSignatureEncoding }
            let length = Int(try readByte())
            guard length > 0, offset + length <= bytes.count else {
                throw DeviceKeyError.invalidSignatureEncoding
            }
            var value = Data(bytes[offset..<(offset + length)])
            offset += length
            // Strip DER sign padding, then left-pad to the 32-byte field size.
            while value.count > 32, value.first == 0x00 {
                value.removeFirst()
            }
            guard value.count <= 32 else { throw DeviceKeyError.invalidSignatureEncoding }
            if value.count < 32 {
                value = Data(repeating: 0, count: 32 - value.count) + value
            }
            return value
        }

        guard try readByte() == 0x30 else { throw DeviceKeyError.invalidSignatureEncoding }
        _ = try readByte() // SEQUENCE length (short form; P-256 DER is < 128 bytes)
        let r = try readInteger()
        let s = try readInteger()
        return r + s
    }

    static func base64URLEncode(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    static func data(fromHex hex: String) -> Data? {
        let cleaned = hex.trimmingCharacters(in: .whitespacesAndNewlines)
        guard cleaned.count % 2 == 0 else { return nil }
        var data = Data(capacity: cleaned.count / 2)
        var index = cleaned.startIndex
        while index < cleaned.endIndex {
            let next = cleaned.index(index, offsetBy: 2)
            guard let byte = UInt8(cleaned[index..<next], radix: 16) else { return nil }
            data.append(byte)
            index = next
        }
        return data
    }
}
