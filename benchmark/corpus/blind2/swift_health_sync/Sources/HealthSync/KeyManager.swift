import CryptoKit
import Foundation
import Security

public final class KeyManager {
    public let signing = P256.Signing.PrivateKey()
    private let agreement = Curve25519.KeyAgreement.PrivateKey()

    public init() {}

    public func sessionKey(peer: Curve25519.KeyAgreement.PublicKey) throws -> SymmetricKey {
        let secret = try agreement.sharedSecretFromKeyAgreement(with: peer)
        return secret.hkdfDerivedSymmetricKey(using: SHA256.self, salt: Data(), sharedInfo: Data("sync".utf8),
                                              outputByteCount: 32)
    }

    public func sign(_ record: Data) throws -> Data {
        try signing.signature(for: record).derRepresentation
    }

    public static func legacyServerKey() throws -> SecKey {
        let attrs: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
            kSecAttrKeySizeInBits as String: 2048,
        ]
        var error: Unmanaged<CFError>?
        guard let key = SecKeyCreateRandomKey(attrs as CFDictionary, &error) else {
            throw error!.takeRetainedValue() as Error
        }
        return key
    }
}
