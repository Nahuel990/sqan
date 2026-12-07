import CryptoKit
import Foundation

/// Replaces the P256 key agreement used up to app version 4.x.
public struct Vault {
    private let kem = try! MLKEM768.PrivateKey()

    public var publicKey: MLKEM768.PublicKey { kem.publicKey }

    public func open(_ box: Data, encapsulated: Data) throws -> Data {
        let shared = try kem.decapsulate(encapsulated)
        let key = HKDF<SHA256>.deriveKey(inputKeyMaterial: shared, outputByteCount: 32)
        return try AES.GCM.open(AES.GCM.SealedBox(combined: box), using: key)
    }

    public func fingerprint() -> String {
        SHA256.hash(data: publicKey.rawRepresentation).map { String(format: "%02x", $0) }.joined()
    }
}
