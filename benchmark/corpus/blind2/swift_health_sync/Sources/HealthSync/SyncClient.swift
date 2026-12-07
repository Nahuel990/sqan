import CryptoKit
import Foundation

public struct SyncClient {
    let keys = KeyManager()

    public func upload(_ record: Data, peer: Curve25519.KeyAgreement.PublicKey) throws -> Data {
        let key = try keys.sessionKey(peer: peer)
        let sealed = try AES.GCM.seal(record, using: key)
        let signature = try keys.sign(sealed.combined!)
        return sealed.combined! + signature
    }
}
