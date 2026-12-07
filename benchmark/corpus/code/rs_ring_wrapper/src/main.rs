mod signer;

use ring::agreement;
use ring::rand::SystemRandom;
use ring::signature;
use signer::TokenSigner;

fn main() {
    let signer = TokenSigner::new(&signature::ECDSA_P256_SHA256_FIXED_SIGNING);
    let token = signer.sign(b"sub=alice;exp=1767225600");
    println!("token signature {} bytes, key {} bytes", token.len(), signer.public_key().len());

    let rng = SystemRandom::new();
    let my_key = agreement::EphemeralPrivateKey::generate(&agreement::X25519, &rng).unwrap();
    let peer_key = agreement::EphemeralPrivateKey::generate(&agreement::X25519, &rng).unwrap();
    let peer_public = agreement::UnparsedPublicKey::new(&agreement::X25519, peer_key.compute_public_key().unwrap());
    let len = agreement::agree_ephemeral(my_key, &peer_public, |secret| secret.len()).unwrap();
    println!("shared secret {} bytes", len);
}
