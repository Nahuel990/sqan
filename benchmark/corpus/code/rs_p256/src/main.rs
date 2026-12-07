use p256::ecdh::EphemeralSecret;
use p256::ecdsa::signature::{Signer, Verifier};
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use p256::PublicKey;
use rand::rngs::OsRng;

fn attest(report: &[u8]) -> (VerifyingKey, Signature) {
    let signing_key = SigningKey::random(&mut OsRng);
    let signature: Signature = signing_key.sign(report);
    (VerifyingKey::from(&signing_key), signature)
}

fn session_secret(peer: &PublicKey) -> Vec<u8> {
    let ephemeral = EphemeralSecret::random(&mut OsRng);
    let shared = ephemeral.diffie_hellman(peer);
    shared.raw_secret_bytes().to_vec()
}

fn main() {
    let report = b"device=sensor-17;fw=3.2.0";
    let (vk, sig) = attest(report);
    vk.verify(report, &sig).expect("bad signature");

    let peer = EphemeralSecret::random(&mut OsRng).public_key();
    let secret = session_secret(&peer);
    println!("attested, session secret {} bytes", secret.len());
}
