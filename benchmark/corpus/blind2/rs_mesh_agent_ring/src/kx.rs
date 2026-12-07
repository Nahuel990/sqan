use ring::agreement::{agree_ephemeral, EphemeralPrivateKey, UnparsedPublicKey, X25519};
use ring::rand::SystemRandom;

pub fn ephemeral(rng: &SystemRandom) -> (EphemeralPrivateKey, Vec<u8>) {
    let sk = EphemeralPrivateKey::generate(&X25519, rng).expect("keygen");
    let pk = sk.compute_public_key().expect("pub").as_ref().to_vec();
    (sk, pk)
}

pub fn shared(sk: EphemeralPrivateKey, peer: &[u8]) -> [u8; 32] {
    agree_ephemeral(sk, &UnparsedPublicKey::new(&X25519, peer), |k| {
        let mut out = [0u8; 32];
        out.copy_from_slice(k);
        out
    })
    .expect("agree")
}
