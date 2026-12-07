use ed25519_dalek::{Signer, SigningKey, Verifier};
use rand::rngs::OsRng;
use x25519_dalek::{EphemeralSecret, PublicKey};

struct Identity {
    key: SigningKey,
}

impl Identity {
    fn new() -> Self {
        Identity { key: SigningKey::generate(&mut OsRng) }
    }

    fn sign_hello(&self, eph_pub: &PublicKey) -> ed25519_dalek::Signature {
        self.key.sign(eph_pub.as_bytes())
    }
}

fn main() {
    let identity = Identity::new();

    let my_secret = EphemeralSecret::random_from_rng(OsRng);
    let my_public = PublicKey::from(&my_secret);
    let hello_sig = identity.sign_hello(&my_public);
    identity
        .key
        .verifying_key()
        .verify(my_public.as_bytes(), &hello_sig)
        .expect("bad hello signature");

    let peer_secret = EphemeralSecret::random_from_rng(OsRng);
    let peer_public = PublicKey::from(&peer_secret);
    let shared = my_secret.diffie_hellman(&peer_public);
    println!("link key established: {} bytes", shared.as_bytes().len());
}
