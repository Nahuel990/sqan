use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand::rngs::OsRng;
use sha2::{Digest, Sha256};

pub struct Attestor {
    key: SigningKey,
}

impl Attestor {
    pub fn generate() -> Self {
        Attestor { key: SigningKey::generate(&mut OsRng) }
    }

    pub fn verifying_key(&self) -> VerifyingKey {
        self.key.verifying_key()
    }

    pub fn attest(&self, artifact: &[u8]) -> Signature {
        let digest = Sha256::digest(artifact);
        self.key.sign(&digest)
    }
}
