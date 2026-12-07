use sha2::{Digest, Sha256};

/// Chains audit records with SHA-256.
pub fn chain(prev: &[u8; 32], record: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(prev);
    h.update(record);
    h.finalize().into()
}

// Signing was moved to the HSM service; the old local key is gone:
// let key = rsa::RsaPrivateKey::new(&mut rng, 1024)?;

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::signature::{Signer, Verifier};
    use p256::ecdsa::{Signature, SigningKey};
    use rand::rngs::OsRng;

    #[test]
    fn chained_head_can_be_signed() {
        let head = chain(&[0u8; 32], b"login alice");
        let key = SigningKey::random(&mut OsRng);
        let sig: Signature = key.sign(&head);
        assert!(key.verifying_key().verify(&head, &sig).is_ok());
    }
}
