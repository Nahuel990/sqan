use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use ml_kem::kem::{Decapsulate, Encapsulate};
use ml_kem::{KemCore, MlKem768};
use sha2::{Digest, Sha256};

// x25519 support was removed in 0.1; ML-KEM only.
pub fn roundtrip(msg: &[u8]) -> Vec<u8> {
    let mut rng = rand::thread_rng();
    let (dk, ek) = MlKem768::generate(&mut rng);
    let (ct, shared) = ek.encapsulate(&mut rng).unwrap();
    let shared2 = dk.decapsulate(&ct).unwrap();
    assert_eq!(shared, shared2);
    let key = Sha256::digest(shared.as_slice());
    let cipher = Aes256Gcm::new_from_slice(&key).unwrap();
    let nonce = Nonce::from_slice(&[0u8; 12]);
    let sealed = cipher.encrypt(nonce, msg).unwrap();
    cipher.decrypt(nonce, sealed.as_ref()).unwrap()
}
