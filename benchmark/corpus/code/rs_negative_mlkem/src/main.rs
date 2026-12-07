use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use ml_kem::kem::{Decapsulate, Encapsulate};
use ml_kem::{KemCore, MlKem768};
use rand::rngs::OsRng;
use rand::RngCore;

// Replaces the RSA-OAEP key transport used before v3.
fn main() {
    let mut rng = OsRng;
    let (decaps_key, encaps_key) = MlKem768::generate(&mut rng);

    let (ciphertext, sender_secret) = encaps_key.encapsulate(&mut rng).expect("encapsulation failed");
    let receiver_secret = decaps_key.decapsulate(&ciphertext).expect("decapsulation failed");
    assert_eq!(sender_secret, receiver_secret);

    let cipher = Aes256Gcm::new_from_slice(&sender_secret[..]).expect("bad key length");
    let mut nonce = [0u8; 12];
    rng.fill_bytes(&mut nonce);
    let sealed = cipher
        .encrypt(Nonce::from_slice(&nonce), b"payroll batch 2026-12".as_ref())
        .expect("encryption failed");
    println!("sealed {} bytes", sealed.len());
}
