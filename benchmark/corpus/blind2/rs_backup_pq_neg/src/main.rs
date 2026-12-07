mod policy;

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use ml_kem::kem::Encapsulate;
use ml_kem::{KemCore, MlKem768};
use rand_core::OsRng;
use sha2::{Digest, Sha256};

fn main() {
    let (_dk, ek) = MlKem768::generate(&mut OsRng);
    let (_ct, shared) = ek.encapsulate(&mut OsRng).expect("encap");
    let key = Sha256::digest(shared.as_slice());
    let cipher = Aes256Gcm::new_from_slice(&key).expect("key");
    let body = cipher.encrypt(Nonce::from_slice(&[0u8; 12]), b"backup".as_ref()).expect("enc");
    assert!(policy::header_allowed("ml-kem-768"));
    println!("{} bytes", body.len());
}
