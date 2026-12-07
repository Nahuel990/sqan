use rand::rngs::OsRng;
use rsa::{Pkcs1v15Encrypt, RsaPrivateKey, RsaPublicKey};

fn main() {
    let mut rng = OsRng;
    let private_key = RsaPrivateKey::new(&mut rng, 2048).expect("key generation failed");
    let public_key = RsaPublicKey::from(&private_key);

    let license_key = b"LIC-2026-ACME-0042";
    let wrapped = public_key
        .encrypt(&mut rng, Pkcs1v15Encrypt, &license_key[..])
        .expect("encryption failed");
    let unwrapped = private_key
        .decrypt(Pkcs1v15Encrypt, &wrapped)
        .expect("decryption failed");
    assert_eq!(&unwrapped[..], &license_key[..]);
    println!("license key wrapped: {} bytes", wrapped.len());
}
