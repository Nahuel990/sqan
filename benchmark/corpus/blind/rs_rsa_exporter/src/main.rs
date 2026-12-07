use rand::rngs::OsRng;
use rsa::{Pkcs1v15Encrypt, RsaPrivateKey, RsaPublicKey};

const BITS: usize = 2048;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut rng = OsRng;
    let private_key = RsaPrivateKey::new(&mut rng, BITS)?;
    let public_key = RsaPublicKey::from(&private_key);

    let export = std::fs::read("export.csv")?;
    let chunk = &export[..export.len().min(200)];
    let enc = public_key.encrypt(&mut rng, Pkcs1v15Encrypt, chunk)?;
    let dec = private_key.decrypt(Pkcs1v15Encrypt, &enc)?;
    assert_eq!(dec, chunk);
    std::fs::write("export.enc", enc)?;
    Ok(())
}
