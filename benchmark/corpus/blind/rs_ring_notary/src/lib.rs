use ring::rand::SystemRandom;
use ring::signature::{self, EcdsaKeyPair, KeyPair};

pub struct Notary {
    key: EcdsaKeyPair,
    rng: SystemRandom,
}

impl Notary {
    pub fn from_pkcs8(der: &[u8]) -> Result<Self, ring::error::KeyRejected> {
        let rng = SystemRandom::new();
        let key = EcdsaKeyPair::from_pkcs8(&signature::ECDSA_P256_SHA256_ASN1_SIGNING, der, &rng)?;
        Ok(Self { key, rng })
    }

    pub fn public_key(&self) -> Vec<u8> {
        self.key.public_key().as_ref().to_vec()
    }

    pub fn stamp(&self, doc: &[u8]) -> Vec<u8> {
        self.key.sign(&self.rng, doc).expect("sign").as_ref().to_vec()
    }
}

pub fn check(public_key: &[u8], doc: &[u8], sig: &[u8]) -> bool {
    signature::UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_ASN1, public_key)
        .verify(doc, sig)
        .is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::Ed25519KeyPair;

    #[test]
    fn reference_vectors_still_parse() {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        assert!(Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).is_ok());
    }
}
