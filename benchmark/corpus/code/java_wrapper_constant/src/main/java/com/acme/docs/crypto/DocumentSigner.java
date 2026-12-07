package com.acme.docs.crypto;

import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.Signature;

public class DocumentSigner {

    public KeyPair generateKeys() throws GeneralSecurityException {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance(CryptoConstants.KEY_ALGORITHM);
        kpg.initialize(CryptoConstants.KEY_SIZE);
        return kpg.generateKeyPair();
    }

    public byte[] sign(PrivateKey key, byte[] document) throws GeneralSecurityException {
        Signature sig = Signature.getInstance(CryptoConstants.SIGNATURE_ALGORITHM);
        sig.initSign(key);
        sig.update(document);
        return sig.sign();
    }
}
