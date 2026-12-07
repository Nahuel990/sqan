package com.acme.pq;

import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import javax.crypto.Cipher;
import javax.crypto.KEM;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

// Migrated from RSA-2048 and ECDH P-256 to ML-KEM / ML-DSA (JDK 24, JEP 496 and 497).
public class PqChannel {

    public KeyPair newKemKeyPair() throws GeneralSecurityException {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("ML-KEM-768");
        return kpg.generateKeyPair();
    }

    public KEM.Encapsulated encapsulate(PublicKey peer) throws GeneralSecurityException {
        KEM kem = KEM.getInstance("ML-KEM");
        return kem.newEncapsulator(peer).encapsulate();
    }

    public byte[] signHandshake(KeyPair mlDsaKeys, byte[] transcript) throws GeneralSecurityException {
        Signature sig = Signature.getInstance("ML-DSA");
        sig.initSign(mlDsaKeys.getPrivate());
        sig.update(transcript);
        return sig.sign();
    }

    public byte[] seal(SecretKey sessionKey, byte[] plaintext) throws GeneralSecurityException {
        byte[] iv = new byte[12];
        new SecureRandom().nextBytes(iv);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, sessionKey, new GCMParameterSpec(128, iv));
        return cipher.doFinal(plaintext);
    }
}
