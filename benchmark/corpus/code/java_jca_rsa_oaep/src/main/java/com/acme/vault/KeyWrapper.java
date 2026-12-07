package com.acme.vault;

import java.security.GeneralSecurityException;
import java.security.PublicKey;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;

public class KeyWrapper {

    private final PublicKey recipientKey;

    public KeyWrapper(PublicKey recipientKey) {
        this.recipientKey = recipientKey;
    }

    public SecretKey newDataKey() throws GeneralSecurityException {
        KeyGenerator keyGen = KeyGenerator.getInstance("AES");
        keyGen.init(256);
        return keyGen.generateKey();
    }

    public byte[] wrap(SecretKey dataKey) throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
        cipher.init(Cipher.WRAP_MODE, recipientKey);
        return cipher.wrap(dataKey);
    }
}
