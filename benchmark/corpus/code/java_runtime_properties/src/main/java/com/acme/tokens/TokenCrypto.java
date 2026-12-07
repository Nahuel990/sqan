package com.acme.tokens;

import java.io.IOException;
import java.io.InputStream;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.util.Properties;

public class TokenCrypto {

    private final Properties props = new Properties();
    private final KeyPair keyPair;

    public TokenCrypto() throws IOException, GeneralSecurityException {
        try (InputStream in = TokenCrypto.class.getResourceAsStream("/application.properties")) {
            props.load(in);
        }
        String keyAlg = props.getProperty("crypto.keypair.algorithm");
        String curve = props.getProperty("crypto.keypair.curve");

        KeyPairGenerator kpg = KeyPairGenerator.getInstance(keyAlg);
        kpg.initialize(new ECGenParameterSpec(curve));
        this.keyPair = kpg.generateKeyPair();
    }

    public byte[] sign(byte[] claims) throws GeneralSecurityException {
        Signature sig = Signature.getInstance(props.getProperty("crypto.signature.algorithm"));
        sig.initSign(keyPair.getPrivate());
        sig.update(claims);
        return sig.sign();
    }
}
