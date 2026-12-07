package com.example.devices;

import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;

public class CertService {
    private final SigningSettings settings;
    private final KeyPair caKey;

    public CertService(SigningSettings settings) throws GeneralSecurityException {
        this.settings = settings;
        KeyPairGenerator kpg = KeyPairGenerator.getInstance(settings.keyAlgorithm());
        kpg.initialize(new ECGenParameterSpec(settings.curve()));
        this.caKey = kpg.generateKeyPair();
    }

    public byte[] signTbs(byte[] tbsCertificate) throws GeneralSecurityException {
        Signature s = Signature.getInstance(settings.signature());
        s.initSign(caKey.getPrivate());
        s.update(tbsCertificate);
        return s.sign();
    }
}
