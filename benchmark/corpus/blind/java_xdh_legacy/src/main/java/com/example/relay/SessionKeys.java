package com.example.relay;

import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import javax.crypto.KeyAgreement;

public final class SessionKeys {
    private final KeyPair local;

    public SessionKeys() throws GeneralSecurityException {
        this.local = KeyPairGenerator.getInstance("X25519").generateKeyPair();
    }

    public PublicKey publicKey() {
        return local.getPublic();
    }

    public byte[] agree(PublicKey peer) throws GeneralSecurityException {
        KeyAgreement ka = KeyAgreement.getInstance("XDH");
        ka.init(local.getPrivate());
        ka.doPhase(peer, true);
        return ka.generateSecret();
    }

    @Deprecated
    private static KeyPair legacyDsaIdentity() throws GeneralSecurityException {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("DSA");
        kpg.initialize(2048);
        return kpg.generateKeyPair();
    }
}
