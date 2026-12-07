package com.example.bridge;

import java.math.BigInteger;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import javax.crypto.KeyAgreement;
import javax.crypto.spec.DHParameterSpec;
import javax.crypto.spec.DHPublicKeySpec;

/** Key agreement with the host gateway (protocol fixed by the host side). */
public class SessionKeys {
    private final DHParameterSpec group;
    private final KeyPair ours;

    public SessionKeys(BigInteger p, BigInteger g) throws GeneralSecurityException {
        this.group = new DHParameterSpec(p, g);
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("DiffieHellman");
        kpg.initialize(group);
        this.ours = kpg.generateKeyPair();
    }

    public byte[] agree(BigInteger peerY) throws GeneralSecurityException {
        PublicKey peer = KeyFactory.getInstance("DH").generatePublic(new DHPublicKeySpec(peerY, group.getP(), group.getG()));
        KeyAgreement ka = KeyAgreement.getInstance("DH");
        ka.init(ours.getPrivate());
        ka.doPhase(peer, true);
        return ka.generateSecret();
    }
}
