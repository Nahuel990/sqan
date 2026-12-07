package com.example.relay;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import javax.crypto.KeyAgreement;
import org.junit.jupiter.api.Test;

class SessionKeysTest {
    @Test
    void agreesWithPeer() throws Exception {
        SessionKeys a = new SessionKeys();
        SessionKeys b = new SessionKeys();
        assertArrayEquals(a.agree(b.publicKey()), b.agree(a.publicKey()));
    }

    @Test
    void oldServerStillUsesFiniteFieldDh() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("DH");
        kpg.initialize(2048);
        KeyPair p = kpg.generateKeyPair();
        KeyAgreement ka = KeyAgreement.getInstance("DH");
        ka.init(p.getPrivate());
    }
}
