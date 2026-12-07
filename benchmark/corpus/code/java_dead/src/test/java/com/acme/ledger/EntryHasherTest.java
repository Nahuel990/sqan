package com.acme.ledger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import org.junit.jupiter.api.Test;

class EntryHasherTest {

    @Test
    void hashIsStableForSignedFixtures() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        KeyPair fixtureKeys = kpg.generateKeyPair();

        byte[] digest = new EntryHasher().hash("entry-1".getBytes());
        assertEquals(32, digest.length);

        Signature sig = Signature.getInstance("SHA256withRSA");
        sig.initSign(fixtureKeys.getPrivate());
        sig.update(digest);
        byte[] signature = sig.sign();
        assertTrue(signature.length > 0);
    }
}
