package com.example.bridge;

import static org.junit.jupiter.api.Assertions.assertNotNull;

import java.security.KeyPairGenerator;
import java.security.Signature;
import org.junit.jupiter.api.Test;

class SessionKeysTest {
    @Test
    void auditRecordSignatureFixture() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("DSA");
        kpg.initialize(2048);
        Signature s = Signature.getInstance("SHA256withDSA");
        s.initSign(kpg.generateKeyPair().getPrivate());
        s.update(new byte[] {1, 2, 3});
        assertNotNull(s.sign());
    }
}
