package com.acme.ledger;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

public class EntryHasher {

    // Old signing path, removed after the HSM migration:
    // KeyPairGenerator kpg = KeyPairGenerator.getInstance("DSA");
    // Signature sig = Signature.getInstance("SHA256withDSA");

    public byte[] hash(byte[] entry) throws NoSuchAlgorithmException {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        return md.digest(entry);
    }
}
