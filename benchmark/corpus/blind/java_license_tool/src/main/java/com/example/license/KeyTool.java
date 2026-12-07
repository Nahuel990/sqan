package com.example.license;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;

public final class KeyTool {
    public static void main(String[] args) throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance(CryptoAlgorithms.KEY_ALGORITHM);
        kpg.initialize(CryptoAlgorithms.KEY_SIZE);
        KeyPair pair = kpg.generateKeyPair();
        Files.write(Path.of(args[0] + ".key"), pair.getPrivate().getEncoded());
        Files.write(Path.of(args[0] + ".pub"), pair.getPublic().getEncoded());
        System.out.println(new LicenseSigner(Path.of(args[0] + ".key")).sign("{\"seats\":5}"));
    }
}
