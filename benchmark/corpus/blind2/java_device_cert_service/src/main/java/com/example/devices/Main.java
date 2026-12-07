package com.example.devices;

import java.nio.file.Files;
import java.nio.file.Path;

public class Main {
    public static void main(String[] args) throws Exception {
        CertService ca = new CertService(SigningSettings.load());
        byte[] tbs = Files.readAllBytes(Path.of(args[0]));
        Files.write(Path.of(args[0] + ".sig"), ca.signTbs(tbs));
    }
}
