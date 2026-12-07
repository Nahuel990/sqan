package com.example.devices;

import java.io.IOException;
import java.io.InputStream;
import java.util.Properties;

public record SigningSettings(String keyAlgorithm, String curve, String signature, int validityDays) {

    public static SigningSettings load() throws IOException {
        Properties p = new Properties();
        try (InputStream in = SigningSettings.class.getResourceAsStream("/signing.properties")) {
            p.load(in);
        }
        return new SigningSettings(p.getProperty("signing.key.algorithm"), p.getProperty("signing.curve"),
                p.getProperty("signing.signature"), Integer.parseInt(p.getProperty("signing.validity.days")));
    }
}
