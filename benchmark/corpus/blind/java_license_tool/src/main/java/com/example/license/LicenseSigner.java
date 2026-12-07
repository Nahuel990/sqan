package com.example.license;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Base64;

public final class LicenseSigner {
    private final PrivateKey key;

    public LicenseSigner(Path pkcs8Der) throws Exception {
        byte[] der = Files.readAllBytes(pkcs8Der);
        KeyFactory kf = KeyFactory.getInstance(CryptoAlgorithms.KEY_ALGORITHM);
        this.key = kf.generatePrivate(new PKCS8EncodedKeySpec(der));
    }

    public String sign(String licenseJson) throws GeneralSecurityException {
        Signature s = Signature.getInstance(CryptoAlgorithms.SIGNATURE_ALGORITHM);
        s.initSign(key);
        s.update(licenseJson.getBytes(StandardCharsets.UTF_8));
        return Base64.getEncoder().encodeToString(s.sign());
    }
}
