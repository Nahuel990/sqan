package com.acme.firmware;

import java.security.SecureRandom;
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.generators.Ed25519KeyPairGenerator;
import org.bouncycastle.crypto.params.Ed25519KeyGenerationParameters;
import org.bouncycastle.crypto.signers.Ed25519Signer;

public class FirmwareSigner {

    private final AsymmetricCipherKeyPair keyPair;

    public FirmwareSigner() {
        Ed25519KeyPairGenerator generator = new Ed25519KeyPairGenerator();
        generator.init(new Ed25519KeyGenerationParameters(new SecureRandom()));
        this.keyPair = generator.generateKeyPair();
    }

    public byte[] signImage(byte[] image) {
        Ed25519Signer signer = new Ed25519Signer();
        signer.init(true, keyPair.getPrivate());
        signer.update(image, 0, image.length);
        return signer.generateSignature();
    }
}
