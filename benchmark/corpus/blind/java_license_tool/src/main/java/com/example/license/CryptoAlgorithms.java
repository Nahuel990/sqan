package com.example.license;

final class CryptoAlgorithms {
    static final String KEY_ALGORITHM = "RSA";
    static final String SIGNATURE_ALGORITHM = "SHA256withRSA";
    static final int KEY_SIZE = 3072;
    static final String FILE_CIPHER = "AES/GCM/NoPadding";

    private CryptoAlgorithms() {
    }
}
