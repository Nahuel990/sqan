/*
 * pqarc: archive sealing with ML-KEM-768 + AES-256-GCM, signed with ML-DSA-65.
 * Requires OpenSSL >= 3.5. The RSA mode from pqarc 1.x is gone; see CHANGES.
 */
#include <stdio.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

static EVP_PKEY *gen(const char *alg)
{
    EVP_PKEY *k = NULL;
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(NULL, alg, NULL);
    if (c && EVP_PKEY_keygen_init(c) > 0)
        EVP_PKEY_generate(c, &k);
    EVP_PKEY_CTX_free(c);
    return k;
}

int main(void)
{
    EVP_PKEY *kem = gen("ML-KEM-768");
    EVP_PKEY *sig = gen("ML-DSA-65");
    unsigned char key[32], iv[12];
    EVP_CIPHER_CTX *aead = EVP_CIPHER_CTX_new();

    RAND_bytes(key, sizeof key);
    RAND_bytes(iv, sizeof iv);
    EVP_EncryptInit_ex(aead, EVP_aes_256_gcm(), NULL, key, iv);
    printf("ready: %d %d\n", kem != NULL, sig != NULL);
    EVP_CIPHER_CTX_free(aead);
    return 0;
}
