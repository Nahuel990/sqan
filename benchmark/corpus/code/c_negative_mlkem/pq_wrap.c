#include <stdio.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

/* Replaces the old RSA key transport: ML-KEM-768 shared secret, AES-256-GCM payload. */
int main(void)
{
    unsigned char ct[1088], secret[32], iv[12], tag[16], out[64];
    size_t ct_len = sizeof(ct), secret_len = sizeof(secret);
    const unsigned char msg[] = "invoice #1042";
    int out_len = 0;
    EVP_PKEY *kem_key = EVP_PKEY_Q_keygen(NULL, NULL, "ML-KEM-768");
    EVP_PKEY_CTX *kctx = EVP_PKEY_CTX_new_from_pkey(NULL, kem_key, NULL);

    if (kem_key == NULL || kctx == NULL || EVP_PKEY_encapsulate_init(kctx, NULL) <= 0
        || EVP_PKEY_encapsulate(kctx, ct, &ct_len, secret, &secret_len) <= 0)
        return 1;

    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    if (RAND_bytes(iv, sizeof(iv)) != 1
        || EVP_EncryptInit_ex(c, EVP_aes_256_gcm(), NULL, secret, iv) != 1
        || EVP_EncryptUpdate(c, out, &out_len, msg, sizeof(msg)) != 1
        || EVP_EncryptFinal_ex(c, out + out_len, &out_len) != 1
        || EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_GET_TAG, sizeof(tag), tag) != 1)
        return 1;
    printf("ciphertext ready\n");
    EVP_CIPHER_CTX_free(c);
    EVP_PKEY_CTX_free(kctx);
    EVP_PKEY_free(kem_key);
    return 0;
}
