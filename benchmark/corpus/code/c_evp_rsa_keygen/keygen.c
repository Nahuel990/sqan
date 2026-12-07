#include <stdio.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>

int main(void)
{
    EVP_PKEY *pkey = NULL;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);

    if (ctx == NULL || EVP_PKEY_keygen_init(ctx) <= 0
        || EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, 3072) <= 0
        || EVP_PKEY_keygen(ctx, &pkey) <= 0) {
        fprintf(stderr, "key generation failed\n");
        EVP_PKEY_CTX_free(ctx);
        return 1;
    }

    PEM_write_PrivateKey(stdout, pkey, NULL, NULL, 0, NULL, NULL);
    EVP_PKEY_free(pkey);
    EVP_PKEY_CTX_free(ctx);
    return 0;
}
