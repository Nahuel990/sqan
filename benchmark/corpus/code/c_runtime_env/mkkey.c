#include <stdio.h>
#include <stdlib.h>
#include <openssl/evp.h>
#include <openssl/pem.h>

/* Key type comes from the environment so ops can switch it without a rebuild. */
int main(void)
{
    EVP_PKEY *pkey = NULL;
    const char *alg = getenv("APP_KEY_ALG");
    if (alg == NULL)
        alg = "RSA";
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, alg, NULL);

    if (ctx == NULL || EVP_PKEY_keygen_init(ctx) <= 0 || EVP_PKEY_keygen(ctx, &pkey) <= 0) {
        fprintf(stderr, "cannot generate %s key\n", alg);
        EVP_PKEY_CTX_free(ctx);
        return 1;
    }
    PEM_write_PrivateKey(stdout, pkey, NULL, NULL, 0, NULL, NULL);
    EVP_PKEY_free(pkey);
    EVP_PKEY_CTX_free(ctx);
    return 0;
}
