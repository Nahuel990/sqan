#include <stdio.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include "keys.h"

EVP_PKEY *make_rsa_key(int bits)
{
    EVP_PKEY *pkey = NULL;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, "RSA", NULL);

    if (ctx == NULL || EVP_PKEY_keygen_init(ctx) <= 0)
        goto done;
    if (EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, bits) <= 0)
        goto done;
    if (EVP_PKEY_generate(ctx, &pkey) <= 0)
        pkey = NULL;
done:
    EVP_PKEY_CTX_free(ctx);
    return pkey;
}

EVP_PKEY *make_device_key(void)
{
    return EVP_PKEY_Q_keygen(NULL, NULL, "EC", DEVICE_CURVE);
}

int write_key(const char *path, EVP_PKEY *pkey)
{
    FILE *fp = fopen(path, "w");
    int ok;

    if (fp == NULL)
        return 0;
    ok = PEM_write_PrivateKey(fp, pkey, NULL, NULL, 0, NULL, NULL);
    fclose(fp);
    return ok;
}
