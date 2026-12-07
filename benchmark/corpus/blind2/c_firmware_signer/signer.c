#include "signer.h"

#include <openssl/core_names.h>
#include <openssl/rsa.h>

EVP_PKEY *signer_generate_rsa(unsigned int bits)
{
    EVP_PKEY *key = NULL;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, "RSA", NULL);
    if (ctx == NULL)
        return NULL;
    if (EVP_PKEY_keygen_init(ctx) <= 0 || EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, bits) <= 0
        || EVP_PKEY_generate(ctx, &key) <= 0)
        key = NULL;
    EVP_PKEY_CTX_free(ctx);
    return key;
}

int signer_sign_image(EVP_PKEY *key, const unsigned char *img, size_t len,
                      unsigned char **sig, size_t *siglen)
{
    EVP_PKEY_CTX *pctx = NULL;
    EVP_MD_CTX *md = EVP_MD_CTX_new();
    int ok = 0;

    if (EVP_DigestSignInit(md, &pctx, EVP_sha256(), NULL, key) <= 0)
        goto done;
    if (EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PSS_PADDING) <= 0)
        goto done;
    if (EVP_DigestSign(md, NULL, siglen, img, len) <= 0)
        goto done;
    *sig = OPENSSL_malloc(*siglen);
    ok = EVP_DigestSign(md, *sig, siglen, img, len) > 0;
done:
    EVP_MD_CTX_free(md);
    return ok;
}
