#include "crypto_util.h"

EVP_PKEY *cu_generate_key(const char *type, const char *param)
{
    return EVP_PKEY_Q_keygen(NULL, NULL, type, param);
}

int cu_sign(EVP_PKEY *key, const unsigned char *msg, size_t msg_len,
            unsigned char *sig, size_t *sig_len)
{
    int ok = 0;
    EVP_MD_CTX *md = EVP_MD_CTX_new();

    if (md != NULL
        && EVP_DigestSignInit(md, NULL, EVP_sha384(), NULL, key) == 1
        && EVP_DigestSign(md, sig, sig_len, msg, msg_len) == 1)
        ok = 1;
    EVP_MD_CTX_free(md);
    return ok;
}
