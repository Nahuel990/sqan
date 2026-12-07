#include <stdio.h>
#include <string.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>

static EVP_PKEY *generate_p256(void)
{
    EVP_PKEY *pkey = NULL;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL);

    if (ctx == NULL || EVP_PKEY_keygen_init(ctx) <= 0
        || EVP_PKEY_CTX_set_ec_paramgen_curve_nid(ctx, NID_X9_62_prime256v1) <= 0
        || EVP_PKEY_keygen(ctx, &pkey) <= 0)
        pkey = NULL;
    EVP_PKEY_CTX_free(ctx);
    return pkey;
}

static int sign_message(EVP_PKEY *key, const unsigned char *msg, size_t msg_len,
                        unsigned char *sig, size_t *sig_len)
{
    int ok = 0;
    EVP_MD_CTX *md = EVP_MD_CTX_new();

    if (md != NULL
        && EVP_DigestSignInit(md, NULL, EVP_sha256(), NULL, key) == 1
        && EVP_DigestSign(md, sig, sig_len, msg, msg_len) == 1)
        ok = 1;
    EVP_MD_CTX_free(md);
    return ok;
}

int main(void)
{
    const char *msg = "order=42;amount=19.99";
    unsigned char sig[128];
    size_t sig_len = sizeof(sig);
    EVP_PKEY *key = generate_p256();

    if (key == NULL || !sign_message(key, (const unsigned char *)msg, strlen(msg), sig, &sig_len)) {
        fprintf(stderr, "signing failed\n");
        return 1;
    }
    printf("signature: %zu bytes\n", sig_len);
    EVP_PKEY_free(key);
    return 0;
}
