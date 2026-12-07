#include <stdio.h>
#include <string.h>
#include <openssl/evp.h>

#if 0
/* DSA signing was dropped in 2.0; kept for reference. */
#include <openssl/dsa.h>
static EVP_PKEY *old_dsa_key(void)
{
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_DSA, NULL);
    EVP_PKEY *params = NULL;
    EVP_PKEY_paramgen_init(ctx);
    EVP_PKEY_paramgen(ctx, &params);
    EVP_PKEY_CTX_free(ctx);
    return params;
}
#endif

int main(int argc, char **argv)
{
    unsigned char md[EVP_MAX_MD_SIZE];
    unsigned int md_len = 0;
    const char *data = argc > 1 ? argv[1] : "hello";

    /* EVP_PKEY_CTX *dh = EVP_PKEY_CTX_new_id(EVP_PKEY_DH, NULL); */
    if (!EVP_Digest(data, strlen(data), md, &md_len, EVP_sha256(), NULL))
        return 1;
    for (unsigned int i = 0; i < md_len; i++)
        printf("%02x", md[i]);
    printf("\n");
    return 0;
}
