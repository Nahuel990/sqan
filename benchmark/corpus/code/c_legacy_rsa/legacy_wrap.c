#include <stdio.h>
#include <string.h>
#include <openssl/bn.h>
#include <openssl/rsa.h>

/* Built against OpenSSL 3 with the 1.1.1 RSA API (deprecated, still available). */
int main(void)
{
    const unsigned char session_key[32] = { 0x2a };
    unsigned char wrapped[256];
    RSA *rsa = RSA_new();
    BIGNUM *e = BN_new();
    int len;

    if (rsa == NULL || e == NULL || !BN_set_word(e, RSA_F4))
        return 1;
    if (RSA_generate_key_ex(rsa, 2048, e, NULL) != 1)
        return 1;

    len = RSA_public_encrypt(sizeof(session_key), session_key, wrapped, rsa,
                             RSA_PKCS1_OAEP_PADDING);
    if (len < 0)
        return 1;
    printf("wrapped key: %d bytes\n", len);

    BN_free(e);
    RSA_free(rsa);
    return 0;
}
