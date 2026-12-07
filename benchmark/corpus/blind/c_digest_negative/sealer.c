#include <string.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

/* Old builds wrapped the file key with RSA; this one uses a pre-shared AES key. */
int seal(const unsigned char key[32], const unsigned char *in, int inlen,
         unsigned char *out, unsigned char tag[16])
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    unsigned char iv[12];
    int len = 0, total = 0;

    RAND_bytes(iv, sizeof(iv));
    memcpy(out, iv, sizeof(iv));
    EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, key, iv);
    EVP_EncryptUpdate(ctx, out + 12, &len, in, inlen);
    total = len;
    EVP_EncryptFinal_ex(ctx, out + 12 + total, &len);
    total += len;
    EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, tag);
    EVP_CIPHER_CTX_free(ctx);
    return total + 12;
}

int fingerprint(const unsigned char *in, size_t inlen, unsigned char md[32])
{
    unsigned int mdlen = 0;
    return EVP_Digest(in, inlen, md, &mdlen, EVP_sha256(), NULL);
}
