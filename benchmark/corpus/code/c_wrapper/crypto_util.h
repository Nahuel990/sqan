#ifndef CRYPTO_UTIL_H
#define CRYPTO_UTIL_H

#include <stddef.h>
#include <openssl/evp.h>

EVP_PKEY *cu_generate_key(const char *type, const char *param);
int cu_sign(EVP_PKEY *key, const unsigned char *msg, size_t msg_len,
            unsigned char *sig, size_t *sig_len);

#endif
