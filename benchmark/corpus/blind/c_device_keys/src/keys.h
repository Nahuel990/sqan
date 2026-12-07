#ifndef KEYS_H
#define KEYS_H

#include <openssl/evp.h>

#define DEVICE_CURVE "P-256"
#define CA_KEY_BITS 3072

EVP_PKEY *make_rsa_key(int bits);
EVP_PKEY *make_device_key(void);
int write_key(const char *path, EVP_PKEY *pkey);

#endif
