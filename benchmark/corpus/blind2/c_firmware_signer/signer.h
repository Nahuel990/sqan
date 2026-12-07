#ifndef FWSIGN_SIGNER_H
#define FWSIGN_SIGNER_H

#include <stddef.h>
#include <openssl/evp.h>

#define FWSIGN_KEY_BITS 3072

EVP_PKEY *signer_generate_rsa(unsigned int bits);
int signer_sign_image(EVP_PKEY *key, const unsigned char *img, size_t len,
                      unsigned char **sig, size_t *siglen);

#endif
