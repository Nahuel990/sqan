#include <stdio.h>
#include <stdlib.h>
#include <openssl/pem.h>

#include "signer.h"

static unsigned char *slurp(const char *path, size_t *len)
{
    FILE *f = fopen(path, "rb");
    unsigned char *buf;
    if (!f)
        return NULL;
    fseek(f, 0, SEEK_END);
    *len = (size_t)ftell(f);
    rewind(f);
    buf = malloc(*len);
    if (fread(buf, 1, *len, f) != *len) {
        free(buf);
        buf = NULL;
    }
    fclose(f);
    return buf;
}

int main(int argc, char **argv)
{
    size_t len, siglen;
    unsigned char *img, *sig;
    EVP_PKEY *key;

    if (argc < 2) {
        fprintf(stderr, "usage: fwsign <image>\n");
        return 2;
    }
    img = slurp(argv[1], &len);
    key = signer_generate_rsa(FWSIGN_KEY_BITS);
    if (!img || !key || !signer_sign_image(key, img, len, &sig, &siglen))
        return 1;
    PEM_write_PUBKEY(stdout, key);
    fwrite(sig, 1, siglen, stderr);
    return 0;
}
