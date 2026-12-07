#include <stdio.h>
#include <string.h>
#include "keys.h"

int main(int argc, char **argv)
{
    EVP_PKEY *key;

    if (argc != 3) {
        fprintf(stderr, "usage: %s ca|device OUT.pem\n", argv[0]);
        return 2;
    }
    if (strcmp(argv[1], "ca") == 0)
        key = make_rsa_key(CA_KEY_BITS);
    else
        key = make_device_key();
    if (key == NULL || !write_key(argv[2], key)) {
        fprintf(stderr, "key generation failed\n");
        return 1;
    }
    EVP_PKEY_free(key);
    return 0;
}
