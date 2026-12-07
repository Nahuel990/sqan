#include <stdio.h>
#include <string.h>
#include "crypto_util.h"

int main(void)
{
    const char *manifest = "release=2.4.1;sha256=9f2c";
    unsigned char sig[160];
    size_t sig_len = sizeof(sig);
    EVP_PKEY *key = cu_generate_key("EC", "P-384");

    if (key == NULL)
        return 1;
    if (!cu_sign(key, (const unsigned char *)manifest, strlen(manifest), sig, &sig_len))
        return 1;
    printf("manifest signature: %zu bytes\n", sig_len);
    EVP_PKEY_free(key);
    return 0;
}
