#include <stdio.h>
#include <openssl/evp.h>

static EVP_PKEY *new_x25519_key(void)
{
    return EVP_PKEY_Q_keygen(NULL, NULL, "X25519");
}

static int derive_shared(EVP_PKEY *mine, EVP_PKEY *peer, unsigned char *out, size_t *out_len)
{
    int ok = 0;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(mine, NULL);

    if (ctx != NULL && EVP_PKEY_derive_init(ctx) == 1
        && EVP_PKEY_derive_set_peer(ctx, peer) == 1
        && EVP_PKEY_derive(ctx, out, out_len) == 1)
        ok = 1;
    EVP_PKEY_CTX_free(ctx);
    return ok;
}

int main(void)
{
    unsigned char secret[32];
    size_t secret_len = sizeof(secret);
    EVP_PKEY *client = new_x25519_key();
    EVP_PKEY *server = new_x25519_key();

    if (client == NULL || server == NULL
        || !derive_shared(client, server, secret, &secret_len)) {
        fprintf(stderr, "key exchange failed\n");
        return 1;
    }
    printf("shared secret: %zu bytes\n", secret_len);
    EVP_PKEY_free(client);
    EVP_PKEY_free(server);
    return 0;
}
