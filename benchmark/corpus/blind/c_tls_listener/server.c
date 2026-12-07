#include <stdio.h>
#include <openssl/ssl.h>
#include <openssl/err.h>

SSL_CTX *make_server_ctx(const char *cert, const char *key)
{
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());

    if (ctx == NULL)
        return NULL;
    SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION);
    if (SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768:X25519:secp256r1") != 1)
        goto err;
    if (SSL_CTX_use_certificate_chain_file(ctx, cert) != 1)
        goto err;
    if (SSL_CTX_use_PrivateKey_file(ctx, key, SSL_FILETYPE_PEM) != 1)
        goto err;
#if 0
    /* TLS 1.2 clients were dropped in 2.0; kept for reference */
    DH *dh = DH_get_2048_256();
    SSL_CTX_set_tmp_dh(ctx, dh);
#endif
    return ctx;
err:
    ERR_print_errors_fp(stderr);
    SSL_CTX_free(ctx);
    return NULL;
}

int main(int argc, char **argv)
{
    SSL_CTX *ctx = make_server_ctx(argc > 1 ? argv[1] : "server.crt", argc > 2 ? argv[2] : "server.key");

    if (ctx == NULL)
        return 1;
    SSL_CTX_free(ctx);
    return 0;
}
