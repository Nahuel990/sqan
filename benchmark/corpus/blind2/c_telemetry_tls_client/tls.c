#include <openssl/ssl.h>
#include <openssl/err.h>

#include "tls_policy.h"

SSL_CTX *tclient_ctx(const char *ca_file)
{
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx)
        return NULL;
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
    if (!SSL_CTX_set1_groups_list(ctx, TCLIENT_GROUPS)
        || !SSL_CTX_set_cipher_list(ctx, TCLIENT_TLS12_CIPHERS)
        || !SSL_CTX_set1_sigalgs_list(ctx, TCLIENT_SIGALGS)
        || !SSL_CTX_load_verify_locations(ctx, ca_file, NULL)) {
        ERR_print_errors_fp(stderr);
        SSL_CTX_free(ctx);
        return NULL;
    }
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    return ctx;
}
