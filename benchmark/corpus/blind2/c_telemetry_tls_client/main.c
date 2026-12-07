#include <stdio.h>
#include <openssl/ssl.h>

SSL_CTX *tclient_ctx(const char *ca_file);

int main(int argc, char **argv)
{
    SSL_CTX *ctx = tclient_ctx(argc > 1 ? argv[1] : "/etc/telemetry/ca.pem");
    if (!ctx)
        return 1;
    puts("tls context ready");
    SSL_CTX_free(ctx);
    return 0;
}
