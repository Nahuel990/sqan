CC ?= cc
OPENSSL_PREFIX ?= /opt/homebrew/opt/openssl@3
CFLAGS ?= -O2 -Wall -Wextra -I$(OPENSSL_PREFIX)/include
LDFLAGS ?= -L$(OPENSSL_PREFIX)/lib
LDLIBS = -lssl -lcrypto

x25519_demo: x25519_demo.c
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS) $(LDLIBS)

clean:
	rm -f x25519_demo
