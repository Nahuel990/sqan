CC ?= cc
OPENSSL_PREFIX ?= /usr/local/openssl-3.3.2
CFLAGS += -Wall -O2 -I$(OPENSSL_PREFIX)/include
LDLIBS += -L$(OPENSSL_PREFIX)/lib -lcrypto

fwsign: main.c signer.c
	$(CC) $(CFLAGS) -o $@ $^ $(LDLIBS)
