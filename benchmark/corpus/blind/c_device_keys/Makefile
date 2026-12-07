CFLAGS ?= -O2 -Wall $(shell pkg-config --cflags openssl)
LDLIBS = $(shell pkg-config --libs openssl)

keygen: src/main.o src/keys.o
	$(CC) -o $@ $^ $(LDLIBS)

clean:
	rm -f keygen src/*.o
