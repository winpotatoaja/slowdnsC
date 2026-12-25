#include "noise.h"

#include <arpa/inet.h>
#include <assert.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static ssize_t fdread(void *ctx, void *buf, size_t len) {
    return read(*(int *)ctx, buf, len);
}

static ssize_t fdwrite(void *ctx, const void *buf, size_t len) {
    return write(*(int *)ctx, buf, len);
}

static int write_all_fd(int fd, const uint8_t *data, size_t len) {
    size_t offset = 0u;
    while (offset < len) {
        ssize_t written = write(fd, data + offset, len - offset);
        if (written <= 0)
            return -1;
        offset += (size_t)written;
    }
    return 0;
}

static int read_n(sd_noise *noise, uint8_t *out, size_t wanted) {
    size_t offset = 0u;
    while (offset < wanted) {
        size_t got = 0u;
        if (sd_noise_read(noise, out + offset, wanted - offset, &got) != 0 ||
            got == 0u)
            return -1;
        offset += got;
    }
    return 0;
}

static int unhex(const char *text, uint8_t out[32]) {
    size_t i;
    if (text == NULL || strlen(text) != 64u)
        return -1;
    for (i = 0u; i < 32u; ++i) {
        unsigned int value;
        if (sscanf(text + 2u * i, "%2x", &value) != 1)
            return -1;
        out[i] = (uint8_t)value;
    }
    return 0;
}

static int x25519_public(const uint8_t private_key[32], uint8_t public_key[32]) {
    EVP_PKEY *key = EVP_PKEY_new_raw_private_key(
        EVP_PKEY_X25519, NULL, private_key, 32u);
    size_t public_len = 32u;
    int result = -1;

    if (key != NULL &&
        EVP_PKEY_get_raw_public_key(key, public_key, &public_len) == 1 &&
        public_len == 32u)
        result = 0;
    EVP_PKEY_free(key);
    return result;
}

int main(int argc, char **argv) {
    int fd = -1;
    struct sockaddr_in address;
    uint8_t server_pub[32] = {0};
    uint8_t client_private[32] = {0};
    uint8_t client_public[32] = {0};
    uint8_t buffer[32] = {0};
    sd_io io;
    sd_noise noise;
    int result = 1;

    memset(&noise, 0, sizeof(noise));
    if (argc != 2 || unhex(argv[1], server_pub) != 0)
        return 2;
    if (RAND_bytes(client_private, sizeof(client_private)) != 1 ||
        x25519_public(client_private, client_public) != 0) {
        fprintf(stderr, "Could not generate ephemeral KK test keypair\n");
        goto done;
    }

    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        perror("socket");
        goto done;
    }
    memset(&address, 0, sizeof(address));
    address.sin_family = AF_INET;
    address.sin_port = htons(39282);
    if (inet_pton(AF_INET, "127.0.0.1", &address.sin_addr) != 1 ||
        connect(fd, (struct sockaddr *)&address, sizeof(address)) != 0) {
        perror("connect");
        goto done;
    }

    /* Out-of-band local test prelude; the real KK handshake uses pre-messages. */
    if (write_all_fd(fd, client_public, sizeof(client_public)) != 0) {
        perror("write client static public key");
        goto done;
    }

    io.ctx = &fd;
    io.read = fdread;
    io.write = fdwrite;

    if (sd_noise_client_handshake_kk(
            &noise, &io, server_pub, client_private) != 0) {
        fprintf(stderr, "Noise KK C handshake failed\n");
        goto done;
    }
    if (read_n(&noise, buffer, 11u) != 0 ||
        memcmp(buffer, "server-data", 11u) != 0) {
        fprintf(stderr, "Noise KK server record mismatch\n");
        goto done;
    }
    if (sd_noise_write(&noise, "client-data", 11u) != 0) {
        fprintf(stderr, "Noise KK client record write failed\n");
        goto done;
    }
    if (read_n(&noise, buffer, 14u) != 0 ||
        memcmp(buffer, "server-confirm", 14u) != 0) {
        fprintf(stderr, "Noise KK confirmation mismatch\n");
        goto done;
    }

    puts("Noise KK C/flynn-noise v1.0.0 interoperability: PASS");
    result = 0;

done:
    sd_noise_clear(&noise);
    if (fd >= 0)
        close(fd);
    OPENSSL_cleanse(client_private, sizeof(client_private));
    OPENSSL_cleanse(client_public, sizeof(client_public));
    OPENSSL_cleanse(server_pub, sizeof(server_pub));
    OPENSSL_cleanse(buffer, sizeof(buffer));
    return result;
}
