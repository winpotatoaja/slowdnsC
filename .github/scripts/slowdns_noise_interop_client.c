#define _POSIX_C_SOURCE 200809L
#include "noise.h"

#include <errno.h>
#include <netinet/in.h>
#include <openssl/crypto.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include <arpa/inet.h>

static ssize_t socket_read(void *ctx, void *buf, size_t len) {
    int fd = *(int *)ctx;
    ssize_t n;
    do { n = recv(fd, buf, len, 0); } while (n < 0 && errno == EINTR);
    return n;
}

static ssize_t socket_write(void *ctx, const void *buf, size_t len) {
    int fd = *(int *)ctx;
    ssize_t n;
    do { n = send(fd, buf, len, 0); } while (n < 0 && errno == EINTR);
    return n;
}

static int decode_pubkey(const char *hex, uint8_t out[32]) {
    size_t i;
    if (!hex || strlen(hex) != 64u) return -1;
    for (i = 0; i < 32u; ++i) {
        char pair[3] = {hex[i * 2u], hex[i * 2u + 1u], '\0'};
        char *end = NULL;
        unsigned long value;
        errno = 0;
        value = strtoul(pair, &end, 16);
        if (errno || end == pair || *end || value > 255u) return -1;
        out[i] = (uint8_t)value;
    }
    return 0;
}

int main(int argc, char **argv) {
    int fd = -1;
    struct sockaddr_in addr;
    uint8_t pubkey[32], reply[16] = {0};
    size_t reply_len = 0;
    sd_noise noise;
    sd_io io;
    int result = 1;

    if (argc != 3 || decode_pubkey(argv[2], pubkey) != 0) {
        fprintf(stderr, "usage: %s <port> <server-pubkey-64-hex>\n", argv[0]);
        return 2;
    }

    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) { perror("socket"); goto done; }
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)strtoul(argv[1], NULL, 10));
    if (inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr) != 1 ||
        connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        perror("connect");
        goto done;
    }

    io.ctx = &fd;
    io.read = socket_read;
    io.write = socket_write;
    memset(&noise, 0, sizeof(noise));
    if (sd_noise_client_handshake(&noise, &io, pubkey) != 0) {
        fprintf(stderr, "C Noise NK client handshake failed\n");
        goto done;
    }
    if (sd_noise_write(&noise, "ping", 4) != 0) {
        fprintf(stderr, "C Noise NK encrypted write failed\n");
        sd_noise_clear(&noise);
        goto done;
    }
    if (sd_noise_read(&noise, reply, sizeof(reply), &reply_len) != 0 ||
        reply_len != 4u || memcmp(reply, "pong", 4u) != 0) {
        fprintf(stderr, "C Noise NK encrypted read failed or payload mismatch\n");
        sd_noise_clear(&noise);
        goto done;
    }
    printf("NOISE_INTEROP_OK protocol=Noise_NK_25519_ChaChaPoly_BLAKE2s payload=pong\n");
    sd_noise_clear(&noise);
    result = 0;

done:
    OPENSSL_cleanse(pubkey, sizeof(pubkey));
    OPENSSL_cleanse(reply, sizeof(reply));
    if (fd >= 0) close(fd);
    return result;
}
