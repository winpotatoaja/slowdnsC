#include "noise.h"
#include <arpa/inet.h>
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static ssize_t fdread(void *ctx, void *buf, size_t len)
{
    return read(*(int *)ctx, buf, len);
}

static ssize_t fdwrite(void *ctx, const void *buf, size_t len)
{
    return write(*(int *)ctx, buf, len);
}

static int unhex(const char *text, uint8_t out[32])
{
    size_t i;
    if (strlen(text) != 64u)
        return -1;
    for (i = 0; i < 32u; ++i) {
        unsigned int value;
        if (sscanf(text + 2u * i, "%2x", &value) != 1)
            return -1;
        out[i] = (uint8_t)value;
    }
    return 0;
}

static int read_n(sd_noise *noise, uint8_t *out, size_t wanted)
{
    size_t offset = 0;
    while (offset < wanted) {
        size_t got = 0;
        if (sd_noise_read(noise, out + offset, wanted - offset, &got) != 0 ||
            got == 0u)
            return -1;
        offset += got;
    }
    return 0;
}

int main(int argc, char **argv)
{
    int fd;
    struct sockaddr_in address;
    uint8_t server_pub[32];
    uint8_t buffer[32];
    sd_io io;
    sd_noise noise;

    if (argc != 2 || unhex(argv[1], server_pub) != 0)
        return 2;

    fd = socket(AF_INET, SOCK_STREAM, 0);
    assert(fd >= 0);
    memset(&address, 0, sizeof(address));
    address.sin_family = AF_INET;
    address.sin_port = htons(39281);
    assert(inet_pton(AF_INET, "127.0.0.1", &address.sin_addr) == 1);
    assert(connect(fd, (struct sockaddr *)&address, sizeof(address)) == 0);

    io.ctx = &fd;
    io.read = fdread;
    io.write = fdwrite;

    assert(sd_noise_client_handshake(&noise, &io, server_pub) == 0);
    assert(read_n(&noise, buffer, 11u) == 0);
    assert(memcmp(buffer, "server-data", 11u) == 0);
    assert(sd_noise_write(&noise, "client-data", 11u) == 0);
    assert(read_n(&noise, buffer, 14u) == 0);
    assert(memcmp(buffer, "server-confirm", 14u) == 0);

    sd_noise_clear(&noise);
    close(fd);
    puts("Noise NK C/flynn-noise v1.0.0 interoperability: PASS");
    return 0;
}
