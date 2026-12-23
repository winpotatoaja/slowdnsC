#define _POSIX_C_SOURCE 200809L
#include "autosc_dns.h"

#include <arpa/inet.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

enum {
    QTYPE_A = 1, QTYPE_AAAA = 28, QTYPE_CERT = 37, QTYPE_HTTPS = 65,
    QTYPE_OPENPGPKEY = 61, QTYPE_SSHFP = 44, QTYPE_SVCB = 64, QTYPE_TLSA = 52
};

static int run_exchange(uint16_t qtype, int is_poll, uint16_t port) {
    static const uint8_t client_id[8] = {'G','O','I','N','T','E','R','1'};
    static const uint8_t data_packet[] = {0x78,0x56,0x34,0x12,0x01,0x02,0x03};
    static const uint8_t data_padding[3] = {0xd9,0xa3,0x15};
    static const uint8_t poll_padding[8] = {1,2,3,4,5,6,7,8};
    static const uint8_t expected[] = "go-server-reference";
    int fd = -1, rc = -1;
    struct sockaddr_in server;
    struct timeval timeout = {5, 0};
    uint8_t query[2048], response[8192], *decoded = NULL;
    size_t query_len = 0, decoded_len = 0;
    ssize_t received;

    fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) goto done;
    memset(&server, 0, sizeof(server));
    server.sin_family = AF_INET;
    server.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    server.sin_port = htons(port);
    if (connect(fd, (struct sockaddr *)&server, sizeof(server)) != 0) goto done;
    if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) != 0)
        goto done;

    if (autosc_dns_build_query(client_id,
                               is_poll ? NULL : data_packet,
                               is_poll ? 0u : sizeof(data_packet),
                               is_poll ? poll_padding : data_padding,
                               is_poll ? sizeof(poll_padding) : sizeof(data_padding),
                               "t.example.com", qtype,
                               (uint16_t)(0x9000u + qtype), 1232u,
                               query, sizeof(query), &query_len) != 0)
        goto done;
    if (send(fd, query, query_len, 0) != (ssize_t)query_len) goto done;
    received = recv(fd, response, sizeof(response), 0);
    if (received <= 0) goto done;

    if ((response[0] == query[0]) && (response[1] == query[1])) {
        fprintf(stderr, "server did not rewrite DNS transaction ID for QTYPE %u\n", qtype);
        goto done;
    }
    if (autosc_dns_decode_response(response, (size_t)received,
                                   "t.example.com", qtype,
                                   &decoded, &decoded_len) != 0 ||
        decoded_len != sizeof(expected) - 1u ||
        memcmp(decoded, expected, sizeof(expected) - 1u) != 0) {
        fprintf(stderr, "C decoder rejected Go server response for QTYPE %u\n", qtype);
        goto done;
    }
    rc = 0;

done:
    if (rc != 0 && errno != 0) {
        fprintf(stderr, "UDP exchange QTYPE %u failed: %s\n", qtype, strerror(errno));
    }
    free(decoded);
    if (fd >= 0) close(fd);
    return rc;
}

int main(int argc, char **argv) {
    static const uint16_t types[] = {
        QTYPE_A, QTYPE_AAAA, QTYPE_CERT, QTYPE_HTTPS,
        QTYPE_OPENPGPKEY, QTYPE_SSHFP, QTYPE_SVCB, QTYPE_TLSA
    };
    char *end = NULL;
    unsigned long parsed;
    size_t i;

    if (argc != 2) {
        fprintf(stderr, "usage: %s <server-udp-port>\n", argv[0]);
        return 2;
    }
    errno = 0;
    parsed = strtoul(argv[1], &end, 10);
    if (errno || !end || *end != '\0' || parsed == 0 || parsed > 65535u) {
        fprintf(stderr, "invalid UDP port: %s\n", argv[1]);
        return 2;
    }
    for (i = 0; i < sizeof(types) / sizeof(types[0]); ++i) {
        if (run_exchange(types[i], 0, (uint16_t)parsed) != 0) return 1;
    }
    if (run_exchange(QTYPE_HTTPS, 1, (uint16_t)parsed) != 0) return 1;
    puts("C client <-> independent Go UDP reference server (8 QTYPEs + HTTPS poll): PASS");
    return 0;
}
