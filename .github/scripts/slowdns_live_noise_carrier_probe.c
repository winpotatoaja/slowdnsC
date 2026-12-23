#define _POSIX_C_SOURCE 200809L
#include "noise_kcp.h"

#include <errno.h>
#include <fcntl.h>
#include <openssl/crypto.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

typedef struct trial {
    uint16_t qtype;
    uint32_t conv;
    int handshake_ok;
    int saved_errno;
    uint64_t elapsed_ms;
} trial;

/* Restrict this stage to implemented legacy carrier codecs with live KCP ACK
 * evidence. AutoSC candidate records are not wired into noise_kcp.c yet. */
static const struct {
    uint16_t code;
    const char *name;
} carriers[] = {
    {16u, "TXT"},
    {2u, "NS"},
    {5u, "CNAME"},
    {33u, "SRV"},
    {15u, "MX"}
};

static int decode_pubkey(const char *hex, uint8_t out[32]) {
    size_t i;
    if (!hex || strlen(hex) != 64u || !out) return -1;
    for (i = 0; i < 32u; ++i) {
        unsigned int byte;
        char pair[3] = {hex[i * 2u], hex[i * 2u + 1u], '\0'};
        char *end = NULL;
        errno = 0;
        byte = (unsigned int)strtoul(pair, &end, 16);
        if (errno || !end || *end || end == pair || byte > 255u) return -1;
        out[i] = (uint8_t)byte;
    }
    return 0;
}

static int random_bytes(uint8_t *dst, size_t len) {
    int fd;
    size_t off = 0;
    if (!dst && len) return -1;
    fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0) return -1;
    while (off < len) {
        ssize_t n = read(fd, dst + off, len - off);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) {
            close(fd);
            return -1;
        }
        off += (size_t)n;
    }
    close(fd);
    return 0;
}

static uint64_t monotonic_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

static int parse_timeout(const char *text, unsigned long *timeout_ms) {
    char *end = NULL;
    unsigned long value;
    if (!text || !*text || !timeout_ms) return -1;
    errno = 0;
    value = strtoul(text, &end, 10);
    if (errno || end == text || *end || value < 250u || value > 60000u)
        return -1;
    *timeout_ms = value;
    return 0;
}

int main(int argc, char **argv) {
    const char *resolver, *domain, *pubkey_hex, *output_path;
    uint8_t pubkey[32];
    unsigned long timeout_ms;
    trial results[sizeof(carriers) / sizeof(carriers[0])];
    size_t i;
    unsigned successes = 0;
    FILE *out;

    if (argc != 6) {
        fprintf(stderr,
                "usage: %s <resolver-ip:port> <zone-suffix> "
                "<server-pubkey-64-hex> <timeout-ms> <output-json>\n", argv[0]);
        return 2;
    }
    resolver = argv[1];
    domain = argv[2];
    pubkey_hex = argv[3];
    output_path = argv[5];
    if (decode_pubkey(pubkey_hex, pubkey) != 0 ||
        parse_timeout(argv[4], &timeout_ms) != 0) {
        fprintf(stderr, "invalid public key or timeout\n");
        return 2;
    }

    memset(results, 0, sizeof(results));
    for (i = 0; i < sizeof(carriers) / sizeof(carriers[0]); ++i) {
        sd_noise_kcp *conn;
        uint64_t started;
        if (random_bytes((uint8_t *)&results[i].conv,
                         sizeof(results[i].conv)) != 0) {
            fprintf(stderr, "cannot create random KCP conversation ID\n");
            OPENSSL_cleanse(pubkey, sizeof(pubkey));
            return 2;
        }
        if (results[i].conv == 0) results[i].conv = 1u;
        results[i].qtype = carriers[i].code;

        fprintf(stderr, "Noise NK live probe %zu/%zu: %s (%u), conv=%08x\n",
                i + 1u, sizeof(carriers) / sizeof(carriers[0]),
                carriers[i].name, (unsigned)carriers[i].code,
                results[i].conv);
        started = monotonic_ms();
        errno = 0;
        conn = sd_noise_kcp_open_cancellable_qtype(
            resolver, domain, pubkey, results[i].conv,
            results[i].qtype, 512, (uint64_t)timeout_ms, NULL);
        results[i].saved_errno = errno;
        results[i].elapsed_ms = monotonic_ms() - started;
        if (conn) {
            results[i].handshake_ok = 1;
            ++successes;
            fprintf(stderr, "NOISE_NK_OK qtype=%s elapsed_ms=%llu\n",
                    carriers[i].name,
                    (unsigned long long)results[i].elapsed_ms);
            sd_noise_kcp_close(conn);
        } else {
            fprintf(stderr,
                    "NOISE_NK_FAILED qtype=%s elapsed_ms=%llu errno=%d\n",
                    carriers[i].name,
                    (unsigned long long)results[i].elapsed_ms,
                    results[i].saved_errno);
        }
    }

    OPENSSL_cleanse(pubkey, sizeof(pubkey));
    out = fopen(output_path, "w");
    if (!out) {
        perror("open report");
        return 2;
    }
    fprintf(out,
        "{\n  \"scope\": \"Noise NK handshake over legacy DNSTT QTYPEs with live KCP ACK evidence; no application payload sent\",\n");
    fprintf(out, "  \"resolver\": \"%s\",\n  \"zone_suffix\": \"%s\",\n",
            resolver, domain);
    fprintf(out, "  \"timeout_ms_per_qtype\": %lu,\n  \"qtype_count\": %zu,\n",
            timeout_ms, sizeof(carriers) / sizeof(carriers[0]));
    fprintf(out, "  \"noise_nk_handshake_success_count\": %u,\n  \"trials\": [\n",
            successes);
    for (i = 0; i < sizeof(carriers) / sizeof(carriers[0]); ++i) {
        const trial *r = &results[i];
        fprintf(out,
            "    {\"qtype\":\"%s\",\"qtype_code\":%u,\"conv\":\"%08x\","
            "\"status\":\"%s\",\"handshake_ok\":%s,"
            "\"elapsed_ms\":%llu,\"errno\":%d}%s\n",
            carriers[i].name, (unsigned)r->qtype, r->conv,
            r->handshake_ok ? "NOISE_NK_HANDSHAKE_OK" :
                              "NOISE_NK_HANDSHAKE_FAILED",
            r->handshake_ok ? "true" : "false",
            (unsigned long long)r->elapsed_ms, r->saved_errno,
            i + 1u == sizeof(carriers) / sizeof(carriers[0]) ? "" : ",");
    }
    fprintf(out, "  ]\n}\n");
    if (fclose(out) != 0) {
        perror("close report");
        return 2;
    }
    printf("Noise NK live probe: %u/%zu handshakes succeeded; report=%s\n",
           successes, sizeof(carriers) / sizeof(carriers[0]), output_path);
    return 0;
}
