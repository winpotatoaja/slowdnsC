#define _POSIX_C_SOURCE 200809L
#include "httpcustom.h"
#include "noise_kcp.h"

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

typedef struct carrier_trial {
    const char *name;
    uint16_t qtype;
    uint32_t conv;
    int handshake_ok;
    int saved_errno;
    uint64_t elapsed_ms;
} carrier_trial;

static const struct {
    const char *name;
    uint16_t qtype;
} carriers[] = {
    {"TXT", HC_QTYPE_TXT},
    {"NS", HC_QTYPE_NS},
    {"CNAME", HC_QTYPE_CNAME},
    {"MX", HC_QTYPE_MX}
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
        if (errno || !end || *end || end == pair || byte > 255u)
            return -1;
        out[i] = (uint8_t)byte;
    }
    return 0;
}

static int random_conv(uint32_t *conv) {
    int fd;
    size_t off = 0;
    uint8_t *dst = (uint8_t *)conv;
    if (!conv) return -1;
    fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0) return -1;
    while (off < sizeof(*conv)) {
        ssize_t n = read(fd, dst + off, sizeof(*conv) - off);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) {
            close(fd);
            return -1;
        }
        off += (size_t)n;
    }
    close(fd);
    if (*conv == 0) *conv = 1u;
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
    if (errno || end == text || *end || value < 1000u || value > 60000u)
        return -1;
    *timeout_ms = value;
    return 0;
}

int main(int argc, char **argv) {
    const char *resolver, *domain, *pubkey_hex, *output_path;
    uint8_t pubkey[32];
    unsigned long timeout_ms;
    carrier_trial results[sizeof(carriers) / sizeof(carriers[0])];
    size_t i;
    unsigned successes = 0;
    FILE *out;

    if (argc != 6) {
        fprintf(stderr,
                "usage: %s <resolver-ip:port> <zone-suffix> "
                "<server-pubkey-64-hex> <timeout-ms> <output-json>\n",
                argv[0]);
        return 2;
    }
    resolver = argv[1];
    domain = argv[2];
    pubkey_hex = argv[3];
    output_path = argv[5];

    if (decode_pubkey(pubkey_hex, pubkey) != 0 ||
        parse_timeout(argv[4], &timeout_ms) != 0) {
        fprintf(stderr, "invalid public key or timeout (expected 64 hex chars; timeout 1000..60000 ms)\n");
        return 2;
    }

    memset(results, 0, sizeof(results));
    for (i = 0; i < sizeof(carriers) / sizeof(carriers[0]); ++i) {
        sd_noise_kcp *conn;
        uint64_t started;

        results[i].name = carriers[i].name;
        results[i].qtype = carriers[i].qtype;
        if (random_conv(&results[i].conv) != 0) {
            fprintf(stderr, "cannot create random KCP conversation ID\n");
            OPENSSL_cleanse(pubkey, sizeof(pubkey));
            return 2;
        }

        fprintf(stderr, "Noise NK live probe: carrier=%s conv=%08x timeout=%lu ms\n",
                results[i].name, results[i].conv, timeout_ms);
        started = monotonic_ms();
        errno = 0;
        conn = sd_noise_kcp_open_cancellable_qtype(
            resolver, domain, pubkey, results[i].conv,
            results[i].qtype, 512, (uint64_t)timeout_ms, NULL);
        results[i].saved_errno = errno;
        results[i].elapsed_ms = monotonic_ms() - started;

        if (conn) {
            results[i].handshake_ok = 1;
            successes++;
            fprintf(stderr, "NOISE_NK_HANDSHAKE_OK carrier=%s elapsed_ms=%llu\n",
                    results[i].name,
                    (unsigned long long)results[i].elapsed_ms);
            sd_noise_kcp_close(conn);
        } else {
            fprintf(stderr,
                    "NOISE_NK_HANDSHAKE_FAILED carrier=%s elapsed_ms=%llu errno=%d (%s)\n",
                    results[i].name,
                    (unsigned long long)results[i].elapsed_ms,
                    results[i].saved_errno,
                    results[i].saved_errno ? strerror(results[i].saved_errno) : "not set");
        }
    }

    OPENSSL_cleanse(pubkey, sizeof(pubkey));
    out = fopen(output_path, "w");
    if (!out) {
        perror("open report");
        return 2;
    }
    fprintf(out,
            "{\n"
            "  \"scope\": \"real C KCP transport plus Noise_NK handshake; no application payload sent\",\n"
            "  \"resolver\": \"%s\",\n"
            "  \"zone_suffix\": \"%s\",\n"
            "  \"timeout_ms_per_carrier\": %lu,\n"
            "  \"carrier_count\": %zu,\n"
            "  \"noise_nk_handshake_success_count\": %u,\n"
            "  \"trials\": [\n",
            resolver, domain, timeout_ms,
            sizeof(carriers) / sizeof(carriers[0]), successes);
    for (i = 0; i < sizeof(carriers) / sizeof(carriers[0]); ++i) {
        const carrier_trial *r = &results[i];
        fprintf(out,
                "    {\"qtype\":\"%s\",\"qtype_code\":%u,\"conv\":\"%08x\","
                "\"status\":\"%s\",\"handshake_ok\":%s,\"elapsed_ms\":%llu,"
                "\"errno\":%d}%s\n",
                r->name, (unsigned)r->qtype, r->conv,
                r->handshake_ok ? "NOISE_NK_HANDSHAKE_OK" : "NOISE_NK_HANDSHAKE_FAILED",
                r->handshake_ok ? "true" : "false",
                (unsigned long long)r->elapsed_ms, r->saved_errno,
                i + 1u == sizeof(carriers) / sizeof(carriers[0]) ? "" : ",");
        printf("%-6s %s (%llu ms)\n", r->name,
               r->handshake_ok ? "NOISE_NK_HANDSHAKE_OK" : "NOISE_NK_HANDSHAKE_FAILED",
               (unsigned long long)r->elapsed_ms);
    }
    fprintf(out, "  ]\n}\n");
    if (fclose(out) != 0) {
        perror("close report");
        return 2;
    }
    printf("Noise NK handshake probe complete: %u/%zu carriers accepted; report=%s\n",
           successes, sizeof(carriers) / sizeof(carriers[0]), output_path);
    /* A completed probe is not CI-gated on a remote server accepting it. */
    return 0;
}
