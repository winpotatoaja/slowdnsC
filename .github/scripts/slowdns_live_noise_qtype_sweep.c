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

#define QTYPE_FIRST 0u
#define QTYPE_LAST 265u
#define QTYPE_COUNT (QTYPE_LAST - QTYPE_FIRST + 1u)

typedef struct trial {
    uint16_t qtype;
    uint32_t conv;
    int handshake_ok;
    int saved_errno;
    uint64_t elapsed_ms;
} trial;

static const struct {
    uint16_t code;
    const char *name;
} named_qtypes[] = {
    {1u, "A"}, {2u, "NS"}, {5u, "CNAME"}, {10u, "NULL"},
    {15u, "MX"}, {16u, "TXT"}, {28u, "AAAA"}, {33u, "SRV"},
    {37u, "CERT"}, {44u, "SSHFP"}, {52u, "TLSA"},
    {61u, "OPENPGPKEY"}, {64u, "SVCB"}, {65u, "HTTPS"}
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

static const char *qtype_name(uint16_t qtype) {
    size_t i;
    static char unknown[16];
    for (i = 0; i < sizeof(named_qtypes) / sizeof(named_qtypes[0]); ++i) {
        if (named_qtypes[i].code == qtype) return named_qtypes[i].name;
    }
    (void)snprintf(unknown, sizeof(unknown), "TYPE%u", (unsigned)qtype);
    return unknown;
}

static const char *qtype_profile(uint16_t qtype) {
    switch (qtype) {
    case 2u: case 5u: case 10u: case 15u: case 16u: case 33u:
        return "legacy_codec";
    case 1u: case 28u: case 37u: case 44u: case 52u:
    case 61u: case 64u: case 65u:
        return "autosc_candidate_codec";
    default:
        return "generic_opaque_rdata_fallback";
    }
}

int main(int argc, char **argv) {
    const char *resolver, *domain, *pubkey_hex, *output_path;
    uint8_t pubkey[32];
    unsigned long timeout_ms;
    trial results[QTYPE_COUNT];
    size_t i;
    unsigned successes = 0, timeouts = 0, other_failures = 0;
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
        fprintf(stderr, "invalid public key or timeout\n");
        return 2;
    }

    memset(results, 0, sizeof(results));
    for (i = 0; i < QTYPE_COUNT; ++i) {
        uint16_t qtype = (uint16_t)(QTYPE_FIRST + i);
        sd_noise_kcp *conn;
        uint64_t started;

        if (random_bytes((uint8_t *)&results[i].conv,
                         sizeof(results[i].conv)) != 0) {
            fprintf(stderr, "cannot create random KCP conversation ID\n");
            OPENSSL_cleanse(pubkey, sizeof(pubkey));
            return 2;
        }
        if (results[i].conv == 0) results[i].conv = 1u;
        results[i].qtype = qtype;

        fprintf(stderr, "Noise NK QTYPE probe %zu/%u: %s (%u), conv=%08x\n",
                i + 1u, (unsigned)QTYPE_COUNT, qtype_name(qtype),
                (unsigned)qtype, results[i].conv);
        started = monotonic_ms();
        errno = 0;
        conn = sd_noise_kcp_open_cancellable_qtype(
            resolver, domain, pubkey, results[i].conv,
            qtype, 512, (uint64_t)timeout_ms, NULL);
        results[i].saved_errno = errno;
        results[i].elapsed_ms = monotonic_ms() - started;

        if (conn) {
            results[i].handshake_ok = 1;
            ++successes;
            fprintf(stderr,
                    "NOISE_NK_HANDSHAKE_OK qtype=%s(%u) elapsed_ms=%llu\n",
                    qtype_name(qtype), (unsigned)qtype,
                    (unsigned long long)results[i].elapsed_ms);
            sd_noise_kcp_close(conn);
        } else if (results[i].saved_errno == ETIMEDOUT) {
            ++timeouts;
            fprintf(stderr,
                    "NOISE_NK_TIMEOUT qtype=%s(%u) elapsed_ms=%llu errno=%d\n",
                    qtype_name(qtype), (unsigned)qtype,
                    (unsigned long long)results[i].elapsed_ms,
                    results[i].saved_errno);
        } else {
            ++other_failures;
            fprintf(stderr,
                    "NOISE_NK_FAILED qtype=%s(%u) elapsed_ms=%llu errno=%d\n",
                    qtype_name(qtype), (unsigned)qtype,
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
        "{\n"
        "  \"scope\": \"All numeric DNS QTYPE codes 0-265 sent through a research-only Noise NK/KCP probe. Legacy and known AutoSC candidate codecs are decoded explicitly; other QTYPEs use exploratory opaque RDATA extraction.\",\n");
    fprintf(out, "  \"resolver\": \"%s\",\n  \"zone_suffix\": \"%s\",\n",
            resolver, domain);
    fprintf(out,
        "  \"timeout_ms_per_qtype\": %lu,\n"
        "  \"qtype_first\": %u,\n"
        "  \"qtype_last\": %u,\n"
        "  \"qtype_count\": %u,\n"
        "  \"attempted_count\": %u,\n"
        "  \"noise_nk_handshake_success_count\": %u,\n"
        "  \"noise_nk_timeout_count\": %u,\n"
        "  \"other_failure_count\": %u,\n"
        "  \"production_carrier_registry_modified\": false,\n"
        "  \"application_payload_sent\": false,\n"
        "  \"trials\": [\n",
        timeout_ms, QTYPE_FIRST, QTYPE_LAST, (unsigned)QTYPE_COUNT,
        (unsigned)QTYPE_COUNT, successes, timeouts, other_failures);
    for (i = 0; i < QTYPE_COUNT; ++i) {
        const trial *r = &results[i];
        const char *status = r->handshake_ok ? "NOISE_NK_HANDSHAKE_OK" :
            (r->saved_errno == ETIMEDOUT ? "NOISE_NK_TIMEOUT" :
                                           "NOISE_NK_FAILED");
        fprintf(out,
            "    {\"qtype_name\":\"%s\",\"qtype_code\":%u,"
            "\"profile\":\"%s\",\"conv\":\"%08x\","
            "\"status\":\"%s\",\"handshake_ok\":%s,"
            "\"elapsed_ms\":%llu,\"errno\":%d}%s\n",
            qtype_name(r->qtype), (unsigned)r->qtype,
            qtype_profile(r->qtype), r->conv, status,
            r->handshake_ok ? "true" : "false",
            (unsigned long long)r->elapsed_ms, r->saved_errno,
            i + 1u == QTYPE_COUNT ? "" : ",");
    }
    fprintf(out, "  ]\n}\n");
    if (fclose(out) != 0) {
        perror("close report");
        return 2;
    }

    printf("Noise NK probe finished: %u/%u handshakes succeeded; "
           "timeouts=%u; other_failures=%u; report=%s\n",
           successes, (unsigned)QTYPE_COUNT, timeouts, other_failures,
           output_path);
    return 0;
}
