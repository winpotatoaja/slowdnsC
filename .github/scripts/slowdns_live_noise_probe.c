#define _POSIX_C_SOURCE 200809L
#include "httpcustom.h"
#include "noise_kcp.h"

#include <errno.h>
#include <fcntl.h>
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

static const uint16_t extra_assigned_types[] = {
    256, 257, 258, 259, 260, 261, 262, 263, 264, 32768, 32769
};

static const char *type_name(uint16_t type, char *buf, size_t size) {
    static const struct { uint16_t code; const char *name; } known[] = {
        {1,"A"},{2,"NS"},{5,"CNAME"},{6,"SOA"},{12,"PTR"},{15,"MX"},
        {16,"TXT"},{28,"AAAA"},{33,"SRV"},{35,"NAPTR"},{41,"OPT"},
        {43,"DS"},{44,"SSHFP"},{46,"RRSIG"},{47,"NSEC"},{48,"DNSKEY"},
        {50,"NSEC3"},{51,"NSEC3PARAM"},{52,"TLSA"},{53,"SMIMEA"},
        {59,"CDS"},{60,"CDNSKEY"},{61,"OPENPGPKEY"},{62,"CSYNC"},
        {63,"ZONEMD"},{64,"SVCB"},{65,"HTTPS"},{66,"DSYNC"},
        {99,"SPF"},{249,"TKEY"},{250,"TSIG"},{251,"IXFR"},
        {252,"AXFR"},{253,"MAILB"},{254,"MAILA"},{255,"ANY"},
        {256,"URI"},{257,"CAA"},{258,"AVC"},{259,"DOA"},
        {260,"AMTRELAY"},{261,"RESINFO"},{262,"WALLET"},
        {263,"CLA"},{264,"IPN"},{32768,"TA"},{32769,"DLV"}
    };
    size_t i;
    for (i = 0; i < sizeof(known)/sizeof(known[0]); ++i)
        if (known[i].code == type) return known[i].name;
    (void)snprintf(buf, size, "TYPE%u", (unsigned)type);
    return buf;
}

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
        if (n <= 0) { close(fd); return -1; }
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
    if (errno || end == text || *end || value < 250u || value > 60000u) return -1;
    *timeout_ms = value;
    return 0;
}

int main(int argc, char **argv) {
    const char *resolver, *domain, *pubkey_hex, *output_path;
    uint8_t pubkey[32];
    unsigned long timeout_ms;
    const size_t total = 255u + sizeof(extra_assigned_types)/sizeof(extra_assigned_types[0]);
    trial *results;
    size_t i;
    unsigned successes = 0;
    FILE *out;

    if (argc != 6) {
        fprintf(stderr, "usage: %s <resolver-ip:port> <zone-suffix> <server-pubkey-64-hex> <timeout-ms> <output-json>\n", argv[0]);
        return 2;
    }
    resolver = argv[1]; domain = argv[2]; pubkey_hex = argv[3]; output_path = argv[5];
    if (decode_pubkey(pubkey_hex, pubkey) != 0 || parse_timeout(argv[4], &timeout_ms) != 0) {
        fprintf(stderr, "invalid public key or timeout\n");
        return 2;
    }
    results = calloc(total, sizeof(*results));
    if (!results) { perror("calloc"); memset(pubkey, 0, sizeof(pubkey)); return 2; }

    for (i = 0; i < total; ++i) {
        sd_noise_kcp *conn;
        uint16_t qtype = i < 255u ? (uint16_t)(i + 1u) : extra_assigned_types[i - 255u];
        char namebuf[24];
        uint64_t started;
        results[i].qtype = qtype;
        if (random_conv(&results[i].conv) != 0) {
            fprintf(stderr, "cannot create random KCP conversation ID\n");
            free(results); memset(pubkey, 0, sizeof(pubkey)); return 2;
        }
        fprintf(stderr, "Noise NK probe %zu/%zu: %s (%u), conv=%08x\n",
                i + 1u, total, type_name(qtype, namebuf, sizeof(namebuf)),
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
            successes++;
            fprintf(stderr, "HANDSHAKE_OK qtype=%u elapsed_ms=%llu\n",
                    (unsigned)qtype, (unsigned long long)results[i].elapsed_ms);
            sd_noise_kcp_close(conn);
        } else {
            fprintf(stderr, "HANDSHAKE_FAILED qtype=%u elapsed_ms=%llu errno=%d\n",
                    (unsigned)qtype, (unsigned long long)results[i].elapsed_ms,
                    results[i].saved_errno);
        }
    }

    memset(pubkey, 0, sizeof(pubkey));
    out = fopen(output_path, "w");
    if (!out) { perror("open report"); free(results); return 2; }
    fprintf(out, "{\n  \"scope\": \"Noise NK handshake over each tested QTYPE; no application payload sent\",\n");
    fprintf(out, "  \"resolver\": \"%s\",\n  \"zone_suffix\": \"%s\",\n", resolver, domain);
    fprintf(out, "  \"timeout_ms_per_qtype\": %lu,\n  \"qtype_count\": %zu,\n", timeout_ms, total);
    fprintf(out, "  \"noise_nk_handshake_success_count\": %u,\n  \"trials\": [\n", successes);
    for (i = 0; i < total; ++i) {
        const trial *r = &results[i];
        char namebuf[24];
        fprintf(out, "    {\"qtype\":\"%s\",\"qtype_code\":%u,\"conv\":\"%08x\",\"status\":\"%s\",\"handshake_ok\":%s,\"elapsed_ms\":%llu,\"errno\":%d}%s\n",
                type_name(r->qtype, namebuf, sizeof(namebuf)), (unsigned)r->qtype,
                r->conv, r->handshake_ok ? "NOISE_NK_HANDSHAKE_OK" : "NOISE_NK_HANDSHAKE_FAILED",
                r->handshake_ok ? "true" : "false", (unsigned long long)r->elapsed_ms,
                r->saved_errno, i + 1u == total ? "" : ",");
    }
    fprintf(out, "  ]\n}\n");
    if (fclose(out) != 0) { perror("close report"); free(results); return 2; }

    printf("Noise NK probe complete: %u/%zu handshakes succeeded; report=%s\n", successes, total, output_path);
    free(results);
    return 0;
}
