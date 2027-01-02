#define _POSIX_C_SOURCE 200809L
#include "enginea_resolver.h"
#include "enginea_cache.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

typedef struct resolver_arg {
    const char *endpoint;
    const char *cache_path;
} resolver_arg;

static void usage(FILE *out, const char *program) {
    fprintf(out,
        "Usage:\n"
        "  %s -domain DOMAIN (-pubkey HEX|-pubkey-file FILE) \\\n"
        "     -resolver ENDPOINT CACHE_FILE -resolver ENDPOINT CACHE_FILE [OPTIONS]\n\n"
        "Options:\n"
        "  -kcp-window N           Must match each calibration run (default: 512)\n"
        "  -timeout-ms N            Must match each calibration run (default: 5000)\n"
        "  -min-samples N           Minimum attempts per identical profile (default: 3)\n"
        "  -max-cache-skew-sec N    Maximum age difference between caches (default: 3600)\n"
        "  -h, --help               Show this help\n\n"
        "Each cache must be produced by enginea-calibrate using the same domain,\n"
        "public key, KCP window, timeout, QTYPE/EDNS/QNAME matrix and attempts.\n"
        "A resolver without an authenticated Noise NK + matching KCP PUSH is\n"
        "never ranked as usable, even if DNS responses are successful.\n",
        program);
}

static int parse_unsigned(const char *text, unsigned long minimum,
                          unsigned long maximum, unsigned long *out) {
    char *end = NULL;
    unsigned long value;
    if (!text || !*text || !out) return -1;
    errno = 0;
    value = strtoul(text, &end, 10);
    if (errno || end == text || *end != '\0' ||
        value < minimum || value > maximum)
        return -1;
    *out = value;
    return 0;
}

static int parse_pubkey_hex(const char *text, uint8_t out[32]) {
    size_t i;
    if (!text || strlen(text) != 64u || !out) return -1;
    for (i = 0u; i < 32u; ++i) {
        char pair[3] = {text[i * 2u], text[i * 2u + 1u], '\0'};
        char *end = NULL;
        unsigned long value;
        errno = 0;
        value = strtoul(pair, &end, 16);
        if (errno || end != pair + 2 || value > 255u) return -1;
        out[i] = (uint8_t)value;
    }
    return 0;
}

static int read_pubkey_file(const char *path, uint8_t out[32]) {
    char text[256];
    FILE *file;
    size_t length;
    int extra;
    if (!path || !out) return -1;
    file = fopen(path, "rb");
    if (!file) return -1;
    length = fread(text, 1u, sizeof(text) - 1u, file);
    extra = fgetc(file);
    if (ferror(file) || extra != EOF) {
        fclose(file);
        memset(text, 0, sizeof(text));
        errno = EINVAL;
        return -1;
    }
    fclose(file);
    text[length] = '\0';
    while (length > 0u &&
           (text[length - 1u] == '\n' || text[length - 1u] == '\r' ||
            text[length - 1u] == ' ' || text[length - 1u] == '\t'))
        text[--length] = '\0';
    {
        size_t start = 0u;
        while (text[start] == ' ' || text[start] == '\t') ++start;
        if (start != 0u)
            memmove(text, text + start, strlen(text + start) + 1u);
    }
    if (parse_pubkey_hex(text, out) != 0) {
        memset(text, 0, sizeof(text));
        errno = EINVAL;
        return -1;
    }
    memset(text, 0, sizeof(text));
    return 0;
}

int main(int argc, char **argv) {
    resolver_arg resolver_args[EA_RESOLVER_MAX_ENDPOINTS];
    ea_resolver_batch batches[EA_RESOLVER_MAX_ENDPOINTS];
    ea_candidate_stats *cached = NULL;
    ea_ranked_resolver ranked[EA_RESOLVER_MAX_ENDPOINTS];
    ea_resolver_score_policy policy;
    const char *domain = NULL, *pubkey_hex = NULL, *pubkey_file = NULL;
    uint8_t pubkey[32];
    unsigned long kcp_window = 512u, timeout_ms = 5000u;
    unsigned long min_samples = 3u, max_skew = 3600u;
    size_t resolver_count = 0u, ranked_count = 0u, i;
    time_t now;
    int argi, rc = 0;

    memset(resolver_args, 0, sizeof(resolver_args));
    for (argi = 1; argi < argc; ++argi) {
        const char *arg = argv[argi];
        if (!strcmp(arg, "-h") || !strcmp(arg, "--help")) {
            usage(stdout, argv[0]);
            return 0;
        } else if (!strcmp(arg, "-domain")) {
            if (++argi >= argc || domain || !argv[argi][0]) goto bad_args;
            domain = argv[argi];
        } else if (!strcmp(arg, "-pubkey")) {
            if (++argi >= argc || pubkey_hex || pubkey_file) goto bad_args;
            pubkey_hex = argv[argi];
        } else if (!strcmp(arg, "-pubkey-file")) {
            if (++argi >= argc || pubkey_hex || pubkey_file) goto bad_args;
            pubkey_file = argv[argi];
        } else if (!strcmp(arg, "-resolver")) {
            if (resolver_count >= EA_RESOLVER_MAX_ENDPOINTS ||
                argi + 2 >= argc || !argv[argi + 1][0] ||
                !argv[argi + 2][0])
                goto bad_args;
            resolver_args[resolver_count].endpoint = argv[++argi];
            resolver_args[resolver_count].cache_path = argv[++argi];
            ++resolver_count;
        } else if (!strcmp(arg, "-kcp-window")) {
            if (++argi >= argc ||
                parse_unsigned(argv[argi], 1u, 4096u, &kcp_window))
                goto bad_args;
        } else if (!strcmp(arg, "-timeout-ms")) {
            if (++argi >= argc ||
                parse_unsigned(argv[argi], 100u, 120000u, &timeout_ms))
                goto bad_args;
        } else if (!strcmp(arg, "-min-samples")) {
            if (++argi >= argc ||
                parse_unsigned(argv[argi], 3u, EA_CAL_MAX_SAMPLES,
                               &min_samples))
                goto bad_args;
        } else if (!strcmp(arg, "-max-cache-skew-sec")) {
            if (++argi >= argc ||
                parse_unsigned(argv[argi], 1u, 604800u, &max_skew))
                goto bad_args;
        } else {
            goto bad_args;
        }
    }

    if (!domain || (!!pubkey_hex == !!pubkey_file) || resolver_count < 2u)
        goto bad_args;
    if (pubkey_hex) {
        if (parse_pubkey_hex(pubkey_hex, pubkey) != 0) goto bad_args;
    } else if (read_pubkey_file(pubkey_file, pubkey) != 0) {
        fprintf(stderr, "cannot read public key file %s: %s\n",
                pubkey_file, strerror(errno));
        return 2;
    }

    now = time(NULL);
    if (now < 1) {
        fprintf(stderr, "system clock unavailable\n");
        memset(pubkey, 0, sizeof(pubkey));
        return 2;
    }

    cached = calloc(EA_RESOLVER_MAX_ENDPOINTS * EA_CAL_MAX_PROBES,
                    sizeof(*cached));
    if (!cached) {
        fprintf(stderr, "cannot allocate resolver cache matrix\n");
        memset(pubkey, 0, sizeof(pubkey));
        return 2;
    }

    for (i = 0u; i < resolver_count; ++i) {
        ea_cache_key key;
        size_t count = 0u;
        uint64_t created_at = 0u;
        uint32_t ttl = 0u;
        int load_rc;

        memset(&key, 0, sizeof(key));
        key.resolver = resolver_args[i].endpoint;
        key.domain = domain;
        key.server_pubkey = pubkey;
        key.client_profile_version = EA_CACHE_PROFILE_VERSION;
        key.kcp_window = (uint32_t)kcp_window;
        key.handshake_timeout_ms = (uint64_t)timeout_ms;

        load_rc = ea_calibration_cache_load(
            resolver_args[i].cache_path, &key, (uint64_t)now,
            cached + i * EA_CAL_MAX_PROBES, EA_CAL_MAX_PROBES,
            &count, &created_at, &ttl);
        if (load_rc != 1) {
            fprintf(stderr,
                    "resolver cache unavailable or mismatched: %s (%s)\n",
                    resolver_args[i].endpoint,
                    load_rc < 0 ? strerror(errno) : "missing/stale/wrong exact key");
            rc = 2;
            goto done;
        }
        batches[i].resolver = resolver_args[i].endpoint;
        batches[i].created_at = created_at;
        batches[i].candidates = cached + i * EA_CAL_MAX_PROBES;
        batches[i].candidate_count = count;
        printf("# cache resolver=%s profiles=%zu created_at=%llu ttl_sec=%u\n",
               resolver_args[i].endpoint, count,
               (unsigned long long)created_at, ttl);
    }

    ea_resolver_score_policy_default(&policy);
    policy.min_samples_per_profile = (uint32_t)min_samples;
    policy.max_cache_skew_seconds = (uint64_t)max_skew;
    if (ea_resolver_rank(batches, resolver_count, &policy, ranked,
                         EA_RESOLVER_MAX_ENDPOINTS, &ranked_count) != 0) {
        fprintf(stderr,
                "resolver caches are not equivalent: profile matrix, attempts, "
                "or cache timestamp skew differs\n");
        rc = 2;
        goto done;
    }

    printf("rank,resolver,score,reachability_permille,dns_quality_permille,"
           "tunnel_reliability_permille,goodput_Bps,p95_ms,matched_pushes,"
           "attempts,queries,retransmissions,profiles\n");
    for (i = 0u; i < ranked_count; ++i) {
        const ea_ranked_resolver *r = &ranked[i];
        printf("%zu,%s,%u,%u,%u,%u,%llu,%llu,%llu,%llu,%llu,%llu,%zu\n",
               i + 1u, r->resolver, r->score_basis_points,
               r->reachability_permille, r->dns_quality_permille,
               r->tunnel_reliability_permille,
               (unsigned long long)r->goodput_bytes_per_sec,
               (unsigned long long)r->p95_latency_ms,
               (unsigned long long)r->matched_kcp_pushes,
               (unsigned long long)r->attempts,
               (unsigned long long)r->queries_sent,
               (unsigned long long)r->retransmissions,
               r->profiles_compared);
    }

    if (ranked_count == 0u) {
        fprintf(stderr,
                "no resolver produced authenticated Noise NK + matching KCP PUSH; "
                "DNS-only success is insufficient\n");
        rc = 3;
    }

done:
    if (cached) {
        memset(cached, 0,
               EA_RESOLVER_MAX_ENDPOINTS * EA_CAL_MAX_PROBES *
                   sizeof(*cached));
        free(cached);
    }
    memset(pubkey, 0, sizeof(pubkey));
    return rc;

bad_args:
    usage(stderr, argv[0]);
    return 2;
}
