#define _POSIX_C_SOURCE 200809L
#include "enginea_probe.h"
#include "enginea_cache.h"

#include "carrier_registry.h"
#include "httpcustom.h"

#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define EA_DEFAULT_ATTEMPTS 3u
#define EA_DEFAULT_TIMEOUT_MS 5000u

static volatile sig_atomic_t stop_requested = 0;

static void on_signal(int signo) {
    (void)signo;
    stop_requested = 1;
}

static void usage(FILE *out, const char *program) {
    fprintf(out,
        "Usage:\n"
        "  %s -udp RESOLVER (-pubkey HEX|-pubkey-file FILE) [OPTIONS] DOMAIN\n\n"
        "Options (repeatable where noted):\n"
        "  -qtype QTYPE          TXT, NS, CNAME, SRV, MX, or NULL (default: all)\n"
        "  -edns-size SIZE       0 or 512..4096 (default: 0,1232,4096)\n"
        "  -qname-budget SIZE    128..255 (default: 128,192,255)\n"
        "  -attempts N           3..32 real NK handshakes per candidate (default: 3)\n"
        "  -timeout-ms N         NK handshake deadline in milliseconds (default: 5000)\n"
        "  -kcp-window N         1..4096 (default: 512)\n"
        "  -cache FILE           Reuse exact-key results and atomically save fresh samples\n"
        "  -cache-ttl-sec N      Cache lifetime 60..604800 seconds (default: 900)\n"
        "  -h, --help            Show this help\n\n"
        "This tool measures fixed legacy carrier profiles. It never changes a live\n"
        "session, never treats DNS success or ACK-only as a usable candidate, and\n"
        "does not infer private Engine A record types from APK symbol names.\n",
        program);
}

static int parse_unsigned(const char *text, unsigned long min_value,
                          unsigned long max_value, unsigned long *out) {
    char *end = NULL;
    unsigned long value;
    if (!text || !*text || !out) return -1;
    errno = 0;
    value = strtoul(text, &end, 10);
    if (errno || end == text || *end != '\0' ||
        value < min_value || value > max_value)
        return -1;
    *out = value;
    return 0;
}

static int parse_pubkey_hex(const char *text, uint8_t out[32]) {
    size_t i;
    if (!text || strlen(text) != 64u || !out) return -1;
    for (i = 0; i < 32u; ++i) {
        unsigned value;
        char pair[3] = {text[i * 2u], text[i * 2u + 1u], '\0'};
        char *end = NULL;
        errno = 0;
        value = (unsigned)strtoul(pair, &end, 16);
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
        size_t start = 0;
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

static int append_u16(uint16_t *values, size_t *count, size_t capacity,
                      uint16_t value) {
    size_t i;
    if (!values || !count || *count >= capacity) return -1;
    for (i = 0; i < *count; ++i)
        if (values[i] == value) return -1;
    values[(*count)++] = value;
    return 0;
}

static const char *outcome_name(ea_probe_outcome outcome) {
    switch (outcome) {
    case EA_PROBE_MATCHED_KCP_PUSH: return "matched-kcp-push";
    case EA_PROBE_KCP_ACK_ONLY: return "kcp-ack-only";
    case EA_PROBE_EMPTY_RESPONSE: return "empty-response";
    case EA_PROBE_TIMEOUT: return "timeout";
    case EA_PROBE_TRUNCATED: return "truncated";
    case EA_PROBE_MALFORMED: return "malformed";
    case EA_PROBE_DNS_ERROR: return "dns-error";
    case EA_PROBE_UNMATCHED_PAYLOAD: return "unmatched-payload";
    case EA_PROBE_NOISE_REJECTED: return "noise-rejected";
    default: return "unknown";
    }
}

int main(int argc, char **argv) {
    const char *resolver = NULL, *pubkey_hex = NULL, *pubkey_file = NULL;
    const char *domain = NULL, *cache_path = NULL;
    uint16_t qtypes[EA_CAL_MAX_QTYPES];
    uint16_t edns_sizes[EA_CAL_MAX_EDNS_OPTIONS];
    uint16_t qname_budgets[EA_CAL_MAX_QNAME_OPTIONS];
    size_t qtype_count = 0, edns_count = 0, qname_count = 0;
    unsigned long attempts = EA_DEFAULT_ATTEMPTS;
    unsigned long timeout_ms = EA_DEFAULT_TIMEOUT_MS;
    unsigned long kcp_window = 512u;
    unsigned long cache_ttl_seconds = EA_CACHE_DEFAULT_TTL_SECONDS;
    uint8_t pubkey[32];
    ea_probe_runtime runtime;
    ea_probe_plan plan;
    ea_candidate_stats candidates[EA_CAL_MAX_PROBES];
    ea_candidate_stats cached[EA_CAL_MAX_PROBES];
    size_t candidate_count = 0, cached_count = 0;
    uint64_t cached_created = 0;
    uint32_t cached_ttl = 0;
    uint64_t cache_save_created_at = 0;
    ea_cache_key cache_key;
    int cache_was_used = 0;
    ea_score_policy policy;
    ea_ranked_candidate ranked[EA_CAL_MAX_RESULTS];
    size_t ranked_count = 0;
    struct sigaction action;
    int i, rc = 0;

    for (i = 1; i < argc; ++i) {
        const char *arg = argv[i];
        if (!strcmp(arg, "-h") || !strcmp(arg, "--help")) {
            usage(stdout, argv[0]);
            return 0;
        } else if (!strcmp(arg, "-udp")) {
            if (++i >= argc || resolver) goto bad_args;
            resolver = argv[i];
        } else if (!strcmp(arg, "-pubkey")) {
            if (++i >= argc || pubkey_hex || pubkey_file) goto bad_args;
            pubkey_hex = argv[i];
        } else if (!strcmp(arg, "-pubkey-file")) {
            if (++i >= argc || pubkey_hex || pubkey_file) goto bad_args;
            pubkey_file = argv[i];
        } else if (!strcmp(arg, "-qtype")) {
            uint16_t qtype;
            if (++i >= argc || hc_parse_qtype(argv[i], &qtype) != 0 ||
                qtype == HC_QTYPE_AUTO ||
                append_u16(qtypes, &qtype_count, EA_CAL_MAX_QTYPES,
                           qtype) != 0)
                goto bad_args;
        } else if (!strcmp(arg, "-edns-size")) {
            unsigned long value;
            if (++i >= argc ||
                parse_unsigned(argv[i], 0u, HC_EDNS_MAX_UDP_SIZE, &value) ||
                !hc_edns_udp_size_is_valid((uint16_t)value) ||
                append_u16(edns_sizes, &edns_count,
                           EA_CAL_MAX_EDNS_OPTIONS, (uint16_t)value) != 0)
                goto bad_args;
        } else if (!strcmp(arg, "-qname-budget")) {
            unsigned long value;
            if (++i >= argc ||
                parse_unsigned(argv[i], HC_QNAME_MIN_WIRE_BUDGET,
                               HC_QNAME_MAX_WIRE_BUDGET, &value) ||
                append_u16(qname_budgets, &qname_count,
                           EA_CAL_MAX_QNAME_OPTIONS, (uint16_t)value) != 0)
                goto bad_args;
        } else if (!strcmp(arg, "-attempts")) {
            if (++i >= argc ||
                parse_unsigned(argv[i], 3u, EA_CAL_MAX_SAMPLES, &attempts))
                goto bad_args;
        } else if (!strcmp(arg, "-timeout-ms")) {
            if (++i >= argc ||
                parse_unsigned(argv[i], 100u, 120000u, &timeout_ms))
                goto bad_args;
        } else if (!strcmp(arg, "-kcp-window")) {
            if (++i >= argc ||
                parse_unsigned(argv[i], 1u, 4096u, &kcp_window))
                goto bad_args;
        } else if (!strcmp(arg, "-cache")) {
            if (++i >= argc || cache_path || !argv[i][0])
                goto bad_args;
            cache_path = argv[i];
        } else if (!strcmp(arg, "-cache-ttl-sec")) {
            if (++i >= argc ||
                parse_unsigned(argv[i], 60u, EA_CACHE_MAX_TTL_SECONDS,
                               &cache_ttl_seconds))
                goto bad_args;
        } else if (arg[0] == '-') {
            goto bad_args;
        } else if (!domain) {
            domain = arg;
        } else {
            goto bad_args;
        }
    }

    if (!resolver || !domain || (!!pubkey_hex == !!pubkey_file))
        goto bad_args;

    if (pubkey_hex) {
        if (parse_pubkey_hex(pubkey_hex, pubkey) != 0) goto bad_args;
    } else if (read_pubkey_file(pubkey_file, pubkey) != 0) {
        fprintf(stderr, "cannot read public key file %s: %s\n",
                pubkey_file, strerror(errno));
        return 2;
    }

    if (qtype_count == 0u) {
        size_t count = hc_carrier_count();
        if (count != EA_CAL_MAX_QTYPES) goto bad_args;
        for (i = 0; i < (int)count; ++i) {
            const hc_carrier_definition *carrier = hc_carrier_at((size_t)i);
            if (!carrier ||
                append_u16(qtypes, &qtype_count, EA_CAL_MAX_QTYPES,
                           carrier->qtype) != 0)
                goto bad_args;
        }
    }
    if (edns_count == 0u) {
        const uint16_t defaults[] = {0u, 1232u, 4096u};
        for (i = 0; i < 3; ++i)
            if (append_u16(edns_sizes, &edns_count,
                           EA_CAL_MAX_EDNS_OPTIONS, defaults[i]) != 0)
                goto bad_args;
    }
    if (qname_count == 0u) {
        const uint16_t defaults[] = {128u, 192u, 255u};
        for (i = 0; i < 3; ++i)
            if (append_u16(qname_budgets, &qname_count,
                           EA_CAL_MAX_QNAME_OPTIONS, defaults[i]) != 0)
                goto bad_args;
    }

    if (ea_probe_plan_init(&plan, qtypes, qtype_count,
                           edns_sizes, edns_count,
                           qname_budgets, qname_count,
                           EA_CAL_MAX_PROBES) != 0)
        goto bad_args;

    memset(&runtime, 0, sizeof(runtime));
    runtime.resolver = resolver;
    runtime.domain = domain;
    runtime.server_pubkey = pubkey;
    runtime.kcp_window = (int)kcp_window;
    runtime.handshake_timeout_ms = timeout_ms;
    runtime.stop_flag = &stop_requested;

    memset(&action, 0, sizeof(action));
    action.sa_handler = on_signal;
    sigemptyset(&action.sa_mask);
    (void)sigaction(SIGINT, &action, NULL);
    (void)sigaction(SIGTERM, &action, NULL);

    memset(&cache_key, 0, sizeof(cache_key));
    cache_key.resolver = resolver;
    cache_key.domain = domain;
    cache_key.server_pubkey = pubkey;
    cache_key.kcp_window = (uint32_t)kcp_window;
    cache_key.handshake_timeout_ms = (uint64_t)timeout_ms;
    if (cache_path) {
        time_t cache_now = time(NULL);
        int cache_rc = cache_now < 0 ? -1 :
            ea_calibration_cache_load(cache_path, &cache_key,
                                      (uint64_t)cache_now,
                                      cached, EA_CAL_MAX_PROBES,
                                      &cached_count, &cached_created,
                                      &cached_ttl);
        if (cache_rc == 1) {
            size_t plan_index, hit_count = 0;
            int complete_hit = 1;
            for (plan_index = 0; plan_index < plan.count; ++plan_index) {
                size_t cached_index;
                int found = 0;
                int plan_mtu = hc_transport_mtu_ex(
                    domain, plan.probes[plan_index].qtype,
                    plan.probes[plan_index].qname_wire_budget);
                if (plan_mtu < 50 || plan_mtu > (int)HC_MAX_KCP_PACKET)
                    continue;
                for (cached_index = 0; cached_index < cached_count;
                     ++cached_index) {
                    if (cached[cached_index].spec.qtype ==
                            plan.probes[plan_index].qtype &&
                        cached[cached_index].spec.edns_udp_size ==
                            plan.probes[plan_index].edns_udp_size &&
                        cached[cached_index].spec.qname_wire_budget ==
                            plan.probes[plan_index].qname_wire_budget &&
                        cached[cached_index].attempts >= (uint32_t)attempts) {
                        found = 1;
                        hit_count++;
                        break;
                    }
                }
                if (!found) {
                    complete_hit = 0;
                    break;
                }
            }
            if (hit_count == 0u) complete_hit = 0;
            if (complete_hit) {
                cache_was_used = 1;
                printf("cache=hit profiles=%zu created_at=%llu ttl_sec=%u\n",
                       hit_count, (unsigned long long)cached_created,
                       cached_ttl);
            } else {
                cached_count = 0;
                printf("cache=miss incomplete-profile-matrix\n");
            }
        } else {
            if (cache_rc < 0)
                fprintf(stderr, "Engine A cache read failed; recalibrating: %s\n",
                        strerror(errno));
            else
                printf("cache=miss\n");
            cached_count = 0;
        }
    }

    if (cache_path && !cache_was_used) {
        time_t calibration_started = time(NULL);
        if (calibration_started > 0)
            cache_save_created_at = (uint64_t)calibration_started;
        else
            fprintf(stderr, "system clock unavailable; cache will not be saved\\n");
    }

    printf("Engine A calibration: resolver=%s domain=%s qtypes=%zu edns=%zu qname=%zu attempts=%lu timeout_ms=%lu\n",
           resolver, domain, qtype_count, edns_count, qname_count,
           attempts, timeout_ms);
    printf("qtype,edns_size,qname_budget,sample,outcome,latency_ms,dns_queries,retransmissions,response_bytes,decoded_bytes\n");
    fflush(stdout);

    {
        ea_probe_spec spec;
        while (!stop_requested && (rc = ea_probe_plan_next(&plan, &spec)) > 0) {
            ea_candidate_stats stats;
            uint32_t sample_index;
            int candidate_rc;
            int mtu = hc_transport_mtu_ex(domain, spec.qtype,
                                          spec.qname_wire_budget);
            if (mtu < 50 || mtu > (int)HC_MAX_KCP_PACKET) {
                printf("%s,%u,%u,0,skipped-domain-budget,0,0,0,0,0\n",
                       hc_qtype_name(spec.qtype),
                       (unsigned)spec.edns_udp_size,
                       (unsigned)spec.qname_wire_budget);
                continue;
            }
            {
                size_t cached_index;
                int cache_used = 0;
                for (cached_index = 0; cached_index < cached_count;
                     ++cached_index) {
                    if (cached[cached_index].spec.qtype == spec.qtype &&
                        cached[cached_index].spec.edns_udp_size ==
                            spec.edns_udp_size &&
                        cached[cached_index].spec.qname_wire_budget ==
                            spec.qname_wire_budget &&
                        cached[cached_index].attempts >= (uint32_t)attempts) {
                        if (candidate_count >= EA_CAL_MAX_PROBES) {
                            rc = -1;
                            break;
                        }
                        candidates[candidate_count++] = cached[cached_index];
                        printf("%s,%u,%u,0,cache-hit,%llu,%llu,%llu,%llu,%llu\n",
                               hc_qtype_name(spec.qtype),
                               (unsigned)spec.edns_udp_size,
                               (unsigned)spec.qname_wire_budget,
                               (unsigned long long)cached[cached_index].attempts,
                               (unsigned long long)cached[cached_index].queries_sent_total,
                               (unsigned long long)cached[cached_index].retransmissions_total,
                               (unsigned long long)cached[cached_index].response_bytes_total,
                               (unsigned long long)cached[cached_index].matched_payload_bytes_total);
                        cache_used = 1;
                        break;
                    }
                }
                if (rc < 0) break;
                if (cache_used) continue;
            }
            if (ea_candidate_init(&stats, &spec) != 0) {
                rc = -1;
                break;
            }
            for (sample_index = 0;
                 sample_index < (uint32_t)attempts && !stop_requested;
                 ++sample_index) {
                ea_probe_attempt sample;
                candidate_rc = ea_probe_execute_one(&runtime, &spec, &sample);
                if (candidate_rc != 0) {
                    rc = candidate_rc;
                    break;
                }
                if (ea_candidate_record(&stats, sample.outcome,
                                        sample.latency_ms,
                                        sample.response_bytes,
                                        sample.decoded_payload_bytes,
                                        sample.elapsed_ms,
                                        sample.queries_sent,
                                        sample.retransmissions) != 0) {
                    rc = -1;
                    break;
                }
                printf("%s,%u,%u,%u,%s,%llu,%u,%u,%llu,%llu\n",
                       hc_qtype_name(spec.qtype),
                       (unsigned)spec.edns_udp_size,
                       (unsigned)spec.qname_wire_budget,
                       sample_index + 1u, outcome_name(sample.outcome),
                       (unsigned long long)sample.latency_ms,
                       sample.queries_sent, sample.retransmissions,
                       (unsigned long long)sample.response_bytes,
                       (unsigned long long)sample.decoded_payload_bytes);
                fflush(stdout);
            }
            if (rc < 0 || stop_requested) break;
            if (stats.attempts == (uint32_t)attempts &&
                candidate_count < EA_CAL_MAX_PROBES)
                candidates[candidate_count++] = stats;
        }
    }

    if (rc < 0 && !stop_requested) {
        fprintf(stderr, "Engine A probe execution failed: %s\n",
                strerror(errno));
        memset(pubkey, 0, sizeof(pubkey));
        return 1;
    }

    if (cache_path && candidate_count > 0u && !stop_requested &&
        !cache_was_used && cache_save_created_at > 0u) {
        if (ea_calibration_cache_save(cache_path, &cache_key,
                                      cache_save_created_at,
                                      (uint32_t)cache_ttl_seconds,
                                      candidates, candidate_count) != 0) {
            fprintf(stderr, "Engine A cache write failed: %s\n",
                    strerror(errno));
        } else {
            printf("cache=saved entries=%zu ttl_sec=%lu\n",
                   candidate_count, cache_ttl_seconds);
        }
    }

    ea_score_policy_default(&policy);
    policy.min_samples = (uint32_t)attempts;
    if (ea_calibration_rank(candidates, candidate_count,
                            qtypes, qtype_count, &policy,
                            ranked, EA_CAL_MAX_RESULTS,
                            &ranked_count) != 0) {
        memset(pubkey, 0, sizeof(pubkey));
        return 1;
    }

    printf("\nRanked candidates (only authenticated Noise NK + matching KCP PUSH):\n");
    if (ranked_count == 0u) {
        printf("none\n");
    } else {
        for (i = 0; i < (int)ranked_count; ++i) {
            printf("%s edns=%u qname=%u score=%u/10000 goodput=%llu B/s p50=%llums p95=%llums success=%u/%u\n",
                   hc_qtype_name(ranked[i].spec.qtype),
                   (unsigned)ranked[i].spec.edns_udp_size,
                   (unsigned)ranked[i].spec.qname_wire_budget,
                   ranked[i].score_basis_points,
                   (unsigned long long)ranked[i].goodput_bytes_per_sec,
                   (unsigned long long)ranked[i].p50_latency_ms,
                   (unsigned long long)ranked[i].p95_latency_ms,
                   ranked[i].matched_kcp_pushes, ranked[i].attempts);
        }
    }
    printf("Measured profiles=%zu; ranked QTYPEs=%zu; automatic selection remains disabled.\n",
           candidate_count, ranked_count);
    memset(pubkey, 0, sizeof(pubkey));
    return 0;

bad_args:
    usage(stderr, argv[0]);
    return 2;
}
