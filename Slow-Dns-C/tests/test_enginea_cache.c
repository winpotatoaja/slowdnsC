#define _POSIX_C_SOURCE 200809L
#include "enginea_cache.h"

#include <assert.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static void record_match(ea_candidate_stats *stats, uint64_t latency,
                         uint64_t bytes) {
    assert(ea_candidate_record(stats, EA_PROBE_MATCHED_KCP_PUSH,
                               latency, 900u, bytes, latency,
                               2u, 0u) == 0);
}

static int seed_runtime_cache_file(const char *path) {
    static const uint16_t edns_values[] = {0u, 1232u, 4096u};
    static const uint16_t qname_values[] = {128u, 192u, 255u};
    uint8_t pubkey[32];
    ea_cache_key key;
    ea_candidate_stats stats[9];
    time_t now;
    size_t i, j, count = 0;

    if (!path || !*path) return -1;
    for (i = 0; i < sizeof(pubkey); ++i)
        pubkey[i] = (uint8_t)(i + 1u);
    key.resolver = "1.1.1.1:53";
    key.domain = "ns.test.example.com";
    key.server_pubkey = pubkey;
    key.client_profile_version = EA_CACHE_PROFILE_VERSION;
    key.kcp_window = 512u;
    key.handshake_timeout_ms = 5000u;

    for (i = 0; i < sizeof(edns_values) / sizeof(edns_values[0]); ++i) {
        for (j = 0; j < sizeof(qname_values) / sizeof(qname_values[0]); ++j) {
            ea_probe_spec spec;
            uint32_t sample;
            spec.qtype = HC_QTYPE_NS;
            spec.edns_udp_size = edns_values[i];
            spec.qname_wire_budget = qname_values[j];
            if (hc_transport_mtu_ex(key.domain, spec.qtype,
                                    spec.qname_wire_budget) < 50)
                continue;
            if (ea_candidate_init(&stats[count], &spec) != 0) return -1;
            for (sample = 0; sample < 3u; ++sample)
                record_match(&stats[count], 100u + sample * 10u,
                             48u + sample * 4u);
            count++;
        }
    }
    if (count == 0u) return -1;
    now = time(NULL);
    if (now < 1) return -1;
    return ea_calibration_cache_save(path, &key, (uint64_t)now,
                                     EA_CACHE_DEFAULT_TTL_SECONDS,
                                     stats, count);
}

static int seed_cache_file(const char *path) {
    uint8_t pubkey[32];
    ea_cache_key key;
    ea_probe_spec spec;
    ea_candidate_stats stats;
    time_t now;
    size_t i;

    if (!path || !*path) return -1;
    for (i = 0; i < sizeof(pubkey); ++i)
        pubkey[i] = (uint8_t)(i + 1u);
    key.resolver = "1.1.1.1:53";
    key.domain = "ns.test.example.com";
    key.server_pubkey = pubkey;
    key.client_profile_version = EA_CACHE_PROFILE_VERSION;
    key.kcp_window = 512u;
    key.handshake_timeout_ms = 5000u;
    spec.qtype = HC_QTYPE_NS;
    spec.edns_udp_size = 1232u;
    spec.qname_wire_budget = 128u;
    if (ea_candidate_init(&stats, &spec) != 0) return -1;
    record_match(&stats, 100u, 48u);
    record_match(&stats, 110u, 48u);
    record_match(&stats, 105u, 48u);
    now = time(NULL);
    if (now < 1) return -1;
    return ea_calibration_cache_save(path, &key, (uint64_t)now,
                                     EA_CACHE_DEFAULT_TTL_SECONDS,
                                     &stats, 1u);
}

int main(int argc, char **argv) {
    char directory[] = "/tmp/enginea-cache-XXXXXX";
    char path[256];
    uint8_t pubkey[32], wrong_pubkey[32];
    ea_cache_key key, wrong_key;
    ea_probe_spec spec;
    ea_candidate_stats original, loaded[EA_CAL_MAX_PROBES];
    size_t loaded_count = 0;
    uint64_t loaded_created = 0;
    uint32_t loaded_ttl = 0;
    struct stat st;
    FILE *file;
    size_t i;

    if (argc == 3 && strcmp(argv[1], "--seed") == 0)
        return seed_cache_file(argv[2]) == 0 ? 0 : 1;
    if (argc == 3 && strcmp(argv[1], "--seed-runtime") == 0)
        return seed_runtime_cache_file(argv[2]) == 0 ? 0 : 1;
    assert(argc == 1);
    assert(mkdtemp(directory) != NULL);
    assert(snprintf(path, sizeof(path), "%s/profile.cache", directory) > 0);
    for (i = 0; i < sizeof(pubkey); ++i)
        pubkey[i] = (uint8_t)(i + 1u);
    memcpy(wrong_pubkey, pubkey, sizeof(pubkey));
    wrong_pubkey[0] ^= 0x80u;

    key.resolver = "1.1.1.1:53";
    key.domain = "ns.test.example.com";
    key.server_pubkey = pubkey;
    key.client_profile_version = EA_CACHE_PROFILE_VERSION;
    key.kcp_window = 512u;
    key.handshake_timeout_ms = 5000u;

    spec.qtype = HC_QTYPE_NS;
    spec.edns_udp_size = 1232u;
    spec.qname_wire_budget = 128u;
    assert(ea_candidate_init(&original, &spec) == 0);
    record_match(&original, 100u, 48u);
    assert(ea_candidate_record(&original, EA_PROBE_TIMEOUT,
                               700u, 0u, 0u, 700u, 2u, 1u) == 0);
    record_match(&original, 130u, 52u);
    assert(ea_candidate_stats_valid(&original));

    assert(ea_calibration_cache_save(path, &key, 1000u, 900u,
                                     &original, 1u) == 0);
    assert(stat(path, &st) == 0);
    assert((st.st_mode & 0777u) == 0600u);

    memset(loaded, 0, sizeof(loaded));
    assert(ea_calibration_cache_load(path, &key, 1100u, loaded,
                                     EA_CAL_MAX_PROBES, &loaded_count,
                                     &loaded_created, &loaded_ttl) == 1);
    assert(loaded_count == 1u);
    assert(loaded_created == 1000u && loaded_ttl == 900u);
    assert(loaded[0].attempts == original.attempts);
    assert(loaded[0].matched_kcp_pushes == original.matched_kcp_pushes);
    assert(loaded[0].timeouts == original.timeouts);
    assert(loaded[0].queries_sent_total == original.queries_sent_total);
    assert(loaded[0].latency_count == original.latency_count);
    assert(loaded[0].latency_ms[1] == original.latency_ms[1]);

    wrong_key = key;
    wrong_key.server_pubkey = wrong_pubkey;
    assert(ea_calibration_cache_load(path, &wrong_key, 1100u, loaded,
                                     EA_CAL_MAX_PROBES, &loaded_count,
                                     NULL, NULL) == 0);
    wrong_key = key;
    wrong_key.resolver = "8.8.8.8:53";
    assert(ea_calibration_cache_load(path, &wrong_key, 1100u, loaded,
                                     EA_CAL_MAX_PROBES, &loaded_count,
                                     NULL, NULL) == 0);
    wrong_key = key;
    wrong_key.domain = "other.test.example.com";
    assert(ea_calibration_cache_load(path, &wrong_key, 1100u, loaded,
                                     EA_CAL_MAX_PROBES, &loaded_count,
                                     NULL, NULL) == 0);
    wrong_key = key;
    wrong_key.kcp_window = 256u;
    assert(ea_calibration_cache_load(path, &wrong_key, 1100u, loaded,
                                     EA_CAL_MAX_PROBES, &loaded_count,
                                     NULL, NULL) == 0);
    wrong_key = key;
    wrong_key.handshake_timeout_ms = 9000u;
    assert(ea_calibration_cache_load(path, &wrong_key, 1100u, loaded,
                                     EA_CAL_MAX_PROBES, &loaded_count,
                                     NULL, NULL) == 0);
    wrong_key = key;
    wrong_key.client_profile_version++;
    assert(ea_calibration_cache_load(path, &wrong_key, 1100u, loaded,
                                     EA_CAL_MAX_PROBES, &loaded_count,
                                     NULL, NULL) == 0);
    assert(ea_calibration_cache_load(path, &key, 1901u, loaded,
                                     EA_CAL_MAX_PROBES, &loaded_count,
                                     NULL, NULL) == 0);

    file = fopen(path, "r+b");
    assert(file != NULL);
    assert(fseek(file, 80L, SEEK_SET) == 0);
    {
        int value = fgetc(file);
        assert(value != EOF);
        assert(fseek(file, 80L, SEEK_SET) == 0);
        assert(fputc(value ^ 0x01, file) != EOF);
    }
    assert(fclose(file) == 0);
    assert(ea_calibration_cache_load(path, &key, 1100u, loaded,
                                     EA_CAL_MAX_PROBES, &loaded_count,
                                     NULL, NULL) == 0);

    assert(unlink(path) == 0);
    assert(rmdir(directory) == 0);
    puts("Engine A exact-key, expiry, checksum and atomic cache: PASS");
    return 0;
}
