#define _POSIX_C_SOURCE 200809L
#include "autosc_calibration.h"

#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static void record_successes(autosc_candidate_stats *stats,
                             const uint64_t *latencies, size_t count,
                             uint64_t decoded_bytes, uint64_t duration_ms,
                             uint32_t retransmissions, uint64_t now) {
    size_t i;
    for (i = 0; i < count; ++i) {
        assert(autosc_candidate_record(stats, AUTOSC_PROBE_SUCCESS,
            latencies[i], 400u, decoded_bytes / count, duration_ms / count,
            retransmissions / (uint32_t)count, 10u, now + i) == 0);
    }
}

static void test_candidate_record_transactionality(void) {
    autosc_candidate_stats stats, before;

    assert(autosc_candidate_init(&stats, 1, 1232, 128) == 0);
    before = stats;

    /* Invalid outcomes must not add their packet counters. */
    assert(autosc_candidate_record(&stats, (autosc_probe_outcome)99,
                                   10, 100, 50, 10, 2, 4, 1000) != 0);
    assert(memcmp(&stats, &before, sizeof(stats)) == 0);

    /* A rejected success must not leave retransmission/packet counters behind. */
    assert(autosc_candidate_record(&stats, AUTOSC_PROBE_SUCCESS,
                                   10, 100, 50, 10, 2, 0, 1001) != 0);
    assert(memcmp(&stats, &before, sizeof(stats)) == 0);

    /* Retransmissions are a subset of sent packets, even for failed probes. */
    assert(autosc_candidate_record(&stats, AUTOSC_PROBE_TIMEOUT,
                                   0, 0, 0, 0, 5, 4, 1002) != 0);
    assert(memcmp(&stats, &before, sizeof(stats)) == 0);
    assert(autosc_candidate_record(&stats, AUTOSC_PROBE_SUCCESS,
                                   10, 100, 50, 10, 5, 4, 1003) != 0);
    assert(memcmp(&stats, &before, sizeof(stats)) == 0);

    /* Start with a consistent aggregate so the next duration update overflows. */
    stats.attempts = 1;
    stats.successes = 1;
    stats.latency_count = 1;
    stats.latency_ms[0] = 10;
    stats.max_response_bytes = 100;
    stats.decoded_payload_bytes_total = 50;
    stats.elapsed_ms_total = UINT64_MAX;
    stats.packets_sent = 4;
    before = stats;
    assert(autosc_candidate_record(&stats, AUTOSC_PROBE_SUCCESS,
                                   10, 100, 50, 1, 2, 4, 1002) != 0);
    assert(memcmp(&stats, &before, sizeof(stats)) == 0);
}

static void test_rank_rejects_inconsistent_aggregate(void) {
    autosc_candidate_stats forged;
    autosc_candidate_stats before;
    autosc_score_policy policy;
    autosc_ranked_candidate ranked[8];
    const uint16_t allowed[] = {1};
    size_t count = 99;

    assert(autosc_candidate_init(&forged, 1, 1232, 128) == 0);

    /* This sum wraps to 3 in uint32_t, while latency_count exceeds its array. */
    forged.attempts = 3;
    forged.successes = UINT32_MAX;
    forged.timeouts = 4;
    forged.latency_count = (size_t)UINT32_MAX;
    forged.max_response_bytes = 100;
    forged.decoded_payload_bytes_total = 50;
    forged.elapsed_ms_total = 10;
    forged.packets_sent = 3;
    forged.latency_ms[0] = 10;
    before = forged;

    autosc_score_policy_default(&policy);
    assert(autosc_calibration_rank(&forged, 1, allowed, 1, &policy,
                                   ranked, 8, &count) == 0);
    assert(count == 0);

    /* Recording on a caller-corrupted aggregate must fail without mutation. */
    assert(autosc_candidate_record(&forged, AUTOSC_PROBE_TIMEOUT,
                                   0, 0, 0, 0, 0, 0, 2000) != 0);
    assert(memcmp(&forged, &before, sizeof(forged)) == 0);
}

static void test_rank_latency_overflow_is_bounded(void) {
    autosc_candidate_stats candidate;
    autosc_score_policy policy;
    autosc_ranked_candidate ranked[1];
    const uint16_t allowed[] = {1};
    size_t count = 0;
    size_t i;

    assert(autosc_candidate_init(&candidate, 1, 1232, 128) == 0);
    for (i = 0; i < 3; ++i) {
        assert(autosc_candidate_record(&candidate, AUTOSC_PROBE_SUCCESS,
            UINT64_MAX, 100, 100, 100, 0, 1, 2000 + i) == 0);
    }

    autosc_score_policy_default(&policy);
    assert(autosc_calibration_rank(&candidate, 1, allowed, 1, &policy,
                                   ranked, 1, &count) == 0);
    assert(count == 1);
    assert(ranked[0].p95_latency_ms == UINT64_MAX);
    assert(ranked[0].score_basis_points <= 10000u);
}

static void test_probe_plan(void) {
    const uint16_t qtypes[] = {1, 28, 37, 44, 52, 61, 64, 65};
    const uint16_t edns[] = {512, 1232};
    const uint16_t qname[] = {64, 128, 192, 255};
    autosc_probe_plan plan;
    autosc_probe_spec spec;
    size_t seen = 0;
    assert(autosc_probe_plan_init(&plan, qtypes, 8, edns, 2, qname, 4, 64) == 0);
    while (autosc_probe_plan_next(&plan, &spec) == 1) {
        assert(autosc_calibration_qtype_supported(spec.qtype));
        assert(spec.edns_udp_size == 512 || spec.edns_udp_size == 1232);
        assert(spec.qname_wire_len == 64 || spec.qname_wire_len == 128 ||
               spec.qname_wire_len == 192 || spec.qname_wire_len == 255);
        seen++;
    }
    assert(seen == 64);
    assert(autosc_probe_plan_next(&plan, &spec) == 0);
    assert(autosc_probe_plan_init(&plan, qtypes, 8, edns, 2, qname, 4, 63) != 0);
    {
        const uint16_t invalid_qname[] = {64, 256};
        assert(autosc_probe_plan_init(&plan, qtypes, 1, edns, 1,
                                      invalid_qname, 2, 8) != 0);
    }
}

static void test_scoring_and_allowlist(autosc_ranked_candidate ranked[4],
                                       size_t *ranked_count) {
    autosc_candidate_stats candidates[4];
    autosc_score_policy policy;
    const uint16_t allowed[] = {1, 28, 37, 44};
    const uint64_t fast_latency[] = {40, 60, 70, 80};
    const uint64_t slow_latency[] = {1, 1, 2, 2, 3};
    const uint64_t flaky_latency[] = {30, 40, 50};
    size_t count = 0;

    assert(autosc_candidate_init(&candidates[0], 1, 1232, 190) == 0);
    record_successes(&candidates[0], fast_latency, 4, 4000, 100, 1, 1000);
    assert(autosc_candidate_record(&candidates[0], AUTOSC_PROBE_TIMEOUT,
                                   0, 0, 0, 0, 0, 0, 1005) == 0);

    assert(autosc_candidate_init(&candidates[1], 37, 512, 128) == 0);
    record_successes(&candidates[1], slow_latency, 5, 500, 5000, 0, 2000);

    assert(autosc_candidate_init(&candidates[2], 28, 1232, 250) == 0);
    record_successes(&candidates[2], flaky_latency, 3, 3000, 100, 1, 3000);
    assert(autosc_candidate_record(&candidates[2], AUTOSC_PROBE_TRUNCATED,
                                   0, 0, 0, 0, 0, 0, 3004) == 0);
    assert(autosc_candidate_record(&candidates[2], AUTOSC_PROBE_TIMEOUT,
                                   0, 0, 0, 0, 0, 0, 3005) == 0);

    /* A very fast but underperforming QTYPE is not in the allowlist. */
    assert(autosc_candidate_init(&candidates[3], 65, 1232, 160) == 0);
    record_successes(&candidates[3], slow_latency, 5, 5000, 5000, 0, 4000);

    autosc_score_policy_default(&policy);
    assert(autosc_calibration_rank(candidates, 4, allowed, 4, &policy,
                                   ranked, 4, &count) == 0);
    assert(count == 2);
    assert(ranked[0].qtype == 1);
    assert(ranked[0].goodput_bytes_per_sec > ranked[1].goodput_bytes_per_sec);
    assert(ranked[0].p50_latency_ms == 60);
    assert(ranked[0].p95_latency_ms == 80);
    assert(ranked[0].score_basis_points > ranked[1].score_basis_points);

    /* A candidate outside the explicitly advertised list never enters rank. */
    assert(autosc_calibration_rank(candidates, 4, allowed, 1, &policy,
                                   ranked, 4, &count) == 0);
    assert(count == 1 && ranked[0].qtype == 1);
    *ranked_count = 2;
}

static void test_selector(const autosc_ranked_candidate *ranked,
                          size_t ranked_count) {
    autosc_selector selector;
    autosc_ranked_candidate variants[AUTOSC_CAL_MAX_PROBES];
    autosc_probe_spec next, active;
    size_t i;

    assert(ranked_count >= 2 && ranked_count < AUTOSC_CAL_MAX_PROBES);
    variants[0] = ranked[0];
    variants[1] = ranked[0]; /* Same QTYPE, lower-scoring alternate envelope. */
    variants[1].edns_udp_size = 512;
    variants[1].qname_wire_len = 96;
    if (variants[1].score_basis_points > 0)
        variants[1].score_basis_points--;
    for (i = 1; i < ranked_count; ++i)
        variants[i + 1u] = ranked[i];

    assert(autosc_selector_init(&selector, variants, ranked_count + 1u,
                                0x12345678u) == 0);
    assert(selector.count == 2); /* Duplicate QTYPE is collapsed. */
    assert(autosc_selector_next_probe(&selector, &next) == 1);
    assert(next.qtype == 1 && next.edns_udp_size == ranked[0].edns_udp_size);
    assert(next.qname_wire_len == ranked[0].qname_wire_len);
    assert(autosc_selector_lock_on_matching_push(&selector, next.qtype,
             0x12345678u, 0) != 0);
    assert(autosc_selector_lock_on_matching_push(&selector, next.qtype,
             0x87654321u, 1) != 0);
    assert(autosc_selector_lock_on_matching_push(&selector, next.qtype,
             0x12345678u, 1) == 0);
    assert(autosc_selector_active_qtype(&selector) == 1);
    assert(autosc_selector_active_probe(&selector, &active) == 0);
    assert(active.qtype == next.qtype &&
           active.edns_udp_size == next.edns_udp_size &&
           active.qname_wire_len == next.qname_wire_len);
    assert(autosc_selector_next_probe(&selector, &next) == 0);
    assert(autosc_selector_lock_on_matching_push(&selector, 37,
             0x12345678u, 1) != 0);
    assert(autosc_selector_session_failed(&selector) == 0);
    assert(autosc_selector_active_qtype(&selector) == 0);
    assert(selector.generation == 2);
    assert(autosc_selector_next_probe(&selector, &next) == 1);
    assert(next.qtype == 37 && next.edns_udp_size == ranked[1].edns_udp_size);
    assert(autosc_selector_lock_on_matching_push(&selector, next.qtype,
             0x12345678u, 1) == 0);
    assert(autosc_selector_session_failed(&selector) == 0);
    assert(autosc_selector_next_probe(&selector, &next) == 0);
    assert(autosc_selector_session_failed(&selector) != 0);
}

static void test_profile_cache(const autosc_ranked_candidate *ranked,
                               size_t ranked_count) {
    autosc_profile_key key = {
        "profile-1", "1.1.1.1:53", "t.example.com", "autosc"
    };
    autosc_profile_key wrong_key = {
        "profile-2", "1.1.1.1:53", "t.example.com", "autosc"
    };
    autosc_ranked_candidate loaded[8];
    autosc_ranked_candidate before_loaded[8];
    size_t loaded_count = 0;
    uint64_t expires = 0;
    char directory[] = "/tmp/autosc-cache-test-XXXXXX";
    char path[256];
    struct stat st;
    FILE *file;
    int fd;

    assert(mkdtemp(directory) != NULL);
    assert(snprintf(path, sizeof(path), "%s/profile.cache", directory) > 0);
    assert(autosc_profile_cache_save(path, &key, ranked, ranked_count,
                                     1000, 60) == 0);
    assert(stat(path, &st) == 0);
    assert((st.st_mode & 0777) == 0600);

    /* A too-small caller buffer must not receive a partial cache result. */
    memset(loaded, 0xA5, sizeof(loaded));
    memcpy(before_loaded, loaded, sizeof(loaded));
    loaded_count = 99;
    expires = 99;
    assert(autosc_profile_cache_load(path, &key, 1059, loaded, 1,
                                     &loaded_count, &expires) != 0);
    assert(loaded_count == 0 && expires == 0);
    assert(memcmp(loaded, before_loaded, sizeof(loaded)) == 0);

    assert(autosc_profile_cache_load(path, &key, 1059, loaded, 8,
                                     &loaded_count, &expires) == 0);
    assert(loaded_count == ranked_count && expires == 1060);
    assert(loaded[0].qtype == ranked[0].qtype);
    assert(loaded[0].score_basis_points == ranked[0].score_basis_points);

    assert(autosc_profile_cache_load(path, &wrong_key, 1059, loaded, 8,
                                     &loaded_count, &expires) == 1);
    assert(loaded_count == 0);
    assert(autosc_profile_cache_load(path, &key, 1060, loaded, 8,
                                     &loaded_count, &expires) == 1);

    /* Restore a live file, then ensure checksum corruption is rejected. */
    assert(autosc_profile_cache_save(path, &key, ranked, ranked_count,
                                     2000, 60) == 0);
    file = fopen(path, "r+b");
    assert(file != NULL);
    assert(fseek(file, 12, SEEK_SET) == 0);
    {
        int ch = fgetc(file);
        assert(ch != EOF);
        assert(fseek(file, 12, SEEK_SET) == 0);
        assert(fputc(ch == 'P' ? 'Q' : 'P', file) != EOF);
    }
    assert(fclose(file) == 0);
    assert(autosc_profile_cache_load(path, &key, 2020, loaded, 8,
                                     &loaded_count, &expires) != 0);

    /* Embedded NUL plus trailing bytes must not be silently ignored. */
    assert(autosc_profile_cache_save(path, &key, ranked, ranked_count,
                                     3000, 60) == 0);
    file = fopen(path, "ab");
    assert(file != NULL);
    assert(fputc('\0', file) != EOF);
    assert(fwrite("trailing", 1u, 8u, file) == 8u);
    assert(fclose(file) == 0);
    assert(autosc_profile_cache_load(path, &key, 3020, loaded, 8,
                                     &loaded_count, &expires) != 0);

    fd = open(path, O_RDONLY);
    assert(fd >= 0);
    close(fd);
    unlink(path);
    rmdir(directory);
}

int main(void) {
    autosc_ranked_candidate ranked[4];
    size_t ranked_count = 0;

    assert(autosc_candidate_init(&(autosc_candidate_stats){0}, 2, 1232, 120) != 0);
    assert(autosc_candidate_init(&(autosc_candidate_stats){0}, 1, 511, 120) != 0);
    assert(autosc_candidate_init(&(autosc_candidate_stats){0}, 1, 1232, 256) != 0);

    test_candidate_record_transactionality();
    test_rank_rejects_inconsistent_aggregate();
    test_rank_latency_overflow_is_bounded();
    test_probe_plan();
    test_scoring_and_allowlist(ranked, &ranked_count);
    test_selector(ranked, ranked_count);
    test_profile_cache(ranked, ranked_count);

    puts("AutoSC bounded probe planning, scoring, session lock and profile cache tests: PASS");
    return 0;
}
