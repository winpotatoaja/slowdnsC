#include "enginea_resolver.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static void add_match(ea_candidate_stats *stats, uint64_t latency,
                      uint64_t bytes) {
    assert(ea_candidate_record(stats, EA_PROBE_MATCHED_KCP_PUSH,
                               latency, 900u, bytes, latency,
                               3u, 0u) == 0);
}

static void add_timeout(ea_candidate_stats *stats, uint64_t latency) {
    assert(ea_candidate_record(stats, EA_PROBE_TIMEOUT,
                               latency, 0u, 0u, latency,
                               3u, 1u) == 0);
}

static void add_dns_error(ea_candidate_stats *stats, uint64_t latency) {
    assert(ea_candidate_record(stats, EA_PROBE_DNS_ERROR,
                               latency, 128u, 0u, latency,
                               3u, 1u) == 0);
}

static void add_ack_only(ea_candidate_stats *stats, uint64_t latency) {
    assert(ea_candidate_record(stats, EA_PROBE_KCP_ACK_ONLY,
                               latency, 128u, 0u, latency,
                               3u, 0u) == 0);
}

static void fill_good(ea_candidate_stats *stats,
                      const ea_probe_spec *spec,
                      uint64_t latency_base) {
    assert(ea_candidate_init(stats, spec) == 0);
    add_match(stats, latency_base, 500u);
    add_match(stats, latency_base + 10u, 500u);
    add_match(stats, latency_base + 20u, 500u);
    assert(ea_candidate_stats_valid(stats));
}

static void fill_mixed(ea_candidate_stats *stats,
                       const ea_probe_spec *spec,
                       int profile) {
    assert(ea_candidate_init(stats, spec) == 0);
    if (profile == 0) {
        add_match(stats, 180u, 320u);
        add_match(stats, 210u, 320u);
        add_timeout(stats, 5000u);
    } else {
        add_match(stats, 240u, 240u);
        add_dns_error(stats, 120u);
        add_ack_only(stats, 150u);
    }
    assert(ea_candidate_stats_valid(stats));
}

int main(void) {
    ea_probe_spec specs[2] = {
        {HC_QTYPE_NS, 1232u, 128u},
        {HC_QTYPE_TXT, 4096u, 192u}
    };
    ea_candidate_stats fast[2], slow[2], dns_only[2];
    ea_resolver_batch batches[3];
    ea_resolver_score_policy policy;
    ea_ranked_resolver ranked[EA_RESOLVER_MAX_ENDPOINTS];
    size_t ranked_count = 0u;

    fill_good(&fast[0], &specs[0], 80u);
    fill_good(&fast[1], &specs[1], 100u);
    fill_mixed(&slow[0], &specs[0], 0);
    fill_mixed(&slow[1], &specs[1], 1);
    assert(ea_candidate_init(&dns_only[0], &specs[0]) == 0);
    add_ack_only(&dns_only[0], 100u);
    add_ack_only(&dns_only[0], 110u);
    add_ack_only(&dns_only[0], 120u);
    assert(ea_candidate_init(&dns_only[1], &specs[1]) == 0);
    add_dns_error(&dns_only[1], 100u);
    add_dns_error(&dns_only[1], 110u);
    add_dns_error(&dns_only[1], 120u);

    batches[0].resolver = "1.1.1.1:53";
    batches[0].created_at = 10000u;
    batches[0].candidates = fast;
    batches[0].candidate_count = 2u;
    batches[1].resolver = "8.8.8.8:53";
    batches[1].created_at = 10010u;
    batches[1].candidates = slow;
    batches[1].candidate_count = 2u;
    batches[2].resolver = "9.9.9.9:53";
    batches[2].created_at = 10020u;
    batches[2].candidates = dns_only;
    batches[2].candidate_count = 2u;

    ea_resolver_score_policy_default(&policy);
    assert(ea_resolver_rank(batches, 3u, &policy, ranked,
                            EA_RESOLVER_MAX_ENDPOINTS,
                            &ranked_count) == 0);
    assert(ranked_count == 2u);
    assert(strcmp(ranked[0].resolver, "1.1.1.1:53") == 0);
    assert(strcmp(ranked[1].resolver, "8.8.8.8:53") == 0);
    assert(ranked[0].matched_kcp_pushes == 6u);
    assert(ranked[0].attempts == 6u);
    assert(ranked[0].reachability_permille == 1000u);
    assert(ranked[0].tunnel_reliability_permille == 1000u);
    assert(ranked[1].matched_kcp_pushes == 3u);
    assert(ranked[1].attempts == 6u);
    assert(ranked[1].reachability_permille < 1000u);
    assert(ranked[1].dns_quality_permille < 1000u);

    /* Candidate-grid mismatch must not produce a cross-resolver ranking. */
    {
        ea_candidate_stats altered[2];
        ea_resolver_batch invalid[2] = {batches[0], batches[1]};
        ea_probe_spec changed = specs[1];
        changed.qname_wire_budget++;
        fill_good(&altered[0], &specs[0], 80u);
        fill_good(&altered[1], &changed, 100u);
        invalid[1].candidates = altered;
        assert(ea_resolver_rank(invalid, 2u, &policy, ranked,
                                EA_RESOLVER_MAX_ENDPOINTS,
                                &ranked_count) == -1);
        assert(ranked_count == 0u);
    }

    /* Unequal sample counts are not equivalent batches. */
    {
        ea_candidate_stats altered[2] = {slow[0], slow[1]};
        ea_resolver_batch invalid[2] = {batches[0], batches[1]};
        add_match(&altered[0], 190u, 320u);
        invalid[1].candidates = altered;
        assert(ea_resolver_rank(invalid, 2u, &policy, ranked,
                                EA_RESOLVER_MAX_ENDPOINTS,
                                &ranked_count) == -1);
    }

    /* Excessive cache timestamp drift invalidates the comparison. */
    {
        ea_resolver_batch invalid[2] = {batches[0], batches[1]};
        invalid[1].created_at =
            invalid[0].created_at + policy.max_cache_skew_seconds + 1u;
        assert(ea_resolver_rank(invalid, 2u, &policy, ranked,
                                EA_RESOLVER_MAX_ENDPOINTS,
                                &ranked_count) == -1);
    }

    /* Equal metrics use resolver text as a stable deterministic tiebreak. */
    {
        ea_resolver_batch equal[2] = {batches[0], batches[0]};
        equal[0].resolver = "9.9.9.9:53";
        equal[1].resolver = "1.1.1.1:53";
        equal[1].created_at++;
        assert(ea_resolver_rank(equal, 2u, &policy, ranked,
                                EA_RESOLVER_MAX_ENDPOINTS,
                                &ranked_count) == 0);
        assert(ranked_count == 2u);
        assert(strcmp(ranked[0].resolver, "1.1.1.1:53") == 0);
        assert(strcmp(ranked[1].resolver, "9.9.9.9:53") == 0);
    }

    puts("Engine A equivalent-batch resolver ranking and no-DNS-only selection: PASS");
    return 0;
}
