#include "enginea_probe.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

int main(int argc, char **argv) {
    uint8_t server_pubkey[32];
    ea_probe_runtime runtime;
    ea_probe_spec spec;
    ea_probe_attempt attempt;
    ea_candidate_stats stats;
    ea_score_policy policy;
    ea_ranked_candidate ranked[EA_CAL_MAX_RESULTS];
    uint16_t allowed[] = {HC_QTYPE_NS};
    size_t ranked_count = 0;
    size_t i;

    assert(argc == 2);
    for (i = 0; i < sizeof(server_pubkey); ++i)
        server_pubkey[i] = (uint8_t)(i + 1u);

    memset(&runtime, 0, sizeof(runtime));
    runtime.resolver = argv[1];
    runtime.domain = "ns.test.example.com";
    runtime.server_pubkey = server_pubkey;
    runtime.kcp_window = 512;
    runtime.handshake_timeout_ms = 5000u;

    spec.qtype = HC_QTYPE_NS;
    spec.edns_udp_size = 1232u;
    spec.qname_wire_budget = 128u;

    assert(ea_probe_execute_one(&runtime, &spec, &attempt) == 0);
    /* The DNS fixture reflects the KCP PUSH, but is not a Noise responder. */
    assert(attempt.noise_handshake_succeeded == 0);
    assert(attempt.outcome == EA_PROBE_NOISE_REJECTED);
    assert(attempt.queries_sent > 0);
    assert(attempt.response_bytes > 0);
    assert(attempt.decoded_payload_bytes > 0);

    assert(ea_candidate_init(&stats, &spec) == 0);
    assert(ea_candidate_record(&stats, attempt.outcome,
                               attempt.latency_ms,
                               attempt.response_bytes,
                               attempt.decoded_payload_bytes,
                               attempt.elapsed_ms,
                               attempt.queries_sent,
                               attempt.retransmissions) == 0);
    assert(ea_candidate_stats_valid(&stats));
    ea_score_policy_default(&policy);
    policy.min_samples = 1u;
    assert(ea_calibration_rank(&stats, 1u, allowed, 1u, &policy,
                               ranked, EA_CAL_MAX_RESULTS,
                               &ranked_count) == 0);
    assert(ranked_count == 0u);

    puts("Engine A live probe negative-control and Noise rejection gate: PASS");
    return 0;
}
