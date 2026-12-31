#include "enginea_selector.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static void add_match(ea_candidate_stats *stats, uint64_t latency,
                      uint64_t bytes, uint64_t elapsed) {
    assert(ea_candidate_record(stats, EA_PROBE_MATCHED_KCP_PUSH,
                               latency, bytes + 64u, bytes, elapsed,
                               2u, 0u) == 0);
}

static void make_candidate(ea_candidate_stats *stats, uint16_t qtype,
                           uint16_t edns, uint16_t qname,
                           uint64_t latency, uint64_t bytes,
                           uint64_t elapsed) {
    ea_probe_spec spec;
    unsigned i;
    spec.qtype = qtype;
    spec.edns_udp_size = edns;
    spec.qname_wire_budget = qname;
    assert(ea_candidate_init(stats, &spec) == 0);
    for (i = 0; i < 3u; ++i)
        add_match(stats, latency + i, bytes, elapsed + i);
}

int main(void) {
    ea_candidate_stats rows[3];
    ea_score_policy policy;
    ea_ranked_candidate selected;
    ea_probe_spec spec;
    size_t i;

    make_candidate(&rows[0], HC_QTYPE_NS, 1232u, 128u, 180u, 400u, 190u);
    make_candidate(&rows[1], HC_QTYPE_TXT, 4096u, 192u, 110u, 700u, 120u);

    spec.qtype = HC_QTYPE_MX;
    spec.edns_udp_size = 1232u;
    spec.qname_wire_budget = 128u;
    assert(ea_candidate_init(&rows[2], &spec) == 0);
    for (i = 0; i < 3u; ++i)
        assert(ea_candidate_record(&rows[2], EA_PROBE_NOISE_REJECTED,
                                   250u, 512u, 48u, 250u, 2u, 0u) == 0);

    ea_score_policy_default(&policy);
    assert(ea_select_single_session(rows, 3u, &policy, &selected) == 1);
    assert(selected.spec.qtype == HC_QTYPE_TXT);
    assert(selected.spec.edns_udp_size == 4096u);
    assert(selected.spec.qname_wire_budget == 192u);
    assert(selected.matched_kcp_pushes == 3u);
    assert(selected.attempts == 3u);

    spec.qtype = HC_QTYPE_NULL;
    spec.edns_udp_size = 1232u;
    spec.qname_wire_budget = 128u;
    assert(ea_candidate_init(&rows[0], &spec) == 0);
    for (i = 0; i < 3u; ++i)
        assert(ea_candidate_record(&rows[0], EA_PROBE_KCP_ACK_ONLY,
                                   80u, 64u, 0u, 80u, 1u, 0u) == 0);
    assert(ea_select_single_session(rows, 1u, &policy, &selected) == 0);

    assert(ea_select_single_session(NULL, 0u, &policy, &selected) == 0);
    assert(ea_select_single_session(NULL, 1u, &policy, &selected) == -1);
    assert(ea_select_single_session(rows, EA_CAL_MAX_PROBES + 1u,
                                   &policy, &selected) == -1);

    puts("Engine A single-session ranked selector: PASS");
    return 0;
}
