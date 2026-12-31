#include "enginea_calibration.h"
#include "carrier_registry.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static void add_matches(ea_candidate_stats *stats, unsigned count,
                        uint64_t latency, uint64_t payload,
                        uint64_t elapsed) {
    unsigned i;
    for (i = 0; i < count; ++i)
        assert(ea_candidate_record(stats, EA_PROBE_MATCHED_KCP_PUSH,
                                   latency, payload, payload, elapsed,
                                   1u, 0u) == 0);
}

int main(void) {
    ea_probe_plan plan;
    ea_probe_spec spec;
    ea_candidate_stats txt_fast, txt_slow, ns, srv_ack, mx_mixed;
    ea_candidate_stats candidates[5];
    ea_ranked_candidate ranked[EA_CAL_MAX_RESULTS];
    ea_score_policy policy;
    const uint16_t allowed[] = {
        HC_QTYPE_TXT, HC_QTYPE_NS, HC_QTYPE_SRV, HC_QTYPE_MX
    };
    const uint16_t invalid_qtypes[] = {HC_QTYPE_TXT, 1u};
    const uint16_t qtypes[] = {
        HC_QTYPE_TXT, HC_QTYPE_NS, HC_QTYPE_CNAME,
        HC_QTYPE_SRV, HC_QTYPE_MX, HC_QTYPE_NULL
    };
    const uint16_t edns[] = {0u, 1232u, 4096u};
    const uint16_t qname[] = {128u, 192u, 255u};
    size_t count = 0, i;
    unsigned matching_seen = 0;

    assert(ea_probe_plan_init_legacy(&plan) == 0);
    assert(plan.count == 54u);
    assert(plan.cursor == 0u);
    for (i = 0; i < plan.count; ++i) {
        assert(ea_probe_plan_next(&plan, &spec) == 1);
        assert(ea_calibration_qtype_supported(spec.qtype));
        assert(hc_edns_udp_size_is_valid(spec.edns_udp_size));
        assert(spec.qname_wire_budget == 128u ||
               spec.qname_wire_budget == 192u ||
               spec.qname_wire_budget == 255u);
        if (spec.qtype == HC_QTYPE_TXT && spec.edns_udp_size == 0u)
            ++matching_seen;
    }
    assert(matching_seen == 3u);
    assert(ea_probe_plan_next(&plan, &spec) == 0);
    assert(ea_probe_plan_next(NULL, &spec) == -1);
    assert(ea_probe_plan_init(&plan, invalid_qtypes, 2u,
                              edns, 3u, qname, 3u,
                              EA_CAL_MAX_PROBES) != 0);
    assert(ea_probe_plan_init(&plan, qtypes, 6u, edns, 3u,
                              qname, 3u, 20u) != 0);
    {
        const uint16_t dup_edns[] = {1232u, 1232u};
        assert(ea_probe_plan_init(&plan, qtypes, 1u, dup_edns, 2u,
                                  qname, 1u, 2u) != 0);
    }
    {
        const uint16_t invalid_edns[] = {511u};
        assert(ea_probe_plan_init(&plan, qtypes, 1u, invalid_edns, 1u,
                                  qname, 1u, 1u) != 0);
    }
    {
        const uint16_t invalid_qname[] = {256u};
        assert(ea_probe_plan_init(&plan, qtypes, 1u, edns, 1u,
                                  invalid_qname, 1u, 1u) != 0);
    }
    {
        const uint16_t too_short_qname[] = {127u};
        assert(ea_probe_plan_init(&plan, qtypes, 1u, edns, 1u,
                                  too_short_qname, 1u, 1u) != 0);
    }
    assert(ea_calibration_qtype_supported(HC_QTYPE_TXT));
    assert(!ea_calibration_qtype_supported(HC_QTYPE_AUTO));
    assert(!ea_calibration_qtype_supported(1u));

    spec.qtype = HC_QTYPE_TXT;
    spec.edns_udp_size = 1232u;
    spec.qname_wire_budget = 127u;
    assert(ea_candidate_init(&txt_fast, &spec) != 0);
    spec.qname_wire_budget = 192u;
    assert(ea_candidate_init(&txt_fast, &spec) == 0);
    add_matches(&txt_fast, 4u, 70u, 500u, 100u);
    assert(ea_candidate_record(&txt_fast, EA_PROBE_TIMEOUT,
                               1200u, 0u, 0u, 1200u, 2u, 1u) == 0);

    spec.qname_wire_budget = 128u;
    assert(ea_candidate_init(&txt_slow, &spec) == 0);
    add_matches(&txt_slow, 3u, 230u, 200u, 500u);

    spec.qtype = HC_QTYPE_NS;
    spec.edns_udp_size = 4096u;
    spec.qname_wire_budget = 255u;
    assert(ea_candidate_init(&ns, &spec) == 0);
    add_matches(&ns, 3u, 150u, 300u, 250u);
    assert(ea_candidate_record(&ns, EA_PROBE_UNMATCHED_PAYLOAD,
                               210u, 500u, 80u, 210u, 1u, 0u) == 0);
    assert(ea_candidate_record(&ns, EA_PROBE_DNS_ERROR,
                               250u, 90u, 0u, 250u, 1u, 0u) == 0);

    spec.qtype = HC_QTYPE_SRV;
    spec.edns_udp_size = 1232u;
    spec.qname_wire_budget = 192u;
    assert(ea_candidate_init(&srv_ack, &spec) == 0);
    for (i = 0; i < 4u; ++i)
        assert(ea_candidate_record(&srv_ack, EA_PROBE_KCP_ACK_ONLY,
                                   100u, 80u, 0u, 100u, 1u, 0u) == 0);
    assert(ea_candidate_record(&srv_ack, EA_PROBE_EMPTY_RESPONSE,
                               110u, 60u, 0u, 110u, 1u, 0u) == 0);

    spec.qtype = HC_QTYPE_MX;
    spec.edns_udp_size = 1232u;
    spec.qname_wire_budget = 255u;
    assert(ea_candidate_init(&mx_mixed, &spec) == 0);
    add_matches(&mx_mixed, 3u, 180u, 350u, 220u);
    assert(ea_candidate_record(&mx_mixed, EA_PROBE_TRUNCATED,
                               500u, 1232u, 0u, 500u, 1u, 0u) == 0);
    assert(ea_candidate_record(&mx_mixed, EA_PROBE_MALFORMED,
                               510u, 400u, 0u, 510u, 1u, 0u) == 0);

    candidates[0] = txt_fast;
    candidates[1] = txt_slow;
    candidates[2] = ns;
    candidates[3] = srv_ack;
    candidates[4] = mx_mixed;
    for (i = 0; i < 5u; ++i) assert(ea_candidate_stats_valid(&candidates[i]));

    /* Failed updates are atomic: invalid outcomes do not mutate statistics. */
    {
        ea_candidate_stats before = txt_fast;
        assert(ea_candidate_record(&txt_fast, EA_PROBE_MATCHED_KCP_PUSH,
                                   0u, 200u, 200u, 20u, 1u, 0u) != 0);
        assert(memcmp(&txt_fast, &before, sizeof(before)) == 0);
    }

    ea_score_policy_default(&policy);
    assert(ea_calibration_rank(candidates, 5u, allowed, 4u, &policy,
                               ranked, EA_CAL_MAX_RESULTS, &count) == 0);
    assert(count == 3u); /* TXT, NS, MX; ACK-only SRV is not eligible. */
    assert(ranked[0].spec.qtype == HC_QTYPE_TXT);
    assert(ranked[0].spec.qname_wire_budget == 192u);
    for (i = 0; i < count; ++i) {
        assert(ranked[i].score_basis_points <= 10000u);
        assert(ranked[i].matched_kcp_pushes > 0u);
        assert(ranked[i].goodput_bytes_per_sec > 0u);
        assert(ranked[i].spec.qtype != HC_QTYPE_SRV);
    }
    assert(ea_calibration_rank(candidates, 5u, allowed, 4u, &policy,
                               ranked, 1u, &count) == -1);
    {
        const uint16_t duplicate_allowed[] = {HC_QTYPE_TXT, HC_QTYPE_TXT};
        assert(ea_calibration_rank(candidates, 5u, duplicate_allowed, 2u,
                                   &policy, ranked, EA_CAL_MAX_RESULTS,
                                   &count) == -1);
    }

    puts("Engine A calibration planner and scorer: PASS");
    return 0;
}
