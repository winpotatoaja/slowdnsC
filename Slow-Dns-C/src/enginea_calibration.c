#include "enginea_calibration.h"
#include "carrier_registry.h"

#include <limits.h>
#include <string.h>

int ea_calibration_qtype_supported(uint16_t qtype) {
    return qtype != HC_QTYPE_AUTO && hc_carrier_is_supported(qtype);
}

static int value_is_unique_u16(const uint16_t *values, size_t index) {
    size_t i;
    for (i = 0; i < index; ++i)
        if (values[i] == values[index]) return 0;
    return 1;
}

int ea_probe_plan_init(ea_probe_plan *plan,
                       const uint16_t *qtypes, size_t qtype_count,
                       const uint16_t *edns_sizes, size_t edns_count,
                       const uint16_t *qname_budgets, size_t qname_count,
                       size_t max_probes) {
    size_t i, j, k, total, cursor = 0;

    if (!plan || !qtypes || !edns_sizes || !qname_budgets ||
        qtype_count == 0 || qtype_count > EA_CAL_MAX_QTYPES ||
        edns_count == 0 || edns_count > EA_CAL_MAX_EDNS_OPTIONS ||
        qname_count == 0 || qname_count > EA_CAL_MAX_QNAME_OPTIONS ||
        max_probes == 0 || max_probes > EA_CAL_MAX_PROBES)
        return -1;
    if (qtype_count > max_probes / edns_count ||
        qtype_count * edns_count > max_probes / qname_count)
        return -1;
    total = qtype_count * edns_count * qname_count;
    if (total > max_probes) return -1;

    for (i = 0; i < qtype_count; ++i) {
        if (!ea_calibration_qtype_supported(qtypes[i]) ||
            !value_is_unique_u16(qtypes, i))
            return -1;
    }
    for (i = 0; i < edns_count; ++i) {
        if (!hc_edns_udp_size_is_valid(edns_sizes[i]) ||
            !value_is_unique_u16(edns_sizes, i))
            return -1;
    }
    for (i = 0; i < qname_count; ++i) {
        if (qname_budgets[i] < HC_QNAME_MIN_WIRE_BUDGET ||
            qname_budgets[i] > HC_QNAME_MAX_WIRE_BUDGET ||
            !value_is_unique_u16(qname_budgets, i))
            return -1;
    }

    memset(plan, 0, sizeof(*plan));
    for (i = 0; i < qtype_count; ++i) {
        for (j = 0; j < edns_count; ++j) {
            for (k = 0; k < qname_count; ++k) {
                plan->probes[cursor].qtype = qtypes[i];
                plan->probes[cursor].edns_udp_size = edns_sizes[j];
                plan->probes[cursor].qname_wire_budget = qname_budgets[k];
                ++cursor;
            }
        }
    }
    plan->count = cursor;
    return 0;
}

int ea_probe_plan_init_legacy(ea_probe_plan *plan) {
    uint16_t qtypes[EA_CAL_MAX_QTYPES];
    const uint16_t edns_sizes[] = {
        HC_EDNS_DISABLED_UDP_SIZE, 1232u, HC_EDNS_DEFAULT_UDP_SIZE
    };
    const uint16_t qname_budgets[] = {128u, 192u, 255u};
    size_t i, count = hc_carrier_count();

    if (!plan || count != EA_CAL_MAX_QTYPES) return -1;
    for (i = 0; i < count; ++i) {
        const hc_carrier_definition *carrier = hc_carrier_at(i);
        if (!carrier) return -1;
        qtypes[i] = carrier->qtype;
    }
    return ea_probe_plan_init(plan, qtypes, count,
                              edns_sizes,
                              sizeof(edns_sizes) / sizeof(edns_sizes[0]),
                              qname_budgets,
                              sizeof(qname_budgets) / sizeof(qname_budgets[0]),
                              EA_CAL_MAX_PROBES);
}

int ea_probe_plan_next(ea_probe_plan *plan, ea_probe_spec *out) {
    if (!plan || !out || plan->cursor > plan->count ||
        plan->count > EA_CAL_MAX_PROBES)
        return -1;
    if (plan->cursor == plan->count) return 0;
    *out = plan->probes[plan->cursor++];
    return 1;
}

static int spec_valid(const ea_probe_spec *spec) {
    return spec &&
           ea_calibration_qtype_supported(spec->qtype) &&
           hc_edns_udp_size_is_valid(spec->edns_udp_size) &&
           spec->qname_wire_budget >= HC_QNAME_MIN_WIRE_BUDGET &&
           spec->qname_wire_budget <= HC_QNAME_MAX_WIRE_BUDGET;
}

static int add_u64(uint64_t *value, uint64_t add) {
    if (!value || UINT64_MAX - *value < add) return -1;
    *value += add;
    return 0;
}

static int add_u32(uint32_t *value, uint32_t add) {
    if (!value || UINT32_MAX - *value < add) return -1;
    *value += add;
    return 0;
}

int ea_candidate_stats_valid(const ea_candidate_stats *stats) {
    uint64_t outcomes;
    if (!stats || !spec_valid(&stats->spec) ||
        stats->attempts > EA_CAL_MAX_SAMPLES ||
        stats->matched_kcp_pushes > stats->attempts ||
        stats->kcp_ack_only > stats->attempts ||
        stats->empty_responses > stats->attempts ||
        stats->timeouts > stats->attempts ||
        stats->truncated > stats->attempts ||
        stats->malformed > stats->attempts ||
        stats->dns_errors > stats->attempts ||
        stats->unmatched_payloads > stats->attempts ||
        stats->noise_rejected > stats->attempts ||
        stats->latency_count > EA_CAL_MAX_SAMPLES ||
        stats->latency_count != stats->matched_kcp_pushes ||
        stats->max_response_bytes > stats->response_bytes_total ||
        stats->retransmissions_total > stats->queries_sent_total ||
        stats->queries_sent_total < stats->attempts)
        return 0;

    outcomes = (uint64_t)stats->matched_kcp_pushes +
               (uint64_t)stats->kcp_ack_only +
               (uint64_t)stats->empty_responses +
               (uint64_t)stats->timeouts +
               (uint64_t)stats->truncated +
               (uint64_t)stats->malformed +
               (uint64_t)stats->dns_errors +
               (uint64_t)stats->unmatched_payloads +
               (uint64_t)stats->noise_rejected;
    if (outcomes != stats->attempts) return 0;

    if (stats->matched_kcp_pushes == 0) {
        if (stats->matched_payload_bytes_total != 0 ||
            stats->matched_elapsed_ms_total != 0)
            return 0;
    } else if (stats->matched_payload_bytes_total == 0 ||
               stats->matched_elapsed_ms_total == 0) {
        return 0;
    }
    if (stats->unmatched_payloads == 0 &&
        stats->unmatched_payload_bytes_total != 0)
        return 0;
    if (stats->unmatched_payloads != 0 &&
        stats->unmatched_payload_bytes_total == 0)
        return 0;
    if (stats->noise_rejected == 0 &&
        stats->noise_rejected_payload_bytes_total != 0)
        return 0;
    if (stats->noise_rejected != 0 &&
        stats->noise_rejected_payload_bytes_total == 0)
        return 0;
    return 1;
}

int ea_candidate_init(ea_candidate_stats *stats, const ea_probe_spec *spec) {
    if (!stats || !spec_valid(spec)) return -1;
    memset(stats, 0, sizeof(*stats));
    stats->spec = *spec;
    return 0;
}

int ea_candidate_record(ea_candidate_stats *stats,
                        ea_probe_outcome outcome,
                        uint64_t latency_ms,
                        uint64_t response_bytes,
                        uint64_t decoded_payload_bytes,
                        uint64_t elapsed_ms,
                        uint32_t queries_sent,
                        uint32_t retransmissions) {
    ea_candidate_stats updated;

    if (!ea_candidate_stats_valid(stats) ||
        stats->attempts >= EA_CAL_MAX_SAMPLES ||
        queries_sent == 0 || retransmissions > queries_sent ||
        latency_ms == 0 || elapsed_ms == 0)
        return -1;

    switch (outcome) {
    case EA_PROBE_MATCHED_KCP_PUSH:
    case EA_PROBE_UNMATCHED_PAYLOAD:
    case EA_PROBE_NOISE_REJECTED:
        if (response_bytes == 0 || decoded_payload_bytes == 0)
            return -1;
        break;
    case EA_PROBE_KCP_ACK_ONLY:
    case EA_PROBE_EMPTY_RESPONSE:
        if (response_bytes == 0 || decoded_payload_bytes != 0)
            return -1;
        break;
    case EA_PROBE_TIMEOUT:
        if (response_bytes != 0 || decoded_payload_bytes != 0)
            return -1;
        break;
    case EA_PROBE_TRUNCATED:
    case EA_PROBE_MALFORMED:
    case EA_PROBE_DNS_ERROR:
        if (response_bytes == 0 || decoded_payload_bytes != 0)
            return -1;
        break;
    default:
        return -1;
    }

    updated = *stats;
    if (add_u64(&updated.queries_sent_total, queries_sent) != 0 ||
        add_u64(&updated.retransmissions_total, retransmissions) != 0 ||
        updated.retransmissions_total > updated.queries_sent_total ||
        add_u64(&updated.response_bytes_total, response_bytes) != 0)
        return -1;
    if (response_bytes > updated.max_response_bytes)
        updated.max_response_bytes = response_bytes;

    switch (outcome) {
    case EA_PROBE_MATCHED_KCP_PUSH:
        if (updated.latency_count >= EA_CAL_MAX_SAMPLES ||
            add_u32(&updated.matched_kcp_pushes, 1u) != 0 ||
            add_u64(&updated.matched_payload_bytes_total,
                    decoded_payload_bytes) != 0 ||
            add_u64(&updated.matched_elapsed_ms_total, elapsed_ms) != 0)
            return -1;
        updated.latency_ms[updated.latency_count++] = latency_ms;
        break;
    case EA_PROBE_KCP_ACK_ONLY:
        if (add_u32(&updated.kcp_ack_only, 1u) != 0) return -1;
        break;
    case EA_PROBE_EMPTY_RESPONSE:
        if (add_u32(&updated.empty_responses, 1u) != 0) return -1;
        break;
    case EA_PROBE_TIMEOUT:
        if (add_u32(&updated.timeouts, 1u) != 0) return -1;
        break;
    case EA_PROBE_TRUNCATED:
        if (add_u32(&updated.truncated, 1u) != 0) return -1;
        break;
    case EA_PROBE_MALFORMED:
        if (add_u32(&updated.malformed, 1u) != 0) return -1;
        break;
    case EA_PROBE_DNS_ERROR:
        if (add_u32(&updated.dns_errors, 1u) != 0) return -1;
        break;
    case EA_PROBE_UNMATCHED_PAYLOAD:
        if (add_u32(&updated.unmatched_payloads, 1u) != 0 ||
            add_u64(&updated.unmatched_payload_bytes_total,
                    decoded_payload_bytes) != 0)
            return -1;
        break;
    case EA_PROBE_NOISE_REJECTED:
        if (add_u32(&updated.noise_rejected, 1u) != 0 ||
            add_u64(&updated.noise_rejected_payload_bytes_total,
                    decoded_payload_bytes) != 0)
            return -1;
        break;
    default:
        return -1;
    }
    if (add_u32(&updated.attempts, 1u) != 0) return -1;
    if (!ea_candidate_stats_valid(&updated)) return -1;
    *stats = updated;
    return 0;
}

void ea_score_policy_default(ea_score_policy *policy) {
    if (!policy) return;
    policy->min_samples = 3u;
    policy->min_success_permille = 600u;
    policy->target_p95_ms = 250u;
    policy->weight_reliability = 3500u;
    policy->weight_goodput = 4000u;
    policy->weight_latency = 1500u;
    policy->weight_query_efficiency = 500u;
    policy->weight_integrity = 500u;
}

static int qtype_allowed(uint16_t qtype, const uint16_t *allowed,
                         size_t allowed_count) {
    size_t i;
    for (i = 0; i < allowed_count; ++i)
        if (allowed[i] == qtype) return 1;
    return 0;
}

static void sort_u64(uint64_t *values, size_t count) {
    size_t i;
    for (i = 1; i < count; ++i) {
        uint64_t value = values[i];
        size_t j = i;
        while (j > 0 && values[j - 1u] > value) {
            values[j] = values[j - 1u];
            --j;
        }
        values[j] = value;
    }
}

static void latency_percentiles(const ea_candidate_stats *stats,
                                uint64_t *p50, uint64_t *p95) {
    uint64_t values[EA_CAL_MAX_SAMPLES];
    size_t n = stats->latency_count;
    size_t p50_index, p95_index;
    memcpy(values, stats->latency_ms, n * sizeof(values[0]));
    sort_u64(values, n);
    p50_index = (n * 50u + 99u) / 100u;
    p95_index = (n * 95u + 99u) / 100u;
    if (p50_index == 0) p50_index = 1;
    if (p95_index == 0) p95_index = 1;
    *p50 = values[p50_index - 1u];
    *p95 = values[p95_index - 1u];
}

static uint64_t measured_goodput(const ea_candidate_stats *stats) {
    if (!stats->matched_elapsed_ms_total ||
        stats->matched_payload_bytes_total > UINT64_MAX / 1000u)
        return stats->matched_elapsed_ms_total ? UINT64_MAX : 0;
    return (stats->matched_payload_bytes_total * 1000u) /
           stats->matched_elapsed_ms_total;
}

static uint32_t ratio_permille(uint64_t numerator, uint64_t denominator) {
    if (!denominator) return 0;
    if (numerator >= denominator) return 1000u;
    return (uint32_t)(((long double)numerator * 1000.0L) /
                      (long double)denominator);
}

static uint32_t score_candidate(const ea_candidate_stats *stats,
                                const ea_score_policy *policy,
                                uint64_t max_goodput,
                                uint64_t *p50, uint64_t *p95,
                                uint64_t *goodput_out) {
    uint64_t invalid_payloads;
    uint32_t reliability, goodput, latency, query_efficiency, integrity;
    uint64_t score;

    latency_percentiles(stats, p50, p95);
    *goodput_out = measured_goodput(stats);
    reliability = ratio_permille(stats->matched_kcp_pushes, stats->attempts);
    goodput = ratio_permille(*goodput_out, max_goodput);
    latency = (uint32_t)(((long double)policy->target_p95_ms * 1000.0L) /
                         ((long double)policy->target_p95_ms +
                          (long double)*p95));
    query_efficiency = ratio_permille(
        stats->queries_sent_total - stats->retransmissions_total,
        stats->queries_sent_total);
    invalid_payloads = (uint64_t)stats->unmatched_payloads +
                       stats->noise_rejected +
                       stats->malformed + stats->truncated;
    integrity = ratio_permille(stats->matched_kcp_pushes,
                               (uint64_t)stats->matched_kcp_pushes +
                               invalid_payloads);

    score = (uint64_t)reliability * policy->weight_reliability +
            (uint64_t)goodput * policy->weight_goodput +
            (uint64_t)latency * policy->weight_latency +
            (uint64_t)query_efficiency * policy->weight_query_efficiency +
            (uint64_t)integrity * policy->weight_integrity;
    score /= 1000u;
    return score > 10000u ? 10000u : (uint32_t)score;
}

static int ranked_better(const ea_ranked_candidate *a,
                         const ea_ranked_candidate *b) {
    if (a->score_basis_points != b->score_basis_points)
        return a->score_basis_points > b->score_basis_points;
    if (a->goodput_bytes_per_sec != b->goodput_bytes_per_sec)
        return a->goodput_bytes_per_sec > b->goodput_bytes_per_sec;
    if (a->p95_latency_ms != b->p95_latency_ms)
        return a->p95_latency_ms < b->p95_latency_ms;
    if (a->spec.qtype != b->spec.qtype)
        return a->spec.qtype < b->spec.qtype;
    if (a->spec.edns_udp_size != b->spec.edns_udp_size)
        return a->spec.edns_udp_size < b->spec.edns_udp_size;
    return a->spec.qname_wire_budget > b->spec.qname_wire_budget;
}

int ea_calibration_rank(const ea_candidate_stats *candidates,
                        size_t candidate_count,
                        const uint16_t *allowed_qtypes,
                        size_t allowed_count,
                        const ea_score_policy *policy,
                        ea_ranked_candidate *out,
                        size_t out_capacity,
                        size_t *out_count) {
    ea_ranked_candidate staged[EA_CAL_MAX_PROBES];
    size_t staged_count = 0, i, j, final_count = 0;
    uint64_t max_goodput = 0;
    uint32_t weight_sum;

    if (!out_count || (!out && out_capacity) ||
        (!candidates && candidate_count) ||
        !allowed_qtypes || allowed_count == 0 ||
        allowed_count > EA_CAL_MAX_QTYPES ||
        candidate_count > EA_CAL_MAX_PROBES ||
        !policy || policy->min_samples == 0 ||
        policy->min_samples > EA_CAL_MAX_SAMPLES ||
        policy->min_success_permille > 1000u ||
        policy->target_p95_ms == 0)
        return -1;
    weight_sum = (uint32_t)policy->weight_reliability +
                 policy->weight_goodput + policy->weight_latency +
                 policy->weight_query_efficiency + policy->weight_integrity;
    if (weight_sum != 10000u) return -1;
    for (i = 0; i < allowed_count; ++i) {
        if (!ea_calibration_qtype_supported(allowed_qtypes[i]) ||
            !value_is_unique_u16(allowed_qtypes, i))
            return -1;
    }
    *out_count = 0;

    for (i = 0; i < candidate_count; ++i) {
        const ea_candidate_stats *stats = &candidates[i];
        uint32_t success_permille;
        uint64_t goodput;
        if (!ea_candidate_stats_valid(stats)) return -1;
        for (j = 0; j < i; ++j) {
            const ea_probe_spec *a = &candidates[j].spec;
            const ea_probe_spec *b = &stats->spec;
            if (a->qtype == b->qtype &&
                a->edns_udp_size == b->edns_udp_size &&
                a->qname_wire_budget == b->qname_wire_budget)
                return -1;
        }
        if (!qtype_allowed(stats->spec.qtype, allowed_qtypes, allowed_count) ||
            stats->attempts < policy->min_samples ||
            stats->matched_kcp_pushes == 0)
            continue;
        success_permille = ratio_permille(stats->matched_kcp_pushes,
                                          stats->attempts);
        if (success_permille < policy->min_success_permille) continue;
        goodput = measured_goodput(stats);
        if (goodput == 0) continue;
        if (goodput > max_goodput) max_goodput = goodput;
        staged[staged_count].spec = stats->spec;
        staged[staged_count].attempts = stats->attempts;
        staged[staged_count].matched_kcp_pushes = stats->matched_kcp_pushes;
        staged[staged_count].max_response_bytes = stats->max_response_bytes;
        staged[staged_count].goodput_bytes_per_sec = goodput;
        latency_percentiles(stats,
                            &staged[staged_count].p50_latency_ms,
                            &staged[staged_count].p95_latency_ms);
        ++staged_count;
    }

    if (!staged_count) return 0;
    for (i = 0; i < staged_count; ++i) {
        const ea_candidate_stats *stats = NULL;
        for (j = 0; j < candidate_count; ++j) {
            if (ea_candidate_stats_valid(&candidates[j]) &&
                candidates[j].spec.qtype == staged[i].spec.qtype &&
                candidates[j].spec.edns_udp_size == staged[i].spec.edns_udp_size &&
                candidates[j].spec.qname_wire_budget == staged[i].spec.qname_wire_budget) {
                stats = &candidates[j];
                break;
            }
        }
        if (!stats) return -1;
        staged[i].score_basis_points =
            score_candidate(stats, policy, max_goodput,
                            &staged[i].p50_latency_ms,
                            &staged[i].p95_latency_ms,
                            &staged[i].goodput_bytes_per_sec);
    }

    {
        ea_ranked_candidate best_by_qtype[EA_CAL_MAX_RESULTS];
        size_t best_count = 0;
        for (i = 0; i < staged_count; ++i) {
            size_t existing = best_count;
            for (j = 0; j < best_count; ++j)
                if (best_by_qtype[j].spec.qtype == staged[i].spec.qtype) {
                    existing = j;
                    break;
                }
            if (existing == best_count) {
                if (best_count >= EA_CAL_MAX_RESULTS) return -1;
                best_by_qtype[best_count++] = staged[i];
            } else if (ranked_better(&staged[i], &best_by_qtype[existing])) {
                best_by_qtype[existing] = staged[i];
            }
        }
        for (i = 1; i < best_count; ++i) {
            ea_ranked_candidate value = best_by_qtype[i];
            j = i;
            while (j > 0 && ranked_better(&value, &best_by_qtype[j - 1u])) {
                best_by_qtype[j] = best_by_qtype[j - 1u];
                --j;
            }
            best_by_qtype[j] = value;
        }
        final_count = best_count;
        if (final_count > out_capacity) return -1;
        if (final_count) memcpy(out, best_by_qtype,
                                final_count * sizeof(best_by_qtype[0]));
    }
    *out_count = final_count;
    return 0;
}
