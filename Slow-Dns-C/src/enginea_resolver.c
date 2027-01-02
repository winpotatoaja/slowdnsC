#include "enginea_resolver.h"

#include <limits.h>
#include <string.h>

#define EA_RESOLVER_MAX_LATENCIES (EA_CAL_MAX_PROBES * EA_CAL_MAX_SAMPLES)

typedef struct resolver_totals {
    uint64_t attempts;
    uint64_t matched;
    uint64_t timeouts;
    uint64_t dns_errors;
    uint64_t truncated;
    uint64_t malformed;
    uint64_t queries;
    uint64_t retransmissions;
    uint64_t matched_bytes;
    uint64_t matched_elapsed_ms;
    uint64_t latencies[EA_RESOLVER_MAX_LATENCIES];
    size_t latency_count;
} resolver_totals;

static int add_u64(uint64_t *dst, uint64_t value) {
    if (!dst || UINT64_MAX - *dst < value) return -1;
    *dst += value;
    return 0;
}

static uint32_t ratio_permille(uint64_t numerator, uint64_t denominator) {
    if (!denominator) return 0u;
    if (numerator >= denominator) return 1000u;
    return (uint32_t)(((long double)numerator * 1000.0L) /
                      (long double)denominator);
}

static int same_spec(const ea_probe_spec *a, const ea_probe_spec *b) {
    return a->qtype == b->qtype &&
           a->edns_udp_size == b->edns_udp_size &&
           a->qname_wire_budget == b->qname_wire_budget;
}

static const ea_candidate_stats *find_spec(const ea_resolver_batch *batch,
                                           const ea_probe_spec *spec) {
    size_t i;
    for (i = 0; i < batch->candidate_count; ++i) {
        if (same_spec(&batch->candidates[i].spec, spec))
            return &batch->candidates[i];
    }
    return NULL;
}

static void sort_u64(uint64_t *values, size_t count) {
    size_t i;
    for (i = 1u; i < count; ++i) {
        uint64_t value = values[i];
        size_t j = i;
        while (j > 0u && values[j - 1u] > value) {
            values[j] = values[j - 1u];
            --j;
        }
        values[j] = value;
    }
}

static uint64_t p95_latency(const resolver_totals *totals) {
    uint64_t values[EA_RESOLVER_MAX_LATENCIES];
    size_t index;
    if (!totals || totals->latency_count == 0u) return 0u;
    memcpy(values, totals->latencies,
           totals->latency_count * sizeof(values[0]));
    sort_u64(values, totals->latency_count);
    index = (totals->latency_count * 95u + 99u) / 100u;
    if (index == 0u) index = 1u;
    return values[index - 1u];
}

void ea_resolver_score_policy_default(ea_resolver_score_policy *policy) {
    if (!policy) return;
    policy->min_samples_per_profile = 3u;
    policy->max_cache_skew_seconds = 3600u;
    policy->target_p95_ms = 250u;
    policy->weight_reachability = 1200u;
    policy->weight_dns_quality = 1500u;
    policy->weight_tunnel_reliability = 4000u;
    policy->weight_goodput = 2500u;
    policy->weight_latency = 500u;
    policy->weight_query_efficiency = 300u;
}

static int policy_valid(const ea_resolver_score_policy *p) {
    uint32_t sum;
    if (!p || p->min_samples_per_profile == 0u ||
        p->min_samples_per_profile > EA_CAL_MAX_SAMPLES ||
        p->max_cache_skew_seconds == 0u || p->target_p95_ms == 0u)
        return 0;
    sum = (uint32_t)p->weight_reachability +
          (uint32_t)p->weight_dns_quality +
          (uint32_t)p->weight_tunnel_reliability +
          (uint32_t)p->weight_goodput +
          (uint32_t)p->weight_latency +
          (uint32_t)p->weight_query_efficiency;
    return sum == 10000u;
}

static int batch_valid(const ea_resolver_batch *batch) {
    size_t i, j, resolver_len;
    if (!batch || !batch->resolver || !batch->candidates ||
        batch->created_at == 0u || batch->candidate_count == 0u ||
        batch->candidate_count > EA_CAL_MAX_PROBES)
        return 0;
    resolver_len = strlen(batch->resolver);
    if (resolver_len == 0u || resolver_len > EA_RESOLVER_NAME_MAX)
        return 0;
    for (i = 0u; i < batch->candidate_count; ++i) {
        if (!ea_candidate_stats_valid(&batch->candidates[i]) ||
            batch->candidates[i].attempts == 0u)
            return 0;
        for (j = 0u; j < i; ++j)
            if (same_spec(&batch->candidates[i].spec,
                          &batch->candidates[j].spec))
                return 0;
    }
    return 1;
}

static int collect_totals(const ea_resolver_batch *batch,
                          resolver_totals *totals) {
    size_t i;
    memset(totals, 0, sizeof(*totals));
    for (i = 0u; i < batch->candidate_count; ++i) {
        const ea_candidate_stats *s = &batch->candidates[i];
        size_t j;
        if (add_u64(&totals->attempts, s->attempts) ||
            add_u64(&totals->matched, s->matched_kcp_pushes) ||
            add_u64(&totals->timeouts, s->timeouts) ||
            add_u64(&totals->dns_errors, s->dns_errors) ||
            add_u64(&totals->truncated, s->truncated) ||
            add_u64(&totals->malformed, s->malformed) ||
            add_u64(&totals->queries, s->queries_sent_total) ||
            add_u64(&totals->retransmissions, s->retransmissions_total) ||
            add_u64(&totals->matched_bytes,
                    s->matched_payload_bytes_total) ||
            add_u64(&totals->matched_elapsed_ms,
                    s->matched_elapsed_ms_total))
            return -1;
        if (s->latency_count > EA_RESOLVER_MAX_LATENCIES -
                               totals->latency_count)
            return -1;
        for (j = 0u; j < s->latency_count; ++j)
            totals->latencies[totals->latency_count++] = s->latency_ms[j];
    }
    if (totals->matched != totals->latency_count ||
        totals->timeouts > totals->attempts ||
        totals->dns_errors > totals->attempts ||
        totals->truncated > totals->attempts ||
        totals->malformed > totals->attempts ||
        totals->retransmissions > totals->queries ||
        totals->matched > totals->attempts)
        return -1;
    return 0;
}

static int comparable_batches(const ea_resolver_batch *batches,
                              size_t count,
                              const ea_resolver_score_policy *policy) {
    uint64_t oldest = UINT64_MAX, newest = 0u;
    size_t i, j;

    for (i = 0u; i < count; ++i) {
        if (!batch_valid(&batches[i])) return 0;
        if (batches[i].candidate_count != batches[0].candidate_count)
            return 0;
        if (batches[i].created_at < oldest) oldest = batches[i].created_at;
        if (batches[i].created_at > newest) newest = batches[i].created_at;
        for (j = 0u; j < i; ++j)
            if (strcmp(batches[i].resolver, batches[j].resolver) == 0)
                return 0;
    }
    if (newest - oldest > policy->max_cache_skew_seconds) return 0;

    for (i = 0u; i < batches[0].candidate_count; ++i) {
        const ea_candidate_stats *reference = &batches[0].candidates[i];
        if (reference->attempts < policy->min_samples_per_profile) return 0;
        for (j = 1u; j < count; ++j) {
            const ea_candidate_stats *other =
                find_spec(&batches[j], &reference->spec);
            if (!other || other->attempts != reference->attempts)
                return 0;
        }
    }
    return 1;
}

static int ranked_better(const ea_ranked_resolver *a,
                         const ea_ranked_resolver *b) {
    if (a->score_basis_points != b->score_basis_points)
        return a->score_basis_points > b->score_basis_points;
    if (a->tunnel_reliability_permille != b->tunnel_reliability_permille)
        return a->tunnel_reliability_permille >
               b->tunnel_reliability_permille;
    if (a->goodput_bytes_per_sec != b->goodput_bytes_per_sec)
        return a->goodput_bytes_per_sec > b->goodput_bytes_per_sec;
    if (a->p95_latency_ms != b->p95_latency_ms)
        return a->p95_latency_ms < b->p95_latency_ms;
    if (a->dns_quality_permille != b->dns_quality_permille)
        return a->dns_quality_permille > b->dns_quality_permille;
    return strcmp(a->resolver, b->resolver) < 0;
}

int ea_resolver_rank(const ea_resolver_batch *batches,
                     size_t batch_count,
                     const ea_resolver_score_policy *policy,
                     ea_ranked_resolver *out,
                     size_t out_capacity,
                     size_t *out_count) {
    resolver_totals totals[EA_RESOLVER_MAX_ENDPOINTS];
    ea_ranked_resolver staged[EA_RESOLVER_MAX_ENDPOINTS];
    uint64_t max_goodput = 0u;
    size_t i, ranked_count = 0u;

    if (!out_count || (!out && out_capacity) || !policy_valid(policy) ||
        !batches || batch_count < 2u ||
        batch_count > EA_RESOLVER_MAX_ENDPOINTS ||
        !comparable_batches(batches, batch_count, policy)) {
        if (out_count) *out_count = 0u;
        return -1;
    }

    for (i = 0u; i < batch_count; ++i) {
        uint64_t goodput;
        if (collect_totals(&batches[i], &totals[i]) != 0) {
            *out_count = 0u;
            return -1;
        }
        goodput = totals[i].matched_elapsed_ms == 0u ? 0u :
            (totals[i].matched_bytes > UINT64_MAX / 1000u ? UINT64_MAX :
             (totals[i].matched_bytes * 1000u) /
                 totals[i].matched_elapsed_ms);
        if (totals[i].matched > 0u && goodput > max_goodput)
            max_goodput = goodput;
    }

    for (i = 0u; i < batch_count; ++i) {
        const resolver_totals *t = &totals[i];
        ea_ranked_resolver row;
        uint64_t dns_valid;
        uint32_t goodput_score, latency, reachability, dns_quality;
        uint32_t reliability, query_efficiency;
        long double latency_score;
        uint64_t weighted;

        /* A DNS-only endpoint is not a usable tunnel resolver. */
        if (t->matched == 0u) continue;

        memset(&row, 0, sizeof(row));
        memcpy(row.resolver, batches[i].resolver,
               strlen(batches[i].resolver) + 1u);
        row.attempts = t->attempts;
        row.dns_responses = t->attempts - t->timeouts;
        row.dns_errors = t->dns_errors;
        row.matched_kcp_pushes = t->matched;
        row.timeouts = t->timeouts;
        row.retransmissions = t->retransmissions;
        row.queries_sent = t->queries;
        row.matched_payload_bytes = t->matched_bytes;
        row.goodput_bytes_per_sec = t->matched_elapsed_ms == 0u ? 0u :
            (t->matched_bytes > UINT64_MAX / 1000u ? UINT64_MAX :
             (t->matched_bytes * 1000u) / t->matched_elapsed_ms);
        row.p95_latency_ms = p95_latency(t);
        row.profiles_compared = batches[i].candidate_count;

        reachability = ratio_permille(row.dns_responses, t->attempts);
        dns_valid = row.dns_responses;
        if (t->dns_errors + t->truncated + t->malformed > dns_valid)
            dns_valid = 0u;
        else
            dns_valid -= t->dns_errors + t->truncated + t->malformed;
        dns_quality = ratio_permille(dns_valid, row.dns_responses);
        reliability = ratio_permille(t->matched, t->attempts);
        goodput_score = ratio_permille(row.goodput_bytes_per_sec,
                                       max_goodput);
        latency_score = ((long double)policy->target_p95_ms * 1000.0L) /
            ((long double)policy->target_p95_ms +
             (long double)row.p95_latency_ms);
        latency = latency_score > 1000.0L ? 1000u :
            (uint32_t)latency_score;
        query_efficiency = ratio_permille(
            t->queries - t->retransmissions, t->queries);

        row.reachability_permille = reachability;
        row.dns_quality_permille = dns_quality;
        row.tunnel_reliability_permille = reliability;
        row.query_efficiency_permille = query_efficiency;

        weighted =
            (uint64_t)reachability * policy->weight_reachability +
            (uint64_t)dns_quality * policy->weight_dns_quality +
            (uint64_t)reliability * policy->weight_tunnel_reliability +
            (uint64_t)goodput_score * policy->weight_goodput +
            (uint64_t)latency * policy->weight_latency +
            (uint64_t)query_efficiency * policy->weight_query_efficiency;
        weighted /= 1000u;
        row.score_basis_points = weighted > 10000u ?
            10000u : (uint32_t)weighted;
        staged[ranked_count++] = row;
    }

    for (i = 1u; i < ranked_count; ++i) {
        ea_ranked_resolver value = staged[i];
        size_t j = i;
        while (j > 0u && ranked_better(&value, &staged[j - 1u])) {
            staged[j] = staged[j - 1u];
            --j;
        }
        staged[j] = value;
    }

    if (ranked_count > out_capacity) {
        *out_count = 0u;
        return -1;
    }
    if (ranked_count > 0u)
        memcpy(out, staged, ranked_count * sizeof(staged[0]));
    *out_count = ranked_count;
    return 0;
}
