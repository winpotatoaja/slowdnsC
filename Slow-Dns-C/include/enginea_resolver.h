#ifndef SLOWDNS_ENGINEA_RESOLVER_H
#define SLOWDNS_ENGINEA_RESOLVER_H

#include <stddef.h>
#include <stdint.h>

#include "enginea_calibration.h"

#define EA_RESOLVER_MAX_ENDPOINTS 8u
#define EA_RESOLVER_NAME_MAX 255u

typedef struct ea_resolver_batch {
    const char *resolver;
    uint64_t created_at;
    const ea_candidate_stats *candidates;
    size_t candidate_count;
} ea_resolver_batch;

typedef struct ea_resolver_score_policy {
    uint32_t min_samples_per_profile;
    uint64_t max_cache_skew_seconds;
    uint64_t target_p95_ms;
    uint16_t weight_reachability;
    uint16_t weight_dns_quality;
    uint16_t weight_tunnel_reliability;
    uint16_t weight_goodput;
    uint16_t weight_latency;
    uint16_t weight_query_efficiency;
} ea_resolver_score_policy;

typedef struct ea_ranked_resolver {
    char resolver[EA_RESOLVER_NAME_MAX + 1u];
    uint32_t score_basis_points;
    uint32_t reachability_permille;
    uint32_t dns_quality_permille;
    uint32_t tunnel_reliability_permille;
    uint32_t query_efficiency_permille;
    uint64_t attempts;
    uint64_t dns_responses;
    uint64_t dns_errors;
    uint64_t matched_kcp_pushes;
    uint64_t timeouts;
    uint64_t retransmissions;
    uint64_t queries_sent;
    uint64_t matched_payload_bytes;
    uint64_t goodput_bytes_per_sec;
    uint64_t p95_latency_ms;
    size_t profiles_compared;
} ea_ranked_resolver;

/* Default comparison requires at least three samples per identical profile,
 * cache creation timestamps within 15 minutes, and weights totalling 10000. */
void ea_resolver_score_policy_default(ea_resolver_score_policy *policy);

/* Compare only complete equivalent candidate matrices. Every resolver must
 * have the same set of QTYPE/EDNS/QNAME profiles and exactly the same number
 * of attempts per profile. Results with no authenticated Noise + matching
 * KCP PUSH are excluded: DNS reachability alone cannot make a resolver usable.
 *
 * Returns 0 on success (out_count may be zero), -1 on invalid/incomparable
 * input. Ranking is deterministic: score, tunnel reliability, goodput,
 * p95 latency, DNS quality, then resolver string.
 */
int ea_resolver_rank(const ea_resolver_batch *batches,
                     size_t batch_count,
                     const ea_resolver_score_policy *policy,
                     ea_ranked_resolver *out,
                     size_t out_capacity,
                     size_t *out_count);

#endif
