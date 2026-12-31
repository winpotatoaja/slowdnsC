#ifndef SLOWDNS_ENGINEA_CALIBRATION_H
#define SLOWDNS_ENGINEA_CALIBRATION_H

#include <stddef.h>
#include <stdint.h>

#include "httpcustom.h"

#define EA_CAL_MAX_QTYPES 6u
#define EA_CAL_MAX_EDNS_OPTIONS 4u
#define EA_CAL_MAX_QNAME_OPTIONS 4u
#define EA_CAL_MAX_SAMPLES 32u
#define EA_CAL_MAX_PROBES 96u
#define EA_CAL_MAX_RESULTS EA_CAL_MAX_QTYPES

typedef enum ea_probe_outcome {
    EA_PROBE_MATCHED_KCP_PUSH = 1,
    EA_PROBE_KCP_ACK_ONLY = 2,
    EA_PROBE_EMPTY_RESPONSE = 3,
    EA_PROBE_TIMEOUT = 4,
    EA_PROBE_TRUNCATED = 5,
    EA_PROBE_MALFORMED = 6,
    EA_PROBE_DNS_ERROR = 7,
    EA_PROBE_UNMATCHED_PAYLOAD = 8,
    EA_PROBE_NOISE_REJECTED = 9
} ea_probe_outcome;

typedef struct ea_probe_spec {
    uint16_t qtype;
    uint16_t edns_udp_size;
    uint16_t qname_wire_budget;
} ea_probe_spec;

typedef struct ea_probe_plan {
    ea_probe_spec probes[EA_CAL_MAX_PROBES];
    size_t count;
    size_t cursor;
} ea_probe_plan;

typedef struct ea_candidate_stats {
    ea_probe_spec spec;
    uint32_t attempts;
    uint32_t matched_kcp_pushes;
    uint32_t kcp_ack_only;
    uint32_t empty_responses;
    uint32_t timeouts;
    uint32_t truncated;
    uint32_t malformed;
    uint32_t dns_errors;
    uint32_t unmatched_payloads;
    uint32_t noise_rejected;
    uint64_t latency_ms[EA_CAL_MAX_SAMPLES];
    size_t latency_count;
    uint64_t matched_payload_bytes_total;
    uint64_t matched_elapsed_ms_total;
    uint64_t unmatched_payload_bytes_total;
    uint64_t noise_rejected_payload_bytes_total;
    uint64_t response_bytes_total;
    uint64_t max_response_bytes;
    uint64_t queries_sent_total;
    uint64_t retransmissions_total;
} ea_candidate_stats;

typedef struct ea_score_policy {
    uint32_t min_samples;
    uint16_t min_success_permille;
    uint64_t target_p95_ms;
    uint16_t weight_reliability;
    uint16_t weight_goodput;
    uint16_t weight_latency;
    uint16_t weight_query_efficiency;
    uint16_t weight_integrity;
} ea_score_policy;

typedef struct ea_ranked_candidate {
    ea_probe_spec spec;
    uint32_t score_basis_points;
    uint32_t attempts;
    uint32_t matched_kcp_pushes;
    uint64_t p50_latency_ms;
    uint64_t p95_latency_ms;
    uint64_t goodput_bytes_per_sec;
    uint64_t max_response_bytes;
} ea_ranked_candidate;

/* Only the six production legacy carriers are eligible; AUTO is not a probe. */
int ea_calibration_qtype_supported(uint16_t qtype);
int ea_probe_plan_init(ea_probe_plan *plan,
                       const uint16_t *qtypes, size_t qtype_count,
                       const uint16_t *edns_sizes, size_t edns_count,
                       const uint16_t *qname_budgets, size_t qname_count,
                       size_t max_probes);
int ea_probe_plan_init_legacy(ea_probe_plan *plan);
int ea_probe_plan_next(ea_probe_plan *plan, ea_probe_spec *out);

int ea_candidate_init(ea_candidate_stats *stats, const ea_probe_spec *spec);
int ea_candidate_stats_valid(const ea_candidate_stats *stats);

/* A matched-push outcome is accepted only when the caller has independently
 * validated the DNS envelope, decoded payload, KCP framing and active conv ID. */
int ea_candidate_record(ea_candidate_stats *stats,
                        ea_probe_outcome outcome,
                        uint64_t latency_ms,
                        uint64_t response_bytes,
                        uint64_t decoded_payload_bytes,
                        uint64_t elapsed_ms,
                        uint32_t queries_sent,
                        uint32_t retransmissions);

void ea_score_policy_default(ea_score_policy *policy);

/* Rank only explicitly allowed legacy QTYPEs. ACK-only, empty and unmatched
 * payload outcomes never qualify as a bidirectional carrier success.
 * Returns zero when no candidate reaches the policy gates. */
int ea_calibration_rank(const ea_candidate_stats *candidates,
                        size_t candidate_count,
                        const uint16_t *allowed_qtypes,
                        size_t allowed_count,
                        const ea_score_policy *policy,
                        ea_ranked_candidate *out,
                        size_t out_capacity,
                        size_t *out_count);

#endif
