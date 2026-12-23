#ifndef AUTOSC_CALIBRATION_H
#define AUTOSC_CALIBRATION_H

#include <stddef.h>
#include <stdint.h>

#define AUTOSC_CAL_MAX_QTYPES 8u
#define AUTOSC_CAL_MAX_SAMPLES 64u
#define AUTOSC_CAL_MAX_PROBES 64u
#define AUTOSC_CACHE_MAX_RESULTS 8u

#define AUTOSC_CAL_EDNS_MIN 512u
#define AUTOSC_CAL_EDNS_MAX 4096u
#define AUTOSC_CAL_QNAME_MAX 255u

typedef enum autosc_probe_outcome {
    AUTOSC_PROBE_SUCCESS = 1,
    AUTOSC_PROBE_TIMEOUT = 2,
    AUTOSC_PROBE_TRUNCATED = 3,
    AUTOSC_PROBE_MALFORMED = 4
} autosc_probe_outcome;

typedef struct autosc_candidate_stats {
    uint16_t qtype;
    uint16_t edns_udp_size;
    uint16_t qname_wire_len;
    uint32_t attempts;
    uint32_t successes;
    uint32_t timeouts;
    uint32_t truncations;
    uint32_t malformed;
    uint64_t latency_ms[AUTOSC_CAL_MAX_SAMPLES];
    size_t latency_count;
    uint64_t max_response_bytes;
    uint64_t decoded_payload_bytes_total;
    uint64_t elapsed_ms_total;
    uint32_t retransmissions;
    uint32_t packets_sent;
    uint64_t measured_at_unix;
} autosc_candidate_stats;

typedef struct autosc_score_policy {
    uint32_t min_samples;
    uint16_t min_success_permille;
    uint16_t max_truncated_permille;
    uint16_t max_malformed_permille;
    uint64_t target_p95_ms;
    uint16_t weight_reliability;
    uint16_t weight_goodput;
    uint16_t weight_latency;
    uint16_t weight_retransmission;
    uint16_t weight_integrity;
} autosc_score_policy;

typedef struct autosc_ranked_candidate {
    uint16_t qtype;
    uint16_t edns_udp_size;
    uint16_t qname_wire_len;
    uint16_t reserved;
    uint32_t score_basis_points;
    uint32_t successes;
    uint32_t attempts;
    uint64_t p50_latency_ms;
    uint64_t p95_latency_ms;
    uint64_t goodput_bytes_per_sec;
    uint64_t max_response_bytes;
    uint64_t measured_at_unix;
} autosc_ranked_candidate;

typedef struct autosc_probe_spec {
    uint16_t qtype;
    uint16_t edns_udp_size;
    uint16_t qname_wire_len;
} autosc_probe_spec;

typedef struct autosc_probe_plan {
    autosc_probe_spec probes[AUTOSC_CAL_MAX_PROBES];
    size_t count;
    size_t cursor;
} autosc_probe_plan;

typedef enum autosc_selector_state {
    AUTOSC_SELECTOR_PROBING = 1,
    AUTOSC_SELECTOR_LOCKED = 2
} autosc_selector_state;

typedef struct autosc_selector {
    autosc_probe_spec probes[AUTOSC_CAL_MAX_QTYPES];
    size_t count;
    size_t cursor;
    autosc_probe_spec current_probe;
    autosc_probe_spec active_probe;
    uint32_t expected_kcp_conv;
    uint32_t generation;
    autosc_selector_state state;
} autosc_selector;

typedef struct autosc_profile_key {
    char profile_id[64];
    char resolver[128];
    char domain[254];
    char protocol[32];
} autosc_profile_key;

/* The experiment supports only these eight separately implemented AutoSC
 * response carriers. This list is not the legacy DNSTT AUTO registry. */
int autosc_calibration_qtype_supported(uint16_t qtype);

void autosc_score_policy_default(autosc_score_policy *policy);

int autosc_candidate_init(autosc_candidate_stats *stats, uint16_t qtype,
                          uint16_t edns_udp_size, uint16_t qname_wire_len);

/* A successful sample must contain a decoded payload and a measured transfer
 * duration. Failure outcomes count toward reliability but not goodput.
 * A bounded 64 attempts are accepted per candidate. */
int autosc_candidate_record(autosc_candidate_stats *stats,
                            autosc_probe_outcome outcome,
                            uint64_t latency_ms,
                            uint64_t response_bytes,
                            uint64_t decoded_payload_bytes,
                            uint64_t elapsed_ms,
                            uint32_t retransmissions,
                            uint32_t packets_sent,
                            uint64_t measured_at_unix);

/* Rank only QTYPEs explicitly present in allowed_qtypes. If several EDNS/QNAME
 * configurations exist for one QTYPE, return only its highest-scoring one.
 * Returns zero even when no candidate is eligible. */
int autosc_calibration_rank(const autosc_candidate_stats *candidates,
                            size_t candidate_count,
                            const uint16_t *allowed_qtypes,
                            size_t allowed_count,
                            const autosc_score_policy *policy,
                            autosc_ranked_candidate *out,
                            size_t out_capacity,
                            size_t *out_count);

/* Construct a deterministic, bounded matrix of (QTYPE, EDNS, QNAME) probes.
 * The caller executes each specification using the selected protocol adapter
 * and feeds observations to autosc_candidate_record(). */
int autosc_probe_plan_init(autosc_probe_plan *plan,
                           const uint16_t *qtypes, size_t qtype_count,
                           const uint16_t *edns_sizes, size_t edns_count,
                           const uint16_t *qname_sizes, size_t qname_count,
                           size_t max_probes);
int autosc_probe_plan_next(autosc_probe_plan *plan, autosc_probe_spec *out);

/* The selector consumes the best ranked configuration per QTYPE. It does not
 * rotate a locked session. The caller may set packet_validated only after DNS envelope,
 * payload framing and matching KCP PUSH validation are all successful. */
int autosc_selector_init(autosc_selector *selector,
                         const autosc_ranked_candidate *ranked,
                         size_t ranked_count, uint32_t expected_kcp_conv);
int autosc_selector_next_probe(autosc_selector *selector,
                                autosc_probe_spec *probe);
int autosc_selector_lock_on_matching_push(autosc_selector *selector,
                                          uint16_t qtype,
                                          uint32_t observed_kcp_conv,
                                          int packet_validated);
int autosc_selector_session_failed(autosc_selector *selector);
uint16_t autosc_selector_active_qtype(const autosc_selector *selector);
int autosc_selector_active_probe(const autosc_selector *selector,
                                 autosc_probe_spec *probe);

/* A cache file belongs to one exact (profile, resolver, domain, protocol)
 * tuple. Save uses atomic rename and mode 0600. Load returns 0 for a hit,
 * 1 for a miss/expired/key mismatch, and -1 for malformed or I/O failure. */
int autosc_profile_cache_save(const char *path,
                              const autosc_profile_key *key,
                              const autosc_ranked_candidate *ranked,
                              size_t ranked_count,
                              uint64_t now_unix,
                              uint64_t ttl_seconds);
int autosc_profile_cache_load(const char *path,
                              const autosc_profile_key *key,
                              uint64_t now_unix,
                              autosc_ranked_candidate *ranked,
                              size_t ranked_capacity,
                              size_t *ranked_count,
                              uint64_t *expires_at_unix);

#endif
