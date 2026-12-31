#ifndef SLOWDNS_ENGINEA_PROBE_H
#define SLOWDNS_ENGINEA_PROBE_H

#include <signal.h>
#include <stdint.h>

#include "enginea_calibration.h"

typedef struct ea_probe_runtime {
    const char *resolver;
    const char *domain;
    const uint8_t *server_pubkey;
    int kcp_window;
    uint64_t handshake_timeout_ms;
    const volatile sig_atomic_t *stop_flag;
} ea_probe_runtime;

typedef struct ea_probe_attempt {
    ea_probe_outcome outcome;
    uint64_t latency_ms;
    uint64_t response_bytes;
    uint64_t decoded_payload_bytes;
    uint64_t elapsed_ms;
    uint32_t queries_sent;
    uint32_t retransmissions;
    uint64_t matching_kcp_pushes;
    uint64_t matching_kcp_ack_only;
    uint64_t unmatched_payloads;
    uint64_t empty_responses;
    uint64_t truncated_responses;
    uint64_t malformed_responses;
    uint64_t dns_errors;
    int noise_handshake_succeeded;
} ea_probe_attempt;

/* Returns 0 with a measured attempt, 1 when the domain cannot carry this
 * profile, and -1 for local setup/telemetry errors. */
int ea_probe_execute_one(const ea_probe_runtime *runtime,
                         const ea_probe_spec *spec,
                         ea_probe_attempt *attempt);

/* Runs a fixed number of real NK handshakes and records each result.
 * Returns 1 without samples when the profile cannot fit the tunnel domain. */
int ea_probe_run_candidate(const ea_probe_runtime *runtime,
                           const ea_probe_spec *spec,
                           uint32_t sample_count,
                           ea_candidate_stats *stats);

#endif
