#define _POSIX_C_SOURCE 200809L
#include "enginea_probe.h"

#include "httpcustom.h"
#include "noise_kcp.h"

#include <errno.h>
#include <stdio.h>
#include <string.h>

static int random_conv(uint32_t *conv) {
    FILE *file;
    size_t done = 0;
    if (!conv) return -1;
    file = fopen("/dev/urandom", "rb");
    if (!file) return -1;
    while (done < sizeof(*conv)) {
        size_t n = fread((uint8_t *)conv + done, 1u,
                         sizeof(*conv) - done, file);
        if (!n) {
            if (ferror(file) && errno == EINTR) {
                clearerr(file);
                continue;
            }
            fclose(file);
            return -1;
        }
        done += n;
    }
    fclose(file);
    if (*conv == 0) *conv = 1u;
    return 0;
}

static int spec_valid(const ea_probe_spec *spec) {
    return spec &&
           ea_calibration_qtype_supported(spec->qtype) &&
           hc_edns_udp_size_is_valid(spec->edns_udp_size) &&
           spec->qname_wire_budget >= HC_QNAME_MIN_WIRE_BUDGET &&
           spec->qname_wire_budget <= HC_QNAME_MAX_WIRE_BUDGET;
}

int ea_probe_execute_one(const ea_probe_runtime *runtime,
                         const ea_probe_spec *spec,
                         ea_probe_attempt *attempt) {
    sd_noise_kcp_probe_metrics metrics;
    uint32_t conv;
    uint64_t queries, retransmissions;
    int mtu, handshake_rc;

    if (!runtime || !runtime->resolver || !runtime->domain ||
        !runtime->server_pubkey || !attempt || !spec_valid(spec) ||
        runtime->kcp_window < 1 || runtime->kcp_window > 4096 ||
        runtime->handshake_timeout_ms == 0)
        return -1;
    memset(attempt, 0, sizeof(*attempt));

    mtu = hc_transport_mtu_ex(runtime->domain, spec->qtype,
                              spec->qname_wire_budget);
    if (mtu < 50 || mtu > (int)HC_MAX_KCP_PACKET)
        return 1;
    if (runtime->stop_flag && *runtime->stop_flag) {
        errno = ECANCELED;
        return -1;
    }
    if (random_conv(&conv) != 0) return -1;

    handshake_rc = sd_noise_kcp_probe_cancellable_profile(
        runtime->resolver, runtime->domain, runtime->server_pubkey, conv,
        spec->qtype, spec->edns_udp_size, spec->qname_wire_budget,
        runtime->kcp_window, runtime->handshake_timeout_ms,
        runtime->stop_flag, &metrics);

    queries = metrics.tunnel.dns.queries_sent;
    retransmissions = metrics.tunnel.kcp_rto_retransmissions;
    if (queries == 0 || queries > UINT32_MAX ||
        retransmissions > UINT32_MAX || retransmissions > queries)
        return -1;

    attempt->elapsed_ms = metrics.elapsed_ms ? metrics.elapsed_ms : 1u;
    attempt->latency_ms = attempt->elapsed_ms;
    attempt->response_bytes = metrics.tunnel.dns.dns_response_bytes;
    attempt->decoded_payload_bytes =
        metrics.tunnel.dns.decoded_payload_bytes;
    attempt->queries_sent = (uint32_t)queries;
    attempt->retransmissions = (uint32_t)retransmissions;
    attempt->matching_kcp_pushes =
        metrics.tunnel.dns.matching_kcp_pushes;
    attempt->matching_kcp_ack_only =
        metrics.tunnel.dns.matching_kcp_ack_only;
    attempt->unmatched_payloads = metrics.tunnel.dns.unmatched_payloads;
    attempt->empty_responses = metrics.tunnel.dns.empty_responses;
    attempt->truncated_responses = metrics.tunnel.dns.truncated_responses;
    attempt->malformed_responses = metrics.tunnel.dns.malformed_responses;
    attempt->dns_errors = metrics.tunnel.dns.dns_errors;
    attempt->noise_handshake_succeeded =
        metrics.noise_handshake_succeeded;

    if (handshake_rc == 0 &&
        metrics.noise_handshake_succeeded &&
        metrics.tunnel.dns.matching_kcp_pushes > 0 &&
        attempt->decoded_payload_bytes > 0) {
        attempt->outcome = EA_PROBE_MATCHED_KCP_PUSH;
    } else if (metrics.tunnel.dns.matching_kcp_pushes > 0 &&
               attempt->decoded_payload_bytes > 0) {
        /* KCP reached the expected conversation, but NK did not authenticate. */
        attempt->outcome = EA_PROBE_NOISE_REJECTED;
    } else if (metrics.tunnel.dns.matching_kcp_ack_only > 0) {
        attempt->outcome = EA_PROBE_KCP_ACK_ONLY;
    } else if (metrics.tunnel.dns.unmatched_payloads > 0 &&
               attempt->decoded_payload_bytes > 0) {
        attempt->outcome = EA_PROBE_UNMATCHED_PAYLOAD;
    } else if (metrics.tunnel.dns.truncated_responses > 0) {
        attempt->outcome = EA_PROBE_TRUNCATED;
    } else if (metrics.tunnel.dns.malformed_responses > 0) {
        attempt->outcome = EA_PROBE_MALFORMED;
    } else if (metrics.tunnel.dns.dns_errors > 0) {
        attempt->outcome = EA_PROBE_DNS_ERROR;
    } else if (metrics.tunnel.dns.empty_responses > 0) {
        attempt->outcome = EA_PROBE_EMPTY_RESPONSE;
    } else {
        attempt->outcome = EA_PROBE_TIMEOUT;
    }

    if ((attempt->outcome == EA_PROBE_MATCHED_KCP_PUSH ||
         attempt->outcome == EA_PROBE_NOISE_REJECTED ||
         attempt->outcome == EA_PROBE_UNMATCHED_PAYLOAD ||
         attempt->outcome == EA_PROBE_KCP_ACK_ONLY ||
         attempt->outcome == EA_PROBE_EMPTY_RESPONSE ||
         attempt->outcome == EA_PROBE_TRUNCATED ||
         attempt->outcome == EA_PROBE_MALFORMED ||
         attempt->outcome == EA_PROBE_DNS_ERROR) &&
        attempt->response_bytes == 0)
        return -1;

    return 0;
}

int ea_probe_run_candidate(const ea_probe_runtime *runtime,
                           const ea_probe_spec *spec,
                           uint32_t sample_count,
                           ea_candidate_stats *stats) {
    uint32_t i;
    int rc;

    if (!runtime || !spec || !stats || sample_count == 0 ||
        sample_count > EA_CAL_MAX_SAMPLES ||
        ea_candidate_init(stats, spec) != 0)
        return -1;

    for (i = 0; i < sample_count; ++i) {
        ea_probe_attempt attempt;
        rc = ea_probe_execute_one(runtime, spec, &attempt);
        if (rc != 0) return rc;
        if (ea_candidate_record(stats, attempt.outcome,
                                attempt.latency_ms,
                                attempt.response_bytes,
                                attempt.decoded_payload_bytes,
                                attempt.elapsed_ms,
                                attempt.queries_sent,
                                attempt.retransmissions) != 0)
            return -1;
    }
    return 0;
}
