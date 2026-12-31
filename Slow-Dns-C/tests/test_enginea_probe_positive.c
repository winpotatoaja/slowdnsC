#include "enginea_probe.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int unhex(const char *text, uint8_t output[32]) {
    size_t i;
    if (!text || strlen(text) != 64u || !output) return -1;
    for (i = 0; i < 32u; ++i) {
        unsigned value;
        char pair[3] = {text[i * 2u], text[i * 2u + 1u], '\0'};
        char *end = NULL;
        value = (unsigned)strtoul(pair, &end, 16);
        if (end != pair + 2 || value > 255u) return -1;
        output[i] = (uint8_t)value;
    }
    return 0;
}

int main(int argc, char **argv) {
    uint8_t server_pubkey[32];
    ea_probe_runtime runtime;
    ea_probe_spec spec;
    ea_probe_attempt attempt;

    assert(argc == 3);
    assert(unhex(argv[2], server_pubkey) == 0);

    memset(&runtime, 0, sizeof(runtime));
    runtime.resolver = argv[1];
    runtime.domain = "ns.test.example.com";
    runtime.server_pubkey = server_pubkey;
    runtime.kcp_window = 512;
    runtime.handshake_timeout_ms = 8000u;

    spec.qtype = HC_QTYPE_NS;
    spec.edns_udp_size = 1232u;
    spec.qname_wire_budget = 128u;

    assert(ea_probe_execute_one(&runtime, &spec, &attempt) == 0);
    fprintf(stderr,
            "Probe result: noise=%d outcome=%d elapsed=%llu queries=%u "
            "retrans=%u dns_bytes=%llu decoded=%llu push=%llu ack=%llu "
            "unmatched=%llu empty=%llu tc=%llu malformed=%llu dns_error=%llu\\n",
            attempt.noise_handshake_succeeded, (int)attempt.outcome,
            (unsigned long long)attempt.elapsed_ms, attempt.queries_sent,
            attempt.retransmissions,
            (unsigned long long)attempt.response_bytes,
            (unsigned long long)attempt.decoded_payload_bytes,
            (unsigned long long)attempt.matching_kcp_pushes,
            (unsigned long long)attempt.matching_kcp_ack_only,
            (unsigned long long)attempt.unmatched_payloads,
            (unsigned long long)attempt.empty_responses,
            (unsigned long long)attempt.truncated_responses,
            (unsigned long long)attempt.malformed_responses,
            (unsigned long long)attempt.dns_errors);
    assert(attempt.noise_handshake_succeeded == 1);
    assert(attempt.outcome == EA_PROBE_MATCHED_KCP_PUSH);
    assert(attempt.queries_sent > 0u);
    assert(attempt.response_bytes > 0u);
    assert(attempt.decoded_payload_bytes > 0u);

    printf("Engine A NK positive probe: latency=%llums dns_queries=%u retransmissions=%u response_bytes=%llu\n",
           (unsigned long long)attempt.latency_ms,
           attempt.queries_sent, attempt.retransmissions,
           (unsigned long long)attempt.response_bytes);
    puts("Engine A authenticated Noise NK positive integration: PASS");
    return 0;
}
