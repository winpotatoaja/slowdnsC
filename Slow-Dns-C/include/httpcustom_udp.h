#ifndef SLOWDNS_HTTP_CUSTOM_UDP_H
#define SLOWDNS_HTTP_CUSTOM_UDP_H

#include <stddef.h>
#include <stdint.h>

#include "httpcustom.h"

typedef struct sd_hc_dns sd_hc_dns;

typedef struct sd_hc_dns_metrics {
    uint64_t queries_sent;
    uint64_t query_bytes_sent;
    uint64_t dns_responses;
    uint64_t dns_response_bytes;
    uint64_t decoded_payload_bytes;
    uint64_t matching_kcp_pushes;
    uint64_t matching_kcp_ack_only;
    uint64_t unmatched_payloads;
    uint64_t empty_responses;
    uint64_t truncated_responses;
    uint64_t malformed_responses;
    uint64_t dns_errors;
    uint64_t queue_drops;
} sd_hc_dns_metrics;

/* Open UDP DNSTT transport. qtype=0 enables AUTO selection. */
sd_hc_dns *sd_hc_dns_open_qtype(const char *resolver, const char *domain,
                                uint16_t qtype, uint32_t kcp_conv);
/* Extended opt-in API. EDNS 0 disables OPT; default compatibility is 4096. */
sd_hc_dns *sd_hc_dns_open_qtype_ex(const char *resolver, const char *domain,
                                   uint16_t qtype, uint32_t kcp_conv,
                                   uint16_t edns_udp_size);
/* Engine A profile: fixed QTYPE, EDNS payload, and complete QNAME wire cap. */
sd_hc_dns *sd_hc_dns_open_profile(const char *resolver, const char *domain,
                                  uint16_t qtype, uint32_t kcp_conv,
                                  uint16_t edns_udp_size,
                                  uint16_t qname_wire_budget);
int sd_hc_dns_set_edns_udp_size(sd_hc_dns *dns, uint16_t edns_udp_size);
/* Compatibility wrapper: opens a fixed NS transport. */
sd_hc_dns *sd_hc_dns_open(const char *resolver, const char *domain);
int sd_hc_dns_send(sd_hc_dns *dns, const uint8_t *packet, size_t packet_len);
/* Return 1 for a KCP datagram, 0 on timeout, and -1 on error. */
int sd_hc_dns_recv(sd_hc_dns *dns, uint8_t *packet, size_t packet_cap,
                   size_t *packet_len, int timeout_ms);
int sd_hc_dns_client_id(const sd_hc_dns *dns, uint8_t out[8]);
int sd_hc_dns_get_metrics(const sd_hc_dns *dns,
                          sd_hc_dns_metrics *metrics);
/* Returns the active carrier; AUTO changes to the detected carrier on lock. */
uint16_t sd_hc_dns_selected_qtype(sd_hc_dns *dns);
void sd_hc_dns_close(sd_hc_dns *dns);

#endif
