#ifndef SLOWDNS_XQ_DNS_QUERY_H
#define SLOWDNS_XQ_DNS_QUERY_H

#include <stddef.h>
#include <stdint.h>

/*
 * Build the Engine B XQ DNS query envelope recovered from the client binary.
 *
 * domain_suffix_wire is an uncompressed DNS wire name ending in the root
 * octet. The Engine B carrier label "0" is prepended automatically.
 *
 * The resulting packet contains:
 *   - DNS ID, RD=1, QDCOUNT=1, ARCOUNT=1
 *   - Base32 payload labels (from sd_xq_qname_build)
 *   - Engine B label "0" and the supplied domain suffix
 *   - the selected QTYPE and QCLASS=IN
 *   - one empty EDNS OPT RR advertising UDP payload size 4096
 *
 * Only the fourteen QTYPEs accepted by Engine B's scRunXQ path are allowed.
 * This module is host-test-only and is not linked into build/slowdns.
 *
 * Returns 0 on success, -1 on invalid input, overlong QNAME, or insufficient
 * capacity. output_len is updated only on success.
 */
/*
 * Build the Android/native AUTO chooser query.
 *
 * random_bytes is exactly 17 CSPRNG bytes. Its first two bytes are the DNS
 * transaction ID; all 17 bytes are encoded with padded, lowercase RFC 4648
 * Base32 as one 32-octet leftmost QNAME label. Unlike normal XQ data queries,
 * AUTO does not prepend the "0" carrier label. The empty OPT advertises 1232.
 *
 * expected_qname_wire receives the complete probe QNAME so the chooser can
 * validate an exact echoed question and answer owner.
 */
int sd_xq_dns_auto_query_build(const uint8_t random_bytes[17], uint16_t qtype,
                               const uint8_t *domain_suffix_wire,
                               size_t domain_suffix_wire_len,
                               uint8_t *query_output,
                               size_t query_capacity, size_t *query_len,
                               uint8_t *expected_qname_wire,
                               size_t expected_qname_capacity,
                               size_t *expected_qname_len);

int sd_xq_dns_query_build(uint16_t transaction_id, uint16_t qtype,
                          const char *base32_payload, size_t payload_len,
                          const uint8_t *domain_suffix_wire,
                          size_t domain_suffix_wire_len,
                          uint8_t *output, size_t output_capacity,
                          size_t *output_len);

#endif /* SLOWDNS_XQ_DNS_QUERY_H */
