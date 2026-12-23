#ifndef AUTOSC_DNS_H
#define AUTOSC_DNS_H

#include <stddef.h>
#include <stdint.h>

#define AUTOSC_DNS_DEFAULT_EDNS_SIZE 1232u
#define AUTOSC_DNS_MAX_ANSWERS 256u
#define AUTOSC_DNS_CLIENT_ID_LEN 8u
#define AUTOSC_DNS_MAX_PACKET_LEN 223u

/* Build one ordinary DNSTT-style upstream DNS query using an AutoSC RR type.
 * The caller supplies the random padding and DNS transaction ID so this codec
 * remains deterministic and testable. For data packets, padding_len must be 3;
 * for an empty poll, padding_len must be 8. The query QNAME always uses
 * unpadded lowercase RFC 4648 Base32, independently of its QTYPE.
 */
int autosc_dns_build_query(const uint8_t client_id[AUTOSC_DNS_CLIENT_ID_LEN],
                           const uint8_t *packet, size_t packet_len,
                           const uint8_t *padding, size_t padding_len,
                           const char *domain, uint16_t qtype,
                           uint16_t dns_id, uint16_t edns_udp_size,
                           uint8_t *wire, size_t wire_capacity,
                           size_t *wire_len);

/* Decode a complete DNS response. Validates QR/opcode/rcode/TC, one IN
 * question, the selected QTYPE, tunnel-zone suffix, all answer owner names,
 * answer type/class, and bounded OPT additional data before invoking the
 * response-RDATA codec. The DNS ID is intentionally not correlated: DNSTT
 * treats DNS messages as carriers and uses the embedded ClientID/session data.
 */
int autosc_dns_decode_response(const uint8_t *wire, size_t wire_len,
                               const char *domain, uint16_t qtype,
                               uint8_t **payload, size_t *payload_len);

#endif
