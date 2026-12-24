#ifndef SLOWDNS_XQ_DNS_RESPONSE_H
#define SLOWDNS_XQ_DNS_RESPONSE_H

#include <stddef.h>
#include <stdint.h>

/*
 * Decode an Engine B XQ DNS answer into the original carrier payload.
 *
 * expected_question_suffix_wire is an uncompressed DNS wire name (including
 * the terminal root octet) that must match the suffix of the single question
 * name. For normal XQ traffic this suffix includes the Engine B "0" label
 * followed by the configured profile domain. The exact-name variant below is
 * used by AUTO discovery and requires the entire randomized QNAME to match.
 *
 * The caller is responsible for correlating the DNS transaction ID with its
 * pending request, as the native client does outside DecodeTunnelResponse.
 *
 * Supported native response layouts:
 *   TXT / NULL / CERT / SSHFP / TLSA / OPENPGPKEY: one matching answer;
 *   NS / CNAME / MX / SRV: one Base32 name RDATA ending dnstt.invalid;
 *   SVCB / HTTPS: private SvcParam key 65280 with raw payload;
 *   A / AAAA: indexed fragments with a 2-byte total-length prefix.
 *
 * Returns 0 on success and -1 on malformed or unsupported responses.
 * output_len is changed only on success. This module is host-test-only.
 */
/*
 * Exact-name variant used only by the native AUTO record-type chooser.
 * The complete uncompressed QNAME is checked against both the question and,
 * through the answer decoder, the selected RR owner.
 */
int sd_xq_dns_response_decode_exact(const uint8_t *wire, size_t wire_len,
                                    const uint8_t *expected_qname_wire,
                                    size_t expected_qname_wire_len,
                                    uint16_t qtype,
                                    uint8_t *output, size_t output_capacity,
                                    size_t *output_len);

int sd_xq_dns_response_decode(const uint8_t *wire, size_t wire_len,
                              const uint8_t *expected_question_suffix_wire,
                              size_t expected_question_suffix_wire_len,
                              uint16_t qtype,
                              uint8_t *output, size_t output_capacity,
                              size_t *output_len);

#endif /* SLOWDNS_XQ_DNS_RESPONSE_H */
