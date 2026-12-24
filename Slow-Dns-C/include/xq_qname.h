#ifndef SLOWDNS_XQ_QNAME_H
#define SLOWDNS_XQ_QNAME_H

#include <stddef.h>
#include <stdint.h>

/*
 * Convert an already Base32-encoded Engine B carrier payload into DNS wire
 * QNAME form: payload split into labels of at most 63 octets, followed by
 * suffix_wire. suffix_wire must be an uncompressed DNS name in wire format,
 * including its terminal root-label zero.
 *
 * The complete QNAME is limited to 255 wire octets, including the root.
 * The output does not include the QTYPE/QCLASS or DNS header.
 *
 * Returns 0 on success; -1 for invalid names/arguments, overlong names,
 * or insufficient output capacity. output_len is set only on success.
 */
int sd_xq_qname_build(const char *base32_payload, size_t payload_len,
                      const uint8_t *suffix_wire, size_t suffix_wire_len,
                      uint8_t *output, size_t output_capacity,
                      size_t *output_len);

#endif /* SLOWDNS_XQ_QNAME_H */
