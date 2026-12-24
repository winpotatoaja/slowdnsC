#ifndef SLOWDNS_XQ_CARRIER_H
#define SLOWDNS_XQ_CARRIER_H

#include <stddef.h>
#include <stdint.h>

#define SD_XQ_CARRIER_CLIENT_ID_LEN 8u
#define SD_XQ_CARRIER_SEED_LEN 1u

/*
 * Apply the Engine B XQ SplitMix64 XOR mask in place.
 * The 8-bit seed is widened to uint64_t; one SplitMix64 word is consumed
 * for each 8-byte block, including a final partial block.
 * A null data pointer is accepted only when data_len is zero.
 */
int sd_xq_carrier_mask(uint8_t seed, uint8_t *data, size_t data_len);

/*
 * Encode one XQ packet into the Engine B DNS-carrier Base32 payload:
 *
 *   client_id[8] || (uint8_t)dns_transaction_id || Mask(seed, packet)
 *
 * The client ID and seed byte are not masked. The DNS transaction ID's
 * low byte is the mask seed. The complete byte string is encoded using
 * RFC 4648 Base32 without '=' padding (uppercase alphabet).
 *
 * output is a NUL-terminated string; output_len excludes the terminator.
 * packet may be null only when packet_len is zero.
 */
int sd_xq_carrier_encode(const uint8_t client_id[SD_XQ_CARRIER_CLIENT_ID_LEN],
                         uint16_t dns_transaction_id,
                         const uint8_t *packet, size_t packet_len,
                         char *output, size_t output_capacity,
                         size_t *output_len);

#endif /* SLOWDNS_XQ_CARRIER_H */
