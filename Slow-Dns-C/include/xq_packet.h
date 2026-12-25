#ifndef SLOWDNS_XQ_PACKET_H
#define SLOWDNS_XQ_PACKET_H

#include <stddef.h>
#include <stdint.h>

/* Engine B XQ packet flags recovered from the Engine B native client. */
#define SD_XQ_FLAG_DATA       0x01u
#define SD_XQ_FLAG_SACK       0x02u
#define SD_XQ_FLAG_REJECT     0x04u
#define SD_XQ_FLAG_STATE      0x08u
#define SD_XQ_FLAG_COUNTER    0x10u
#define SD_XQ_FLAG_RESERVED   0xe0u
#define SD_XQ_FLAG_KNOWN      0x1fu

/*
 * Parsed XQ packet view. The SACK bitmap and DATA body point into the input
 * packet passed to sd_xq_packet_parse(); they remain valid only as long as
 * that input buffer remains valid and unchanged.
 *
 * Wire order:
 *   flags:u8
 *   [counter:u16]                 if COUNTER
 *   cumulative_ack:u16            always present
 *   [sack_len:u8, sack_base:u16,
 *    sack_bitmap:sack_len bytes]  if SACK
 *   [data_sequence:u16, data...]  if DATA
 *
 * ACK/sequence/counter numbers are decoded as unsigned big-endian 16-bit
 * values. The inspected Engine B client increments its outbound COUNTER on
 * each packet construction but does not consume incoming COUNTER values for
 * replay rejection or deduplication. That does not establish server policy.
 * SACK bitmap semantics are documented separately from this wire codec.
 */
typedef struct sd_xq_packet {
    uint8_t flags;
    uint16_t counter;
    uint16_t cumulative_ack;
    uint16_t sack_base;
    const uint8_t *sack_bitmap;
    size_t sack_len;
    uint16_t data_sequence;
    const uint8_t *data;
    size_t data_len;
} sd_xq_packet;

/*
 * Decode one complete XQ packet. Returns 0 on success, -1 for malformed
 * input, unsupported reserved flags, or invalid arguments.
 */
int sd_xq_packet_parse(const uint8_t *wire, size_t wire_len,
                       sd_xq_packet *packet);

/*
 * Encode one complete XQ packet using the flags as the source of optional
 * fields. Returns 0 on success, -1 for invalid arguments/flags or an output
 * buffer that is too small. The output is deterministic and has no padding.
 */
int sd_xq_packet_build(const sd_xq_packet *packet,
                       uint8_t *wire, size_t wire_capacity,
                       size_t *wire_len);

#endif /* SLOWDNS_XQ_PACKET_H */
