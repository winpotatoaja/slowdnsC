#ifndef SLOWDNS_XQ_RECEIVER_H
#define SLOWDNS_XQ_RECEIVER_H

#include <stddef.h>
#include <stdint.h>

#define SD_XQ_RX_INITIAL_WINDOW 16u
#define SD_XQ_RX_MAX_WINDOW 32768u

typedef enum sd_xq_rx_result {
    SD_XQ_RX_ACCEPTED_IN_ORDER = 0,
    SD_XQ_RX_BUFFERED_OUT_OF_ORDER = 1,
    SD_XQ_RX_DROPPED_OLD_OR_DUPLICATE = 2,
    SD_XQ_RX_DROPPED_OUT_OF_WINDOW = 3,
    SD_XQ_RX_DROPPED_BUFFER_LIMIT = 4
} sd_xq_rx_result;

typedef struct sd_xq_rx_slot {
    uint16_t sequence;
    uint8_t *data;
    size_t length;
    int occupied;
} sd_xq_rx_slot;

typedef struct sd_xq_receiver {
    uint16_t next_expected;
    uint16_t highest_seen;
    uint16_t sack_cursor;
    size_t window_size;
    size_t window_mask;
    sd_xq_rx_slot *slots;
    uint8_t *sack_bits;
    size_t sack_bits_len;
    size_t out_of_order_count;
    size_t out_of_order_bytes;
    size_t max_out_of_order_bytes;
    uint8_t *stream_data;
    size_t stream_capacity;
    size_t stream_head;
    size_t stream_length;
    int have_highest_seen;
    uint64_t dropped_old_or_duplicate;
    uint64_t dropped_out_of_window;
    uint64_t dropped_buffer_limit;
} sd_xq_receiver;

/* Caller serializes access; this module does not add internal locking. */
int sd_xq_receiver_init(sd_xq_receiver *receiver, uint16_t initial_sequence,
                        size_t max_out_of_order_bytes);
void sd_xq_receiver_destroy(sd_xq_receiver *receiver);

sd_xq_rx_result sd_xq_receiver_on_chunk(sd_xq_receiver *receiver,
                                        uint16_t sequence,
                                        const uint8_t *data, size_t data_len);
size_t sd_xq_receiver_read(sd_xq_receiver *receiver,
                           uint8_t *output, size_t output_capacity);

/*
 * Return 1 when a SACK page is produced, 0 when none is pending, and -1 on
 * invalid arguments or insufficient output capacity. max_bitmap_bytes is
 * capped at 255. Bit zero refers to sack_base; bits are LSB-first.
 */
int sd_xq_receiver_append_sack(sd_xq_receiver *receiver,
                               size_t max_bitmap_bytes,
                               uint16_t *sack_base,
                               uint8_t *bitmap,
                               size_t bitmap_capacity,
                               size_t *bitmap_length);

#endif
