#include "xq_receiver.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static void test_reorder_and_drain(void) {
    sd_xq_receiver rx;
    uint8_t output[16];
    size_t n;

    assert(sd_xq_receiver_init(&rx, 100u, 4096u) == 0);
    assert(sd_xq_receiver_on_chunk(&rx, 102u, (const uint8_t *)"C", 1u) ==
           SD_XQ_RX_BUFFERED_OUT_OF_ORDER);
    assert(sd_xq_receiver_on_chunk(&rx, 101u, (const uint8_t *)"B", 1u) ==
           SD_XQ_RX_BUFFERED_OUT_OF_ORDER);
    assert(sd_xq_receiver_read(&rx, output, sizeof(output)) == 0u);
    assert(sd_xq_receiver_on_chunk(&rx, 100u, (const uint8_t *)"A", 1u) ==
           SD_XQ_RX_ACCEPTED_IN_ORDER);
    n = sd_xq_receiver_read(&rx, output, sizeof(output));
    assert(n == 3u);
    assert(memcmp(output, "ABC", 3u) == 0);
    assert(rx.next_expected == 103u);
    assert(rx.out_of_order_count == 0u);
    sd_xq_receiver_destroy(&rx);
}

static void test_old_and_duplicate_chunks(void) {
    sd_xq_receiver rx;

    assert(sd_xq_receiver_init(&rx, 7u, 4096u) == 0);
    assert(sd_xq_receiver_on_chunk(&rx, 7u, (const uint8_t *)"a", 1u) ==
           SD_XQ_RX_ACCEPTED_IN_ORDER);
    assert(sd_xq_receiver_on_chunk(&rx, 7u, (const uint8_t *)"a", 1u) ==
           SD_XQ_RX_DROPPED_OLD_OR_DUPLICATE);
    assert(sd_xq_receiver_on_chunk(&rx, 9u, (const uint8_t *)"c", 1u) ==
           SD_XQ_RX_BUFFERED_OUT_OF_ORDER);
    assert(sd_xq_receiver_on_chunk(&rx, 9u, (const uint8_t *)"x", 1u) ==
           SD_XQ_RX_DROPPED_OLD_OR_DUPLICATE);
    assert(rx.dropped_old_or_duplicate == 2u);
    sd_xq_receiver_destroy(&rx);
}

static void test_sack_lsb_first_and_base(void) {
    sd_xq_receiver rx;
    uint16_t base = 0u;
    uint8_t bitmap[8];
    size_t bitmap_len = 0u;

    assert(sd_xq_receiver_init(&rx, 100u, 4096u) == 0);
    assert(sd_xq_receiver_on_chunk(&rx, 102u, (const uint8_t *)"c", 1u) ==
           SD_XQ_RX_BUFFERED_OUT_OF_ORDER);
    assert(sd_xq_receiver_on_chunk(&rx, 104u, (const uint8_t *)"e", 1u) ==
           SD_XQ_RX_BUFFERED_OUT_OF_ORDER);
    assert(sd_xq_receiver_append_sack(&rx, 8u, &base, bitmap,
                                      sizeof(bitmap), &bitmap_len) == 1);
    assert(base == 101u);
    assert(bitmap_len == 1u);
    assert(bitmap[0] == 0x0au);
    sd_xq_receiver_destroy(&rx);
}

static void test_sack_pages_large_gap(void) {
    sd_xq_receiver rx;
    uint16_t base;
    uint8_t bitmap[1];
    size_t bitmap_len;

    assert(sd_xq_receiver_init(&rx, 10u, 4096u) == 0);
    assert(sd_xq_receiver_on_chunk(&rx, 30u, (const uint8_t *)"z", 1u) ==
           SD_XQ_RX_BUFFERED_OUT_OF_ORDER);

    assert(sd_xq_receiver_append_sack(&rx, 1u, &base, bitmap,
                                      sizeof(bitmap), &bitmap_len) == 1);
    assert(base == 11u && bitmap_len == 1u && bitmap[0] == 0x00u);
    assert(sd_xq_receiver_append_sack(&rx, 1u, &base, bitmap,
                                      sizeof(bitmap), &bitmap_len) == 1);
    assert(base == 19u && bitmap_len == 1u && bitmap[0] == 0x00u);
    assert(sd_xq_receiver_append_sack(&rx, 1u, &base, bitmap,
                                      sizeof(bitmap), &bitmap_len) == 1);
    assert(base == 27u && bitmap_len == 1u && bitmap[0] == 0x08u);
    sd_xq_receiver_destroy(&rx);
}

static void test_sack_cursor_at_highest_plus_one_resets(void) {
    sd_xq_receiver rx;
    uint16_t base = 0u;
    uint8_t bitmap[1];
    size_t bitmap_len = 0u;

    assert(sd_xq_receiver_init(&rx, 10u, 4096u) == 0);
    assert(sd_xq_receiver_on_chunk(&rx, 18u, (const uint8_t *)"x", 1u) ==
           SD_XQ_RX_BUFFERED_OUT_OF_ORDER);

    assert(sd_xq_receiver_append_sack(&rx, 1u, &base, bitmap,
                                      sizeof(bitmap), &bitmap_len) == 1);
    assert(base == 11u && bitmap_len == 1u && bitmap[0] == 0x80u);
    assert(rx.sack_cursor == 19u);

    /* Native logic resets when cursor is exactly highest_seen + 1. */
    assert(sd_xq_receiver_append_sack(&rx, 1u, &base, bitmap,
                                      sizeof(bitmap), &bitmap_len) == 1);
    assert(base == 11u && bitmap_len == 1u && bitmap[0] == 0x80u);
    sd_xq_receiver_destroy(&rx);
}

static void test_sequence_wrap(void) {
    sd_xq_receiver rx;
    uint16_t base;
    uint8_t bitmap[4];
    size_t bitmap_len;
    uint8_t output[8];

    assert(sd_xq_receiver_init(&rx, 65534u, 4096u) == 0);
    assert(sd_xq_receiver_on_chunk(&rx, 0u, (const uint8_t *)"c", 1u) ==
           SD_XQ_RX_BUFFERED_OUT_OF_ORDER);
    assert(sd_xq_receiver_on_chunk(&rx, 65535u, (const uint8_t *)"b", 1u) ==
           SD_XQ_RX_BUFFERED_OUT_OF_ORDER);
    assert(sd_xq_receiver_append_sack(&rx, 4u, &base, bitmap,
                                      sizeof(bitmap), &bitmap_len) == 1);
    assert(base == 65535u);
    assert(bitmap_len == 1u && bitmap[0] == 0x03u);
    assert(sd_xq_receiver_on_chunk(&rx, 65534u, (const uint8_t *)"a", 1u) ==
           SD_XQ_RX_ACCEPTED_IN_ORDER);
    assert(sd_xq_receiver_read(&rx, output, sizeof(output)) == 3u);
    assert(memcmp(output, "abc", 3u) == 0);
    assert(rx.next_expected == 1u);
    sd_xq_receiver_destroy(&rx);
}

static void test_growth_and_buffer_limit(void) {
    sd_xq_receiver rx;

    assert(sd_xq_receiver_init(&rx, 1000u, 2u) == 0);
    assert(rx.window_size == 16u);
    assert(sd_xq_receiver_on_chunk(&rx, 1040u, (const uint8_t *)"x", 1u) ==
           SD_XQ_RX_BUFFERED_OUT_OF_ORDER);
    assert(rx.window_size >= 41u);
    assert(sd_xq_receiver_on_chunk(&rx, 1041u, (const uint8_t *)"yz", 2u) ==
           SD_XQ_RX_DROPPED_BUFFER_LIMIT);
    assert(rx.dropped_buffer_limit == 1u);
    sd_xq_receiver_destroy(&rx);
}

int main(void) {
    test_reorder_and_drain();
    test_old_and_duplicate_chunks();
    test_sack_lsb_first_and_base();
    test_sack_pages_large_gap();
    test_sack_cursor_at_highest_plus_one_resets();
    test_sequence_wrap();
    test_growth_and_buffer_limit();
    puts("Engine B XQ receiver reliability tests: PASS");
    return 0;
}
