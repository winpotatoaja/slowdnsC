#include "xq_sender.h"

#include <assert.h>
#include <stdio.h>

static void test_cumulative_ack_retires_to_exclusive_boundary(void) {
    sd_xq_sender tx;

    assert(sd_xq_sender_init(&tx, 100u, 16u) == 0);
    assert(sd_xq_sender_mark_sent(&tx, 100u, 10u) == 0);
    assert(sd_xq_sender_mark_sent(&tx, 101u, 20u) == 0);
    assert(sd_xq_sender_mark_sent(&tx, 102u, 30u) == 0);
    assert(tx.base == 100u && tx.next_sequence == 103u);
    assert(tx.outstanding_count == 3u && tx.in_flight_count == 3u);
    assert(tx.outstanding_bytes == 60u && tx.in_flight_bytes == 60u);

    assert(sd_xq_sender_on_ack(&tx, 102u, 103u, NULL, 0u) == 0);
    assert(tx.base == 102u);
    assert(tx.outstanding_count == 1u && tx.in_flight_count == 1u);
    assert(tx.outstanding_bytes == 30u && tx.in_flight_bytes == 30u);
    assert(tx.cumulatively_acked == 2u);
    sd_xq_sender_destroy(&tx);
}

static void test_stale_and_out_of_window_ack(void) {
    sd_xq_sender tx;

    assert(sd_xq_sender_init(&tx, 50u, 16u) == 0);
    assert(sd_xq_sender_mark_sent(&tx, 50u, 1u) == 0);
    assert(sd_xq_sender_mark_sent(&tx, 51u, 1u) == 0);
    assert(sd_xq_sender_on_ack(&tx, 51u, 0u, NULL, 0u) == 0);
    assert(tx.base == 51u && tx.outstanding_count == 1u);

    assert(sd_xq_sender_on_ack(&tx, 50u, 0u, NULL, 0u) == 0);
    assert(tx.base == 51u && tx.stale_acks == 1u);

    assert(sd_xq_sender_on_ack(&tx, 53u, 0u, NULL, 0u) != 0);
    assert(tx.base == 51u && tx.outstanding_count == 1u);
    assert(tx.out_of_window_acks == 1u);
    sd_xq_sender_destroy(&tx);
}

static void test_sack_marks_received_and_missing_slots(void) {
    sd_xq_sender tx;
    static const uint8_t bitmap[] = {0x05}; /* seq 201 and 203 are present. */
    uint16_t candidate = 0u;

    assert(sd_xq_sender_init(&tx, 200u, 16u) == 0);
    assert(sd_xq_sender_mark_sent(&tx, 200u, 10u) == 0);
    assert(sd_xq_sender_mark_sent(&tx, 201u, 20u) == 0);
    assert(sd_xq_sender_mark_sent(&tx, 202u, 30u) == 0);
    assert(sd_xq_sender_mark_sent(&tx, 203u, 40u) == 0);
    assert(sd_xq_sender_mark_sent(&tx, 204u, 50u) == 0);

    assert(sd_xq_sender_on_ack(&tx, 200u, 201u, bitmap, sizeof(bitmap)) == 0);
    assert(tx.base == 200u);
    assert(tx.outstanding_count == 5u);
    assert(tx.in_flight_count == 3u);
    assert(tx.in_flight_bytes == 10u + 30u + 50u);
    assert(tx.selectively_acked == 2u);
    assert(tx.loss_candidates == 2u);

    assert(sd_xq_sender_first_loss_candidate(&tx, &candidate) == 1);
    assert(candidate == 202u);

    /* Repeated reports are idempotent; SACKed slots are never loss candidates. */
    assert(sd_xq_sender_on_ack(&tx, 200u, 201u, bitmap, sizeof(bitmap)) == 0);
    assert(tx.selectively_acked == 2u && tx.loss_candidates == 2u);
    sd_xq_sender_destroy(&tx);
}

static void test_sack_ignores_bits_below_cumulative_boundary(void) {
    sd_xq_sender tx;
    static const uint8_t bitmap[] = {0xff};

    assert(sd_xq_sender_init(&tx, 100u, 16u) == 0);
    assert(sd_xq_sender_mark_sent(&tx, 100u, 1u) == 0);
    assert(sd_xq_sender_mark_sent(&tx, 101u, 1u) == 0);
    assert(sd_xq_sender_mark_sent(&tx, 102u, 1u) == 0);
    assert(sd_xq_sender_on_ack(&tx, 102u, 101u, bitmap, sizeof(bitmap)) == 0);
    assert(tx.base == 102u);
    assert(tx.outstanding_count == 1u);
    assert(tx.in_flight_count == 1u);
    assert(tx.selectively_acked == 0u);
    assert(tx.loss_candidates == 0u);
    sd_xq_sender_destroy(&tx);
}

static void test_sack_and_cumulative_ack_wrap(void) {
    sd_xq_sender tx;
    static const uint8_t bitmap[] = {0x05};
    uint16_t candidate = 0u;

    assert(sd_xq_sender_init(&tx, 65534u, 16u) == 0);
    assert(sd_xq_sender_mark_sent(&tx, 65534u, 1u) == 0);
    assert(sd_xq_sender_mark_sent(&tx, 65535u, 2u) == 0);
    assert(sd_xq_sender_mark_sent(&tx, 0u, 3u) == 0);
    assert(sd_xq_sender_mark_sent(&tx, 1u, 4u) == 0);
    assert(sd_xq_sender_mark_sent(&tx, 2u, 5u) == 0);

    assert(sd_xq_sender_on_ack(&tx, 65534u, 65535u, bitmap, sizeof(bitmap)) == 0);
    assert(tx.base == 65534u);
    assert(tx.in_flight_count == 3u);
    assert(sd_xq_sender_first_loss_candidate(&tx, &candidate) == 1);
    assert(candidate == 0u);

    assert(sd_xq_sender_on_ack(&tx, 0u, 1u, NULL, 0u) == 0);
    assert(tx.base == 0u);
    assert(tx.outstanding_count == 3u);
    assert(tx.in_flight_count == 2u);
    sd_xq_sender_destroy(&tx);
}

static void test_window_capacity_and_input_validation(void) {
    sd_xq_sender tx;
    size_t i;

    assert(sd_xq_sender_init(&tx, 10u, 16u) == 0);
    for (i = 0; i < 16u; ++i)
        assert(sd_xq_sender_mark_sent(&tx, (uint16_t)(10u + i), 1u) == 0);
    assert(sd_xq_sender_mark_sent(&tx, 26u, 1u) != 0);
    assert(sd_xq_sender_on_ack(&tx, 26u, 0u, NULL, 256u) != 0);
    assert(sd_xq_sender_init(&tx, 0u, 15u) != 0);
    sd_xq_sender_destroy(&tx);
}

int main(void) {
    test_cumulative_ack_retires_to_exclusive_boundary();
    test_stale_and_out_of_window_ack();
    test_sack_marks_received_and_missing_slots();
    test_sack_ignores_bits_below_cumulative_boundary();
    test_sack_and_cumulative_ack_wrap();
    test_window_capacity_and_input_validation();
    puts("Engine B XQ sender ACK/SACK tests: PASS");
    return 0;
}
