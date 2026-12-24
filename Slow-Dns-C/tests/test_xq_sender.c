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
    /* Native OnAck queues the ACK-edge gap (200) before the bitmap holes. */
    assert(tx.loss_candidates == 3u);

    assert(sd_xq_sender_first_loss_candidate(&tx, &candidate) == 1);
    assert(candidate == 200u);

    /* Repeated reports are idempotent; SACKed slots are never loss candidates. */
    assert(sd_xq_sender_on_ack(&tx, 200u, 201u, bitmap, sizeof(bitmap)) == 0);
    assert(tx.selectively_acked == 2u && tx.loss_candidates == 3u);
    sd_xq_sender_destroy(&tx);
}

static void test_sack_page_below_boundary_keeps_ack_edge_candidate(void) {
    sd_xq_sender tx;
    static const uint8_t bitmap[] = {0xff};
    uint16_t candidate = 0u;

    assert(sd_xq_sender_init(&tx, 100u, 16u) == 0);
    assert(sd_xq_sender_mark_sent(&tx, 100u, 1u) == 0);
    assert(sd_xq_sender_mark_sent(&tx, 101u, 1u) == 0);
    assert(sd_xq_sender_mark_sent(&tx, 102u, 1u) == 0);
    assert(sd_xq_sender_on_ack(&tx, 102u, 101u, bitmap, sizeof(bitmap)) == 0);
    assert(tx.base == 102u);
    assert(tx.outstanding_count == 1u);
    assert(tx.in_flight_count == 1u);
    assert(tx.selectively_acked == 0u);
    /* A non-empty SACK still identifies cumulative_ack=102 as the edge gap;
       only the bitmap page below that boundary is ignored. */
    assert(tx.loss_candidates == 1u);
    assert(sd_xq_sender_first_loss_candidate(&tx, &candidate) == 1);
    assert(candidate == 102u);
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
    /* The implicit gap at the cumulative-ACK edge precedes bitmap holes. */
    assert(sd_xq_sender_first_loss_candidate(&tx, &candidate) == 1);
    assert(candidate == 65534u);

    assert(sd_xq_sender_on_ack(&tx, 0u, 1u, NULL, 0u) == 0);
    assert(tx.base == 0u);
    assert(tx.outstanding_count == 3u);
    assert(tx.in_flight_count == 2u);
    /* Retiring 65534/65535 discards that stale FIFO entry; seq0 remains. */
    assert(sd_xq_sender_first_loss_candidate(&tx, &candidate) == 1);
    assert(candidate == 0u);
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

static void test_rtt_estimator_and_native_rto(void) {
    sd_xq_sender tx;

    assert(sd_xq_sender_init(&tx, 0u, 16u) == 0);
    assert(tx.rtt_initialized == 0);
    assert(tx.retransmission_rto_min_ns == SD_XQ_DEFAULT_RTO_MIN_NS);
    assert(tx.retransmission_rto_max_ns == SD_XQ_DEFAULT_RTO_MAX_NS);
    assert(tx.retransmission_rto_default_ns == SD_XQ_DEFAULT_RTO_INITIAL_NS);
    assert(sd_xq_sender_rto_ns(&tx) == 1000000000u);
    assert(sd_xq_sender_tail_probe_rto_ns(&tx) == 0u);
    assert(sd_xq_sender_tick_interval_ns(&tx) == 3000000000u);

    assert(sd_xq_sender_rtt_sample(&tx, 100000000u) == 0);
    assert(tx.rtt_initialized == 1);
    assert(tx.srtt_ns == 100000000u);
    assert(tx.rttvar_ns == 50000000u);
    assert(sd_xq_sender_rto_ns(&tx) == 300000000u);
    assert(sd_xq_sender_tail_probe_rto_ns(&tx) == 200000000u);
    assert(sd_xq_sender_tick_interval_ns(&tx) == 500000000u);

    /* Native alpha=1/8, beta=1/4 update with a 200 ms sample. */
    assert(sd_xq_sender_rtt_sample(&tx, 200000000u) == 0);
    assert(tx.srtt_ns == 112500000u);
    assert(tx.rttvar_ns == 62500000u);
    assert(sd_xq_sender_rto_ns(&tx) == 362500000u);
    assert(sd_xq_sender_tail_probe_rto_ns(&tx) == 237500000u);
    assert(sd_xq_sender_tick_interval_ns(&tx) == 500000000u);

    sd_xq_sender_destroy(&tx);
}

static void test_rtt_minimum_and_tick_clamps(void) {
    sd_xq_sender tx;

    assert(sd_xq_sender_init(&tx, 0u, 16u) == 0);
    assert(sd_xq_sender_rtt_sample(&tx, 0u) == 0);
    assert(tx.srtt_ns == 1000000u);
    assert(tx.rttvar_ns == 500000u);
    /* Raw SRTT + 4*RTTVAR is 3 ms; native min-RTO clamps to 300 ms. */
    assert(sd_xq_sender_rto_ns(&tx) == 300000000u);
    assert(sd_xq_sender_tail_probe_rto_ns(&tx) == 2000000u);
    assert(sd_xq_sender_tick_interval_ns(&tx) == 500000000u);

    assert(sd_xq_sender_rtt_sample(&tx, 1000000000u) == 0);
    assert(sd_xq_sender_tick_interval_ns(&tx) == 500000000u);
    sd_xq_sender_destroy(&tx);

    /* A first 1 s sample initializes SRTT to 1 s, so 3*SRTT hits the cap. */
    assert(sd_xq_sender_init(&tx, 0u, 16u) == 0);
    assert(sd_xq_sender_rtt_sample(&tx, 1000000000u) == 0);
    assert(tx.srtt_ns == 1000000000u);
    assert(sd_xq_sender_tick_interval_ns(&tx) == 3000000000u);
    sd_xq_sender_destroy(&tx);
}

static void test_rtt_arithmetic_saturates(void) {
    sd_xq_sender tx;

    assert(sd_xq_sender_init(&tx, 0u, 16u) == 0);
    assert(sd_xq_sender_rtt_sample(&tx, UINT64_MAX) == 0);
    assert(tx.srtt_ns == UINT64_MAX);
    /* Arithmetic saturates, then the native maximum RTO clamps at 3 s. */
    assert(sd_xq_sender_rto_ns(&tx) == SD_XQ_DEFAULT_RTO_MAX_NS);
    assert(sd_xq_sender_tail_probe_rto_ns(&tx) == UINT64_MAX);
    assert(sd_xq_sender_tick_interval_ns(&tx) == 3000000000u);

    assert(sd_xq_sender_rtt_sample(&tx, 1u) == 0);
    assert(tx.srtt_ns <= UINT64_MAX);
    assert(tx.rttvar_ns <= UINT64_MAX);
    sd_xq_sender_destroy(&tx);
}


static void test_timestamped_retransmission_deadline_and_payload_limit(void) {
    sd_xq_sender tx;
    uint16_t sequence = 0u;

    assert(sd_xq_sender_init(&tx, 100u, 16u) == 0);
    assert(sd_xq_sender_rtt_sample(&tx, 100000000u) == 0); /* retransmit RTO = 300 ms */
    assert(sd_xq_sender_mark_sent_at(&tx, 100u, 20u, 1000000000u) == 0);
    assert(sd_xq_sender_mark_sent_at(&tx, 101u, 30u, 1050000000u) == 0);
    assert(sd_xq_sender_mark_sent_at(&tx, 102u, 40u, 1200000000u) == 0);

    /* Losses queue, but cannot retransmit until an acknowledged slot seeds
       the native (lastSentAt, sequence) delivery watermark. */
    assert(sd_xq_sender_on_ack(&tx, 99u, 100u,
                               (const uint8_t[]){0x00}, 1u) == 0);
    assert(tx.loss_candidates == 3u);
    assert(tx.delivery_anchor_initialized == 0);
    assert(sd_xq_sender_next_retransmission(
               &tx, 1400000000u, 100u, &sequence) == 0);

    /* ACK only seq102. It establishes an anchor newer than the two losses. */
    assert(sd_xq_sender_on_ack(&tx, 99u, 100u,
                               (const uint8_t[]){0x04}, 1u) == 0);
    assert(tx.delivery_anchor_initialized == 1);
    assert(tx.delivery_anchor_at_ns == 1200000000u);
    assert(tx.delivery_anchor_sequence == 102u);

    assert(sd_xq_sender_next_retransmission(
               &tx, 1299999999u, 100u, &sequence) == 0);
    assert(sd_xq_sender_next_retransmission(
               &tx, 1300000000u, 100u, &sequence) == 1);
    assert(sequence == 100u);

    assert(sd_xq_sender_mark_retransmitted_at(&tx, 100u, 1300000000u) == 0);
    assert(tx.retransmissions == 1u);
    assert(tx.slots[100u & tx.window_mask].transmission_count == 2u);
    assert((tx.slots[100u & tx.window_mask].flags &
            SD_XQ_TX_FLAG_LOSS_CANDIDATE) == 0u);

    /* Seq101 is next in FIFO and now old enough; caller payload cap applies. */
    assert(sd_xq_sender_next_retransmission(
               &tx, 1350000000u, 29u, &sequence) == 0);
    assert(sd_xq_sender_next_retransmission(
               &tx, 1350000000u, 30u, &sequence) == 1);
    assert(sequence == 101u);

    /* ACK seq101; it must not move the watermark backward from seq102. */
    assert(sd_xq_sender_on_ack(&tx, 99u, 100u,
                               (const uint8_t[]){0x06}, 1u) == 0);
    assert(tx.delivery_anchor_at_ns == 1200000000u);
    assert(tx.delivery_anchor_sequence == 102u);
    assert(sd_xq_sender_mark_retransmitted_at(&tx, 101u, 1400000000u) != 0);
    sd_xq_sender_destroy(&tx);
}

static void test_rtt_sample_is_gated_by_transmission_count(void) {
    sd_xq_sender tx;
    uint64_t original_srtt;

    assert(sd_xq_sender_init(&tx, 300u, 16u) == 0);
    assert(sd_xq_sender_mark_sent_at(&tx, 300u, 8u, 1000000000u) == 0);
    assert(sd_xq_sender_rtt_sample_for_ack(&tx, 300u, 1100000000u) == 1);
    assert(tx.srtt_ns == 100000000u);
    original_srtt = tx.srtt_ns;

    assert(sd_xq_sender_mark_sent_at(&tx, 301u, 8u, 1200000000u) == 0);
    assert(sd_xq_sender_mark_retransmitted_at(
               &tx, 301u, 1250000000u) == 0);
    assert(sd_xq_sender_rtt_sample_for_ack(&tx, 301u, 1300000000u) == 0);
    assert(tx.srtt_ns == original_srtt);
    sd_xq_sender_destroy(&tx);
}

static void test_tail_probe_idle_gate_and_latest_slot(void) {
    sd_xq_sender tx;
    uint16_t sequence = 0u;

    assert(sd_xq_sender_init(&tx, 500u, 16u) == 0);
    assert(sd_xq_sender_tail_probe_candidate(
               &tx, 2000000000u, 1, 64u, &sequence) == 0);
    assert(sd_xq_sender_rtt_sample(&tx, 100000000u) == 0); /* tail RTO = 200 ms */
    assert(sd_xq_sender_mark_sent_at(&tx, 500u, 10u, 1000000000u) == 0);
    assert(sd_xq_sender_mark_sent_at(&tx, 501u, 10u, 1050000000u) == 0);

    assert(sd_xq_sender_tail_probe_candidate(
               &tx, 1249999999u, 1, 64u, &sequence) == 0);
    assert(sd_xq_sender_tail_probe_candidate(
               &tx, 1250000000u, 1, 9u, &sequence) == 0);
    assert(sd_xq_sender_tail_probe_candidate(
               &tx, 1250000000u, 1, 10u, &sequence) == 1);
    assert(sequence == 501u);

    assert(sd_xq_sender_note_tail_probe_sent(
               &tx, 501u, 1250000000u) == 0);
    assert(tx.retransmissions == 1u);
    assert(tx.tail_probe_pending == 1);
    assert(sd_xq_sender_note_tail_probe_sent(
               &tx, 501u, 1300000000u) != 0);
    /* A probe is not repeated until an ACKed slot is delivered. */
    assert(sd_xq_sender_tail_probe_candidate(
               &tx, 1450000000u, 1, 64u, &sequence) == 0);

    /* Cumulative progress delivers seq 500 and clears the pending-probe gate. */
    assert(sd_xq_sender_on_ack(&tx, 501u, 502u, NULL, 0u) == 0);
    assert(tx.tail_probe_pending == 0);
    assert(sd_xq_sender_tail_probe_candidate(
               &tx, 1450000000u, 1, 64u, &sequence) == 1);
    assert(sequence == 501u);

    assert(sd_xq_sender_note_tail_probe_sent(
               &tx, 501u, 1450000000u) == 0);
    assert(tx.tail_probe_pending == 1);

    /* A newer tail is still blocked until an acknowledged slot arrives. */
    assert(sd_xq_sender_mark_sent_at(&tx, 502u, 10u, 1500000000u) == 0);
    assert(sd_xq_sender_tail_probe_candidate(
               &tx, 1700000000u, 1, 64u, &sequence) == 0);

    /* SACK delivery of the newest slot clears the pending gate and suppresses it. */
    assert(sd_xq_sender_on_ack(&tx, 501u, 502u,
                               (const uint8_t[]){0x01}, 1u) == 0);
    assert(tx.tail_probe_pending == 0);
    assert(sd_xq_sender_tail_probe_candidate(
               &tx, 1700000000u, 1, 64u, &sequence) == 0);

    /* The feature flag remains a hard gate. */
    assert(sd_xq_sender_tail_probe_candidate(
               &tx, 2000000000u, 0, 64u, &sequence) == 0);
    sd_xq_sender_destroy(&tx);
}

static void test_send_limit_respects_queue_caller_and_window(void) {
    sd_xq_sender tx;

    assert(sd_xq_sender_init(&tx, 900u, 16u) == 0);
    assert(sd_xq_sender_mark_sent_at(&tx, 900u, 20u, 1000000000u) == 0);
    assert(sd_xq_sender_send_limit(&tx, 200u, 90u, 100u) == 80u);
    assert(sd_xq_sender_send_limit(&tx, 30u, 90u, 100u) == 30u);
    assert(sd_xq_sender_send_limit(&tx, 200u, 90u, 20u) == 0u);
    assert(sd_xq_sender_send_limit(&tx, 0u, 90u, 100u) == 0u);
    sd_xq_sender_destroy(&tx);
}

static void test_loss_queue_fifo_and_not_yet_ready_retention(void) {
    sd_xq_sender tx;
    uint16_t candidate = 0u;

    assert(sd_xq_sender_init(&tx, 100u, 16u) == 0);
    assert(sd_xq_sender_rtt_sample(&tx, 100000000u) == 0); /* retransmission RTO = 300 ms */
    assert(sd_xq_sender_mark_sent_at(&tx, 100u, 10u, 1000000000u) == 0);
    assert(sd_xq_sender_mark_sent_at(&tx, 101u, 10u, 1000000000u) == 0);
    assert(sd_xq_sender_mark_sent_at(&tx, 102u, 10u, 1000000000u) == 0);
    assert(sd_xq_sender_mark_sent_at(&tx, 103u, 10u, 1000000000u) == 0);
    assert(sd_xq_sender_mark_sent_at(&tx, 104u, 10u, 1200000000u) == 0);
    assert(sd_xq_sender_mark_sent_at(&tx, 105u, 10u, 1300000000u) == 0);

    /* First page queues ACK-edge 100 then bitmap hole 104, and delivers
       103/105 (watermark 1.3 s / seq105). Second page appends 101/102. */
    assert(sd_xq_sender_on_ack(&tx, 100u, 103u,
                               (const uint8_t[]){0x05}, 1u) == 0);
    assert(sd_xq_sender_on_ack(&tx, 100u, 101u,
                               (const uint8_t[]){0x10}, 1u) == 0);
    assert(tx.loss_queue_length == 4u);
    assert(tx.loss_queue[0] == 100u && tx.loss_queue[1] == 104u);
    assert(tx.loss_queue[2] == 101u && tx.loss_queue[3] == 102u);
    assert(tx.delivery_anchor_at_ns == 1300000000u);
    assert(tx.delivery_anchor_sequence == 105u);
    assert(sd_xq_sender_first_loss_candidate(&tx, &candidate) == 1);
    assert(candidate == 100u);

    /* ACK-edge seq100 is older than the watermark and has passed its RTO. */
    assert(sd_xq_sender_next_retransmission(
               &tx, 1400000000u, 10u, &candidate) == 1);
    assert(candidate == 100u);
    assert(sd_xq_sender_mark_retransmitted_at(
               &tx, 100u, 1400000000u) == 0);
    assert(tx.loss_queue_length == 3u);
    assert(tx.loss_queue[0] == 104u && tx.loss_queue[1] == 101u &&
           tx.loss_queue[2] == 102u);

    /* At 1.5 s, seq104 has aged 300 ms and is now older than the watermark. */
    assert(sd_xq_sender_next_retransmission(
               &tx, 1500000000u, 10u, &candidate) == 1);
    assert(candidate == 104u);
    assert(sd_xq_sender_mark_retransmitted_at(
               &tx, 104u, 1500000000u) == 0);
    assert(tx.loss_queue_length == 2u && tx.loss_queue[0] == 101u &&
           tx.loss_queue[1] == 102u);
    sd_xq_sender_destroy(&tx);
}

static void test_native_transmission_counter_wraps_at_16_bits(void) {
    sd_xq_sender tx;

    assert(sd_xq_sender_init(&tx, 700u, 16u) == 0);
    assert(sd_xq_sender_mark_sent_at(&tx, 700u, 1u, 100u) == 0);
    tx.slots[700u & tx.window_mask].transmission_count = UINT16_MAX;
    assert(sd_xq_sender_mark_retransmitted_at(&tx, 700u, 101u) == 0);
    assert(tx.slots[700u & tx.window_mask].transmission_count == 0u);
    sd_xq_sender_destroy(&tx);
}

static void test_retransmission_rto_uses_four_variances_and_config_bounds(void) {
    sd_xq_sender tx;

    assert(sd_xq_sender_init(&tx, 0u, 16u) == 0);
    assert(sd_xq_sender_set_retransmission_rto_bounds(
               &tx, 250000000u, 500000000u, 400000000u) == 0);
    assert(sd_xq_sender_rto_ns(&tx) == 400000000u);
    assert(sd_xq_sender_rtt_sample(&tx, 100000000u) == 0);
    /* SRTT + 4*RTTVAR = 300 ms; it is inside the configured bounds. */
    assert(sd_xq_sender_rto_ns(&tx) == 300000000u);

    assert(sd_xq_sender_set_retransmission_rto_bounds(
               &tx, 350000000u, 500000000u, 400000000u) == 0);
    assert(sd_xq_sender_rto_ns(&tx) == 350000000u);
    assert(sd_xq_sender_set_retransmission_rto_bounds(
               &tx, 100000000u, 250000000u, 200000000u) == 0);
    assert(sd_xq_sender_rto_ns(&tx) == 250000000u);

    assert(sd_xq_sender_set_retransmission_rto_bounds(
               &tx, 500u, 100u, 200u) != 0);
    /* Default timeout is an independent pre-RTT fallback, not clamped. */
    assert(sd_xq_sender_set_retransmission_rto_bounds(
               &tx, 100000000u, 500000000u, 600000000u) == 0);
    /* Once RTT exists, the default field is no longer consulted. */
    assert(sd_xq_sender_rto_ns(&tx) == 300000000u);
    sd_xq_sender_destroy(&tx);
}

static void test_retransmission_without_rtt_uses_default_timeout(void) {
    sd_xq_sender tx;
    uint16_t sequence = 0u;

    assert(sd_xq_sender_init(&tx, 50u, 16u) == 0);
    assert(sd_xq_sender_set_retransmission_rto_bounds(
               &tx, 100000000u, 2000000000u, 2500000000u) == 0);
    assert(sd_xq_sender_mark_sent_at(&tx, 50u, 10u, 1000000000u) == 0);
    assert(sd_xq_sender_mark_sent_at(&tx, 51u, 10u, 1100000000u) == 0);
    assert(sd_xq_sender_on_ack(&tx, 49u, 50u,
                               (const uint8_t[]){0x02}, 1u) == 0);
    assert(sd_xq_sender_next_retransmission(
               &tx, 3499999999u, 10u, &sequence) == 0);
    assert(sd_xq_sender_next_retransmission(
               &tx, 3500000000u, 10u, &sequence) == 1);
    assert(sequence == 50u);
    sd_xq_sender_destroy(&tx);
}

static void test_delivery_watermark_lexicographic_guard(void) {
    sd_xq_sender tx;
    uint16_t sequence = 0u;

    assert(sd_xq_sender_init(&tx, 500u, 16u) == 0);
    assert(sd_xq_sender_rtt_sample(&tx, 100000000u) == 0); /* retransmit RTO 300 ms */
    assert(sd_xq_sender_mark_sent_at(&tx, 500u, 10u, 1000000000u) == 0);
    assert(sd_xq_sender_mark_sent_at(&tx, 501u, 10u, 1000000000u) == 0);

    /* ACK seq500; seq501 is a SACK hole at the same send timestamp. */
    assert(sd_xq_sender_on_ack(&tx, 499u, 500u,
                               (const uint8_t[]){0x01}, 1u) == 0);
    assert(tx.delivery_anchor_initialized == 1);
    assert(tx.delivery_anchor_at_ns == 1000000000u);
    assert(tx.delivery_anchor_sequence == 500u);
    assert(tx.loss_queue_length == 1u && tx.loss_queue[0] == 501u);

    /* Same timestamp but greater sequence is not older than the watermark. */
    assert(sd_xq_sender_next_retransmission(
               &tx, 1300000000u, 10u, &sequence) == 0);

    /* A later delivered slot advances the watermark; seq501 is now older. */
    assert(sd_xq_sender_mark_sent_at(&tx, 502u, 10u, 1100000000u) == 0);
    assert(sd_xq_sender_on_ack(&tx, 499u, 502u,
                               (const uint8_t[]){0x01}, 1u) == 0);
    assert(tx.delivery_anchor_at_ns == 1100000000u);
    assert(tx.delivery_anchor_sequence == 502u);
    assert(sd_xq_sender_next_retransmission(
               &tx, 1300000000u, 10u, &sequence) == 1);
    assert(sequence == 501u);

    /* A delayed older SACK cannot move the watermark backwards. */
    assert(sd_xq_sender_on_ack(&tx, 499u, 501u,
                               (const uint8_t[]){0x01}, 1u) == 0);
    assert(tx.delivery_anchor_at_ns == 1100000000u);
    assert(tx.delivery_anchor_sequence == 502u);
    sd_xq_sender_destroy(&tx);
}

static void test_cumulative_ack_of_sacked_slot_keeps_probe_pending(void) {
    sd_xq_sender tx;
    uint16_t sequence = 0u;

    assert(sd_xq_sender_init(&tx, 500u, 16u) == 0);
    assert(sd_xq_sender_rtt_sample(&tx, 100000000u) == 0);
    assert(sd_xq_sender_mark_sent_at(&tx, 500u, 10u, 1000000000u) == 0);
    assert(sd_xq_sender_mark_sent_at(&tx, 501u, 10u, 1050000000u) == 0);

    /* Selectively deliver the first slot, then issue a tail probe for seq501. */
    assert(sd_xq_sender_on_ack(&tx, 499u, 500u,
                               (const uint8_t[]){0x01}, 1u) == 0);
    assert(sd_xq_sender_tail_probe_candidate(
               &tx, 1250000000u, 1, 10u, &sequence) == 1);
    assert(sequence == 501u);
    assert(sd_xq_sender_note_tail_probe_sent(
               &tx, 501u, 1250000000u) == 0);
    assert(tx.tail_probe_pending == 1);

    /* Cumulative ACK now retires seq500, but it was already SACKed. The
       native path skips deliver for that slot, so the probe gate remains. */
    assert(sd_xq_sender_on_ack(&tx, 501u, 502u, NULL, 0u) == 0);
    assert(tx.tail_probe_pending == 1);
    sd_xq_sender_destroy(&tx);
}

int main(void) {
    test_cumulative_ack_retires_to_exclusive_boundary();
    test_stale_and_out_of_window_ack();
    test_sack_marks_received_and_missing_slots();
    test_sack_page_below_boundary_keeps_ack_edge_candidate();
    test_sack_and_cumulative_ack_wrap();
    test_window_capacity_and_input_validation();
    test_rtt_estimator_and_native_rto();
    test_rtt_minimum_and_tick_clamps();
    test_rtt_arithmetic_saturates();
    test_timestamped_retransmission_deadline_and_payload_limit();
    test_rtt_sample_is_gated_by_transmission_count();
    test_tail_probe_idle_gate_and_latest_slot();
    test_send_limit_respects_queue_caller_and_window();
    test_loss_queue_fifo_and_not_yet_ready_retention();
    test_native_transmission_counter_wraps_at_16_bits();
    test_retransmission_rto_uses_four_variances_and_config_bounds();
    test_retransmission_without_rtt_uses_default_timeout();
    test_delivery_watermark_lexicographic_guard();
    test_cumulative_ack_of_sacked_slot_keeps_probe_pending();
    puts("Engine B XQ sender reliability tests: PASS");
    return 0;
}
