#ifndef SLOWDNS_XQ_SENDER_H
#define SLOWDNS_XQ_SENDER_H

#include <stddef.h>
#include <stdint.h>

#define SD_XQ_TX_MAX_WINDOW 32768u
#define SD_XQ_TX_FLAG_SACKED 0x01u
#define SD_XQ_TX_FLAG_LOSS_CANDIDATE 0x02u

#define SD_XQ_DEFAULT_RTO_MIN_NS UINT64_C(300000000)
#define SD_XQ_DEFAULT_RTO_MAX_NS UINT64_C(3000000000)
#define SD_XQ_DEFAULT_RTO_INITIAL_NS UINT64_C(1000000000)

typedef struct sd_xq_tx_slot {
    uint16_t sequence;
    size_t payload_length;
    uint64_t first_sent_at_ns;
    uint64_t last_sent_at_ns;
    uint16_t transmission_count;
    uint8_t flags;
    int occupied;
} sd_xq_tx_slot;

typedef struct sd_xq_sender {
    uint16_t base;
    uint16_t next_sequence;
    size_t window_size;
    size_t window_mask;
    sd_xq_tx_slot *slots;
    size_t outstanding_count;
    size_t in_flight_count;
    size_t outstanding_bytes;
    size_t in_flight_bytes;
    uint64_t cumulatively_acked;
    uint64_t selectively_acked;
    uint64_t loss_candidates;
    uint64_t out_of_window_acks;
    uint64_t stale_acks;
    uint64_t srtt_ns;
    uint64_t rttvar_ns;
    uint64_t retransmission_rto_min_ns;
    uint64_t retransmission_rto_max_ns;
    uint64_t retransmission_rto_default_ns;
    int rtt_initialized;
    uint64_t last_send_at_ns;
    uint64_t retransmissions;
    int tail_probe_pending;
    uint64_t delivery_anchor_at_ns;
    uint16_t delivery_anchor_sequence;
    int delivery_anchor_initialized;
    uint16_t *loss_queue;
    size_t loss_queue_length;
    size_t loss_queue_capacity;
} sd_xq_sender;

/*
 * Host-testable Engine B XQ sender state and conservative scheduling model.
 * It tracks ACK/SACK state, per-slot timestamps, RTO-age retransmission
 * selection, RTT eligibility, and tail-probe eligibility. Exact native
 * retry ceilings, arbitration, pacing, and DNS path scheduling remain open.
 *
 * window_size must be a power of two in [16, SD_XQ_TX_MAX_WINDOW].
 */
int sd_xq_sender_init(sd_xq_sender *sender, uint16_t initial_sequence,
                      size_t window_size);
void sd_xq_sender_destroy(sd_xq_sender *sender);

/* Register the next sequential DATA segment as sent. Legacy untimed wrapper. */
int sd_xq_sender_mark_sent(sd_xq_sender *sender, uint16_t sequence,
                           size_t payload_length);

/* Timestamped initial send; time values are monotonic nanoseconds. */
int sd_xq_sender_mark_sent_at(sd_xq_sender *sender, uint16_t sequence,
                              size_t payload_length, uint64_t now_ns);

/* Record a retransmission of an outstanding, not-SACKed segment. */
int sd_xq_sender_mark_retransmitted_at(sd_xq_sender *sender,
                                       uint16_t sequence, uint64_t now_ns);

/*
 * Select the first FIFO loss candidate whose last-send time is at least the
 * configured retransmission RTO and is older than the delivery watermark.
 * SACKed slots are skipped. max_payload_bytes is the caller cap.
 * Returns 1 with a sequence, 0 when none is eligible, or -1 on bad state.
 */
int sd_xq_sender_next_retransmission(sd_xq_sender *sender,
                                     uint64_t now_ns,
                                     size_t max_payload_bytes,
                                     uint16_t *sequence);

/* Apply a per-slot ACK RTT sample only to a single-transmission slot. */
int sd_xq_sender_rtt_sample_for_ack(sd_xq_sender *sender,
                                    uint16_t sequence, uint64_t now_ns);

/* Conservative byte-window cap: min(queue, caller cap, remaining byte window). */
size_t sd_xq_sender_send_limit(const sd_xq_sender *sender,
                               size_t queued_bytes,
                               size_t caller_limit_bytes,
                               size_t window_limit_bytes);

/* Check native idle-tail probe eligibility after FIFO loss scheduling yields none. */
int sd_xq_sender_tail_probe_candidate(const sd_xq_sender *sender,
                                      uint64_t now_ns,
                                      size_t max_payload_bytes,
                                      uint16_t *sequence);

/* Record that a tail-probe retransmission was actually emitted. */
int sd_xq_sender_note_tail_probe_sent(sd_xq_sender *sender,
                                      uint16_t sequence, uint64_t now_ns);

/*
 * Apply cumulative ACK and SACK report.
 * - ACK beyond next_sequence is rejected and counted.
 * - stale cumulative ACK does not move base, but a non-empty SACK still
 *   checks the exact cumulative-ACK slot as an implicit loss candidate.
 * - SACK bit zero is the LSB of bitmap[0] and refers to sack_base.
 * - set bits mark selectively acknowledged slots; zero-bit holes are marked
 *   as loss candidates while they remain in the outstanding send window.
 * - only the cumulative-ACK edge is implicit; the full gap to sack_base is
 *   not inferred as lost (SACK paging may move sack_base farther ahead).
 *
 * Returns 0 for a structurally valid report, -1 for invalid/out-of-window
 * reports or inconsistent internal state.
 */
int sd_xq_sender_on_ack(sd_xq_sender *sender,
                        uint16_t cumulative_ack,
                        uint16_t sack_base,
                        const uint8_t *sack_bitmap,
                        size_t sack_length);

/* Return 1 and the oldest queued loss candidate, or 0 when none is pending. */
int sd_xq_sender_first_loss_candidate(const sd_xq_sender *sender,
                                      uint16_t *sequence);

/*
 * Feed one RTT sample in nanoseconds. The caller must apply the same sample
 * eligibility gate as the native ACK path (do not feed ambiguous samples
 * from retransmitted DATA). Samples at or below zero are represented as 0
 * and are floored to the native 1 ms minimum.
 */
int sd_xq_sender_rtt_sample(sd_xq_sender *sender, uint64_t sample_ns);

/*
 * Native nextWithLimit loss-retransmission threshold:
 * clamp(SRTT + 4*RTTVAR, configured minimum, configured maximum).
 * Before RTT initialization, use the configured default timeout.
 */
uint64_t sd_xq_sender_retransmission_rto_ns(const sd_xq_sender *sender);

/* Native tailProbe threshold: SRTT + max(SRTT/4, 2*RTTVAR). */
uint64_t sd_xq_sender_tail_probe_rto_ns(const sd_xq_sender *sender);

/* Configure the three timeout fields read by the native sender. */
int sd_xq_sender_set_retransmission_rto_bounds(
    sd_xq_sender *sender, uint64_t minimum_ns,
    uint64_t maximum_ns, uint64_t default_ns);

/* Compatibility name for retransmission RTO. */
uint64_t sd_xq_sender_rto_ns(const sd_xq_sender *sender);

/* Native timer-loop interval: clamp(3*SRTT, 500 ms, 3 s); 3 s before samples. */
uint64_t sd_xq_sender_tick_interval_ns(const sd_xq_sender *sender);

#endif
