#include "xq_sender.h"

#include <stdlib.h>
#include <string.h>

static int32_t serial_diff(uint16_t a, uint16_t b) {
    uint16_t raw = (uint16_t)(a - b);
    return raw <= 0x7fffu ? (int32_t)raw : (int32_t)raw - 65536;
}

static int append_loss_queue(sd_xq_sender *sender, uint16_t sequence) {
    uint16_t *grown;
    size_t capacity;

    if (sender->loss_queue_length == sender->loss_queue_capacity) {
        capacity = sender->loss_queue_capacity == 0u
                       ? 8u : sender->loss_queue_capacity * 2u;
        if (capacity < sender->loss_queue_capacity ||
            capacity > (size_t)-1 / sizeof(*sender->loss_queue))
            return -1;
        grown = (uint16_t *)realloc(
            sender->loss_queue, capacity * sizeof(*sender->loss_queue));
        if (grown == NULL)
            return -1;
        sender->loss_queue = grown;
        sender->loss_queue_capacity = capacity;
    }

    sender->loss_queue[sender->loss_queue_length++] = sequence;
    return 0;
}

static void remove_loss_queue_sequence(sd_xq_sender *sender,
                                       uint16_t sequence) {
    size_t read_index;
    size_t write_index = 0u;

    for (read_index = 0u; read_index < sender->loss_queue_length;
         ++read_index) {
        uint16_t queued = sender->loss_queue[read_index];
        if (queued == sequence)
            continue;
        sender->loss_queue[write_index++] = queued;
    }
    sender->loss_queue_length = write_index;
}

static void update_delivery_anchor(sd_xq_sender *sender,
                                   const sd_xq_tx_slot *slot) {
    if (!sender->delivery_anchor_initialized ||
        slot->last_sent_at_ns > sender->delivery_anchor_at_ns ||
        (slot->last_sent_at_ns == sender->delivery_anchor_at_ns &&
         serial_diff(slot->sequence,
                     sender->delivery_anchor_sequence) > 0)) {
        sender->delivery_anchor_at_ns = slot->last_sent_at_ns;
        sender->delivery_anchor_sequence = slot->sequence;
        sender->delivery_anchor_initialized = 1;
    }
    sender->tail_probe_pending = 0;
}

int sd_xq_sender_init(sd_xq_sender *sender, uint16_t initial_sequence,
                      size_t window_size) {
    if (sender == NULL || window_size < 16u ||
        window_size > SD_XQ_TX_MAX_WINDOW ||
        (window_size & (window_size - 1u)) != 0u)
        return -1;

    memset(sender, 0, sizeof(*sender));
    sender->slots = (sd_xq_tx_slot *)calloc(window_size, sizeof(*sender->slots));
    if (sender->slots == NULL)
        return -1;

    sender->base = initial_sequence;
    sender->next_sequence = initial_sequence;
    sender->window_size = window_size;
    sender->window_mask = window_size - 1u;
    /* Provisional host-test fallback; caller can override from native config. */
    sender->retransmission_rto_min_ns = 0u;
    sender->retransmission_rto_max_ns = UINT64_MAX;
    sender->retransmission_rto_default_ns = 1000000000u;
    return 0;
}

void sd_xq_sender_destroy(sd_xq_sender *sender) {
    if (sender == NULL)
        return;
    free(sender->slots);
    free(sender->loss_queue);
    memset(sender, 0, sizeof(*sender));
}

int sd_xq_sender_mark_sent_at(sd_xq_sender *sender, uint16_t sequence,
                              size_t payload_length, uint64_t now_ns) {
    int32_t outstanding;
    size_t index;
    sd_xq_tx_slot *slot;

    if (sender == NULL || sender->slots == NULL ||
        sequence != sender->next_sequence ||
        (sender->last_send_at_ns != 0u && now_ns < sender->last_send_at_ns))
        return -1;
    if (payload_length > (size_t)-1 - sender->outstanding_bytes ||
        payload_length > (size_t)-1 - sender->in_flight_bytes)
        return -1;

    outstanding = serial_diff(sender->next_sequence, sender->base);
    if (outstanding < 0 || (size_t)outstanding >= sender->window_size)
        return -1;

    index = (size_t)sequence & sender->window_mask;
    slot = &sender->slots[index];
    if (slot->occupied)
        return -1;

    slot->sequence = sequence;
    slot->payload_length = payload_length;
    slot->first_sent_at_ns = now_ns;
    slot->last_sent_at_ns = now_ns;
    slot->transmission_count = 1u;
    slot->flags = 0u;
    slot->occupied = 1;
    sender->outstanding_count++;
    sender->in_flight_count++;
    sender->outstanding_bytes += payload_length;
    sender->in_flight_bytes += payload_length;
    sender->last_send_at_ns = now_ns;
    sender->next_sequence = (uint16_t)(sender->next_sequence + 1u);
    return 0;
}

int sd_xq_sender_mark_sent(sd_xq_sender *sender, uint16_t sequence,
                           size_t payload_length) {
    return sd_xq_sender_mark_sent_at(sender, sequence, payload_length, 0u);
}

int sd_xq_sender_mark_retransmitted_at(sd_xq_sender *sender,
                                       uint16_t sequence, uint64_t now_ns) {
    size_t index;
    sd_xq_tx_slot *slot;

    if (sender == NULL || sender->slots == NULL)
        return -1;
    index = (size_t)sequence & sender->window_mask;
    slot = &sender->slots[index];
    if (!slot->occupied || slot->sequence != sequence ||
        (slot->flags & SD_XQ_TX_FLAG_SACKED) != 0u ||
        now_ns < slot->last_sent_at_ns ||
        now_ns < sender->last_send_at_ns)
        return -1;

    slot->transmission_count = (uint16_t)(slot->transmission_count + 1u);
    slot->last_sent_at_ns = now_ns;
    sender->last_send_at_ns = now_ns;
    sender->retransmissions++;
    slot->flags &= (uint8_t)~SD_XQ_TX_FLAG_LOSS_CANDIDATE;
    remove_loss_queue_sequence(sender, sequence);
    return 0;
}

int sd_xq_sender_next_retransmission(sd_xq_sender *sender,
                                     uint64_t now_ns,
                                     size_t max_payload_bytes,
                                     uint16_t *sequence) {
    uint64_t rto;
    int32_t outstanding;
    size_t read_index;
    size_t write_index = 0u;
    int selected = 0;

    if (sender == NULL || sequence == NULL || sender->slots == NULL)
        return -1;
    rto = sd_xq_sender_retransmission_rto_ns(sender);
    if (rto == 0u)
        return 0;

    outstanding = serial_diff(sender->next_sequence, sender->base);
    if (outstanding < 0 || (size_t)outstanding > sender->window_size)
        return -1;

    /*
     * Native nextWithLimit walks the loss-sequence queue in FIFO order.
     * Invalid/retired/SACKed entries are discarded. The first size- and
     * age-eligible candidate is selected; candidates not yet eligible remain
     * queued in their original order.
     */
    for (read_index = 0u; read_index < sender->loss_queue_length;
         ++read_index) {
        uint16_t candidate = sender->loss_queue[read_index];
        int32_t distance = serial_diff(candidate, sender->base);
        size_t index;
        sd_xq_tx_slot *slot;

        if (distance < 0 || distance >= outstanding)
            continue;

        index = (size_t)candidate & sender->window_mask;
        slot = &sender->slots[index];
        if (!slot->occupied || slot->sequence != candidate ||
            (slot->flags & SD_XQ_TX_FLAG_SACKED) != 0u ||
            (slot->flags & SD_XQ_TX_FLAG_LOSS_CANDIDATE) == 0u)
            continue;

        /*
         * The native sender keeps the lexicographically latest delivered
         * (lastSentAt, sequence) watermark. A loss slot must be strictly
         * older than that watermark before it can be retransmitted.
         */
        if (!sender->delivery_anchor_initialized ||
            slot->last_sent_at_ns > sender->delivery_anchor_at_ns ||
            (slot->last_sent_at_ns == sender->delivery_anchor_at_ns &&
             serial_diff(candidate, sender->delivery_anchor_sequence) >= 0)) {
            sender->loss_queue[write_index++] = candidate;
            continue;
        }

        if (!selected && now_ns >= slot->last_sent_at_ns &&
            now_ns - slot->last_sent_at_ns >= rto &&
            slot->payload_length <= max_payload_bytes) {
            *sequence = candidate;
            selected = 1;
            /* Keep the selected item queued until the send is recorded. */
            sender->loss_queue[write_index++] = candidate;
        } else {
            sender->loss_queue[write_index++] = candidate;
        }
    }
    sender->loss_queue_length = write_index;
    return selected;
}

int sd_xq_sender_rtt_sample_for_ack(sd_xq_sender *sender,
                                    uint16_t sequence, uint64_t now_ns) {
    size_t index;
    const sd_xq_tx_slot *slot;

    if (sender == NULL || sender->slots == NULL)
        return -1;
    index = (size_t)sequence & sender->window_mask;
    slot = &sender->slots[index];
    if (!slot->occupied || slot->sequence != sequence)
        return -1;

    /* Karn-style gate recovered from the ACK path: do not sample a
       segment that has already been retransmitted. */
    if (slot->transmission_count != 1u ||
        now_ns < slot->first_sent_at_ns)
        return 0;

    if (sd_xq_sender_rtt_sample(sender,
                                now_ns - slot->first_sent_at_ns) != 0)
        return -1;
    return 1;
}

size_t sd_xq_sender_send_limit(const sd_xq_sender *sender,
                               size_t queued_bytes,
                               size_t caller_limit_bytes,
                               size_t window_limit_bytes) {
    size_t limit = queued_bytes;
    size_t available;

    if (sender == NULL || sender->in_flight_bytes >= window_limit_bytes)
        return 0u;
    if (caller_limit_bytes < limit)
        limit = caller_limit_bytes;
    available = window_limit_bytes - sender->in_flight_bytes;
    if (available < limit)
        limit = available;
    return limit;
}

int sd_xq_sender_tail_probe_candidate(const sd_xq_sender *sender,
                                      uint64_t now_ns, int enabled,
                                      size_t max_payload_bytes,
                                      uint16_t *sequence) {
    uint64_t rto;
    uint16_t candidate;
    int32_t outstanding;
    size_t index;
    const sd_xq_tx_slot *slot;

    if (sender == NULL || sequence == NULL || sender->slots == NULL)
        return -1;
    if (!enabled || sender->tail_probe_pending ||
        !sender->rtt_initialized || sender->outstanding_count == 0u)
        return 0;

    rto = sd_xq_sender_tail_probe_rto_ns(sender);
    if (rto == 0u ||
        now_ns < sender->last_send_at_ns ||
        now_ns - sender->last_send_at_ns < rto)
        return 0;

    outstanding = serial_diff(sender->next_sequence, sender->base);
    if (outstanding <= 0 || (size_t)outstanding > sender->window_size)
        return 0;
    candidate = (uint16_t)(sender->next_sequence - 1u);
    index = (size_t)candidate & sender->window_mask;
    slot = &sender->slots[index];

    if (!slot->occupied || slot->sequence != candidate ||
        (slot->flags & SD_XQ_TX_FLAG_SACKED) != 0u ||
        now_ns < slot->last_sent_at_ns ||
        now_ns - slot->last_sent_at_ns < rto ||
        slot->payload_length > max_payload_bytes)
        return 0;

    *sequence = candidate;
    return 1;
}

int sd_xq_sender_note_tail_probe_sent(sd_xq_sender *sender,
                                      uint16_t sequence, uint64_t now_ns) {
    if (sender == NULL || sender->tail_probe_pending ||
        sender->outstanding_count == 0u ||
        sequence != (uint16_t)(sender->next_sequence - 1u))
        return -1;
    if (sd_xq_sender_mark_retransmitted_at(sender, sequence, now_ns) != 0)
        return -1;
    sender->tail_probe_pending = 1;
    return 0;
}

static int retire_cumulative_slot(sd_xq_sender *sender, uint16_t sequence) {
    size_t index = (size_t)sequence & sender->window_mask;
    sd_xq_tx_slot *slot = &sender->slots[index];

    if (!slot->occupied || slot->sequence != sequence)
        return -1;

    if ((slot->flags & SD_XQ_TX_FLAG_SACKED) == 0u &&
        (sender->in_flight_count == 0u ||
         sender->in_flight_bytes < slot->payload_length))
        return -1;
    if (sender->outstanding_count == 0u ||
        sender->outstanding_bytes < slot->payload_length)
        return -1;

    if ((slot->flags & SD_XQ_TX_FLAG_SACKED) == 0u) {
        update_delivery_anchor(sender, slot);
        sender->in_flight_count--;
        sender->in_flight_bytes -= slot->payload_length;
    }
    sender->outstanding_count--;
    sender->outstanding_bytes -= slot->payload_length;
    sender->cumulatively_acked++;
    memset(slot, 0, sizeof(*slot));
    return 0;
}

int sd_xq_sender_on_ack(sd_xq_sender *sender,
                        uint16_t cumulative_ack,
                        uint16_t sack_base,
                        const uint8_t *sack_bitmap,
                        size_t sack_length) {
    int32_t outstanding;
    int32_t ack_distance;
    size_t i;

    if (sender == NULL || sender->slots == NULL ||
        (sack_length != 0u && sack_bitmap == NULL) ||
        sack_length > 255u)
        return -1;

    outstanding = serial_diff(sender->next_sequence, sender->base);
    ack_distance = serial_diff(cumulative_ack, sender->base);
    if (outstanding < 0 || (size_t)outstanding > sender->window_size)
        return -1;
    if (ack_distance > outstanding) {
        sender->out_of_window_acks++;
        return -1;
    }

    if (ack_distance < 0) {
        sender->stale_acks++;
    } else {
        for (i = 0; i < (size_t)ack_distance; ++i) {
            uint16_t sequence = sender->base;
            if (retire_cumulative_slot(sender, sequence) != 0)
                return -1;
            sender->base = (uint16_t)(sender->base + 1u);
        }
    }

    /*
     * Native Sender.OnAck ignores SACK pages whose base is not strictly
     * beyond the cumulative ACK boundary. Engine B's receiver normally emits
     * SackBase = nextExpected + 1.
     */
    if (sack_length == 0u ||
        serial_diff(sack_base, cumulative_ack) <= 0)
        return 0;

    /*
     * The receiver starts a SACK page at next_expected + 1. Therefore,
     * when sack_base is ahead of the cumulative ACK boundary, the sequence
     * interval [cumulative_ack, sack_base) is an implicit hole: it is not
     * represented by a bitmap bit, but remains outstanding at the sender.
     */
    {
        uint16_t sequence = cumulative_ack;
        int32_t gap_count = serial_diff(sack_base, cumulative_ack);
        int32_t gap_index;

        for (gap_index = 0; gap_index < gap_count; ++gap_index) {
            int32_t distance = serial_diff(sequence, sender->base);
            size_t index;
            sd_xq_tx_slot *slot;

            if (distance >= 0 &&
                distance < serial_diff(sender->next_sequence, sender->base)) {
                index = (size_t)sequence & sender->window_mask;
                slot = &sender->slots[index];
                if (slot->occupied && slot->sequence == sequence &&
                    (slot->flags & (SD_XQ_TX_FLAG_SACKED |
                                    SD_XQ_TX_FLAG_LOSS_CANDIDATE)) == 0u) {
                    if (append_loss_queue(sender, sequence) != 0)
                        return -1;
                    slot->flags |= SD_XQ_TX_FLAG_LOSS_CANDIDATE;
                    sender->loss_candidates++;
                }
            }
            sequence = (uint16_t)(sequence + 1u);
        }
    }

    for (i = 0; i < sack_length * 8u; ++i) {
        uint16_t sequence = (uint16_t)(sack_base + (uint16_t)i);
        int32_t distance = serial_diff(sequence, sender->base);
        size_t index;
        sd_xq_tx_slot *slot;
        int bit_set = (sack_bitmap[i >> 3] &
                       (uint8_t)(1u << (i & 7u))) != 0u;

        if (distance < 0 || distance >=
                serial_diff(sender->next_sequence, sender->base))
            continue;

        index = (size_t)sequence & sender->window_mask;
        slot = &sender->slots[index];
        if (!slot->occupied || slot->sequence != sequence)
            continue;

        if (bit_set) {
            if ((slot->flags & SD_XQ_TX_FLAG_SACKED) == 0u) {
                if (sender->in_flight_count == 0u ||
                    sender->in_flight_bytes < slot->payload_length)
                    return -1;
                slot->flags |= SD_XQ_TX_FLAG_SACKED;
                update_delivery_anchor(sender, slot);
                sender->in_flight_count--;
                sender->in_flight_bytes -= slot->payload_length;
                sender->selectively_acked++;
            }
        } else if ((slot->flags & (SD_XQ_TX_FLAG_SACKED |
                                   SD_XQ_TX_FLAG_LOSS_CANDIDATE)) == 0u) {
            if (append_loss_queue(sender, sequence) != 0)
                return -1;
            slot->flags |= SD_XQ_TX_FLAG_LOSS_CANDIDATE;
            sender->loss_candidates++;
        }
    }
    return 0;
}

int sd_xq_sender_first_loss_candidate(const sd_xq_sender *sender,
                                      uint16_t *sequence) {
    int32_t outstanding;
    size_t i;

    if (sender == NULL || sequence == NULL || sender->slots == NULL)
        return -1;

    outstanding = serial_diff(sender->next_sequence, sender->base);
    if (outstanding < 0 || (size_t)outstanding > sender->window_size)
        return -1;

    for (i = 0u; i < sender->loss_queue_length; ++i) {
        uint16_t candidate = sender->loss_queue[i];
        int32_t distance = serial_diff(candidate, sender->base);
        size_t index;
        const sd_xq_tx_slot *slot;

        if (distance < 0 || distance >= outstanding)
            continue;
        index = (size_t)candidate & sender->window_mask;
        slot = &sender->slots[index];
        if (slot->occupied && slot->sequence == candidate &&
            (slot->flags & SD_XQ_TX_FLAG_LOSS_CANDIDATE) != 0u &&
            (slot->flags & SD_XQ_TX_FLAG_SACKED) == 0u) {
            *sequence = candidate;
            return 1;
        }
    }
    return 0;
}

static uint64_t weighted_average(uint64_t old_value, uint64_t sample,
                                 uint64_t old_weight, uint64_t total_weight) {
    uint64_t old_q = old_value / total_weight;
    uint64_t old_r = old_value % total_weight;
    uint64_t sample_q = sample / total_weight;
    uint64_t sample_r = sample % total_weight;

    return old_weight * old_q + sample_q +
           (old_weight * old_r + sample_r) / total_weight;
}

static uint64_t saturating_add_u64(uint64_t a, uint64_t b) {
    return b > UINT64_MAX - a ? UINT64_MAX : a + b;
}

static uint64_t saturating_mul2_u64(uint64_t value) {
    return value > UINT64_MAX / 2u ? UINT64_MAX : value * 2u;
}

static uint64_t saturating_mul3_u64(uint64_t value) {
    return value > UINT64_MAX / 3u ? UINT64_MAX : value * 3u;
}

int sd_xq_sender_rtt_sample(sd_xq_sender *sender, uint64_t sample_ns) {
    const uint64_t minimum_sample_ns = 1000000u; /* 1 ms */
    uint64_t difference;

    if (sender == NULL)
        return -1;

    if (sample_ns < minimum_sample_ns)
        sample_ns = minimum_sample_ns;

    if (!sender->rtt_initialized) {
        sender->srtt_ns = sample_ns;
        sender->rttvar_ns = sample_ns / 2u;
        sender->rtt_initialized = 1;
        return 0;
    }

    difference = sample_ns >= sender->srtt_ns
                     ? sample_ns - sender->srtt_ns
                     : sender->srtt_ns - sample_ns;

    /* RTTVAR = 3/4 * RTTVAR + 1/4 * |sample - old SRTT|. */
    sender->rttvar_ns = weighted_average(
        sender->rttvar_ns, difference, 3u, 4u);

    /* SRTT = 7/8 * SRTT + 1/8 * sample. */
    sender->srtt_ns = weighted_average(
        sender->srtt_ns, sample_ns, 7u, 8u);
    return 0;
}

int sd_xq_sender_set_retransmission_rto_bounds(
    sd_xq_sender *sender, uint64_t minimum_ns,
    uint64_t maximum_ns, uint64_t default_ns) {
    if (sender == NULL || minimum_ns > maximum_ns)
        return -1;

    sender->retransmission_rto_min_ns = minimum_ns;
    sender->retransmission_rto_max_ns = maximum_ns;
    sender->retransmission_rto_default_ns = default_ns;
    return 0;
}

uint64_t sd_xq_sender_retransmission_rto_ns(const sd_xq_sender *sender) {
    uint64_t variance_term;
    uint64_t raw;

    if (sender == NULL)
        return 0u;
    if (!sender->rtt_initialized)
        return sender->retransmission_rto_default_ns;

    variance_term = saturating_mul2_u64(sender->rttvar_ns);
    /* Native nextWithLimit uses SRTT + 4*RTTVAR, then config min/max. */
    variance_term = saturating_mul2_u64(variance_term);
    raw = saturating_add_u64(sender->srtt_ns, variance_term);

    if (raw < sender->retransmission_rto_min_ns)
        raw = sender->retransmission_rto_min_ns;
    if (raw > sender->retransmission_rto_max_ns)
        raw = sender->retransmission_rto_max_ns;
    return raw;
}

uint64_t sd_xq_sender_tail_probe_rto_ns(const sd_xq_sender *sender) {
    uint64_t variance_term;
    uint64_t srtt_floor;
    uint64_t margin;

    if (sender == NULL || !sender->rtt_initialized)
        return 0u;

    variance_term = saturating_mul2_u64(sender->rttvar_ns);
    srtt_floor = sender->srtt_ns / 4u;
    margin = variance_term > srtt_floor ? variance_term : srtt_floor;
    return saturating_add_u64(sender->srtt_ns, margin);
}

uint64_t sd_xq_sender_rto_ns(const sd_xq_sender *sender) {
    return sd_xq_sender_retransmission_rto_ns(sender);
}

uint64_t sd_xq_sender_tick_interval_ns(const sd_xq_sender *sender) {
    const uint64_t default_srtt_ns = 1000000000u; /* 1 s */
    const uint64_t minimum_tick_ns = 500000000u;   /* 500 ms */
    const uint64_t maximum_tick_ns = 3000000000u;  /* 3 s */
    uint64_t srtt;
    uint64_t interval;

    if (sender == NULL)
        return 0u;

    srtt = sender->rtt_initialized ? sender->srtt_ns : default_srtt_ns;
    if (srtt >= 1000000000u)
        return maximum_tick_ns;

    interval = saturating_mul3_u64(srtt);
    if (interval < minimum_tick_ns)
        interval = minimum_tick_ns;
    if (interval > maximum_tick_ns)
        interval = maximum_tick_ns;
    return interval;
}
