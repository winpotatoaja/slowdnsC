#include "xq_sender.h"

#include <stdlib.h>
#include <string.h>

static int32_t serial_diff(uint16_t a, uint16_t b) {
    uint16_t raw = (uint16_t)(a - b);
    return raw <= 0x7fffu ? (int32_t)raw : (int32_t)raw - 65536;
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
    return 0;
}

void sd_xq_sender_destroy(sd_xq_sender *sender) {
    if (sender == NULL)
        return;
    free(sender->slots);
    memset(sender, 0, sizeof(*sender));
}

int sd_xq_sender_mark_sent(sd_xq_sender *sender, uint16_t sequence,
                           size_t payload_length) {
    int32_t outstanding;
    size_t index;
    sd_xq_tx_slot *slot;

    if (sender == NULL || sender->slots == NULL ||
        sequence != sender->next_sequence)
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
    slot->flags = 0u;
    slot->occupied = 1;
    sender->outstanding_count++;
    sender->in_flight_count++;
    sender->outstanding_bytes += payload_length;
    sender->in_flight_bytes += payload_length;
    sender->next_sequence = (uint16_t)(sender->next_sequence + 1u);
    return 0;
}

static int retire_cumulative_slot(sd_xq_sender *sender, uint16_t sequence) {
    size_t index = (size_t)sequence & sender->window_mask;
    sd_xq_tx_slot *slot = &sender->slots[index];

    if (!slot->occupied || slot->sequence != sequence)
        return -1;

    if ((slot->flags & SD_XQ_TX_FLAG_SACKED) == 0u) {
        if (sender->in_flight_count == 0u ||
            sender->in_flight_bytes < slot->payload_length)
            return -1;
        sender->in_flight_count--;
        sender->in_flight_bytes -= slot->payload_length;
    }
    if (sender->outstanding_count == 0u ||
        sender->outstanding_bytes < slot->payload_length)
        return -1;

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
                sender->in_flight_count--;
                sender->in_flight_bytes -= slot->payload_length;
                sender->selectively_acked++;
            }
        } else if ((slot->flags & (SD_XQ_TX_FLAG_SACKED |
                                   SD_XQ_TX_FLAG_LOSS_CANDIDATE)) == 0u) {
            slot->flags |= SD_XQ_TX_FLAG_LOSS_CANDIDATE;
            sender->loss_candidates++;
        }
    }
    return 0;
}

int sd_xq_sender_first_loss_candidate(const sd_xq_sender *sender,
                                      uint16_t *sequence) {
    int32_t outstanding;
    int32_t i;

    if (sender == NULL || sequence == NULL || sender->slots == NULL)
        return -1;

    outstanding = serial_diff(sender->next_sequence, sender->base);
    if (outstanding < 0 || (size_t)outstanding > sender->window_size)
        return -1;

    for (i = 0; i < outstanding; ++i) {
        uint16_t candidate = (uint16_t)(sender->base + (uint16_t)i);
        size_t index = (size_t)candidate & sender->window_mask;
        const sd_xq_tx_slot *slot = &sender->slots[index];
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

uint64_t sd_xq_sender_rto_ns(const sd_xq_sender *sender) {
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
