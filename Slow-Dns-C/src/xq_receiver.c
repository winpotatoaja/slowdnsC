#include "xq_receiver.h"

#include <limits.h>
#include <stdlib.h>
#include <string.h>

static int32_t serial_diff(uint16_t a, uint16_t b) {
    uint16_t raw = (uint16_t)(a - b);
    return raw <= (uint16_t)INT16_MAX ? (int32_t)raw : (int32_t)raw - 65536;
}

static int grow_stream(sd_xq_receiver *receiver, size_t needed) {
    size_t available = receiver->stream_capacity - receiver->stream_head;
    size_t required;
    size_t new_capacity;
    uint8_t *new_data;

    if (receiver->stream_length <= available &&
        needed <= available - receiver->stream_length)
        return 0;

    if (receiver->stream_head != 0u) {
        memmove(receiver->stream_data,
                receiver->stream_data + receiver->stream_head,
                receiver->stream_length);
        receiver->stream_head = 0u;
        available = receiver->stream_capacity;
        if (receiver->stream_length <= available &&
            needed <= available - receiver->stream_length)
            return 0;
    }

    if (needed > (size_t)-1 - receiver->stream_length)
        return -1;
    required = receiver->stream_length + needed;
    new_capacity = receiver->stream_capacity != 0u ? receiver->stream_capacity : 256u;
    while (new_capacity < required) {
        if (new_capacity > (size_t)-1 / 2u) {
            new_capacity = required;
            break;
        }
        new_capacity *= 2u;
    }

    new_data = (uint8_t *)realloc(receiver->stream_data, new_capacity);
    if (new_data == NULL)
        return -1;
    receiver->stream_data = new_data;
    receiver->stream_capacity = new_capacity;
    receiver->stream_head = 0u;
    return 0;
}

static int append_stream(sd_xq_receiver *receiver,
                         const uint8_t *data, size_t data_len) {
    if (data_len == 0u)
        return 0;
    if (data == NULL || grow_stream(receiver, data_len) != 0)
        return -1;
    memcpy(receiver->stream_data + receiver->stream_head +
               receiver->stream_length,
           data, data_len);
    receiver->stream_length += data_len;
    return 0;
}

static int grow_window(sd_xq_receiver *receiver, size_t required_distance) {
    size_t new_size = receiver->window_size;
    sd_xq_rx_slot *new_slots;
    uint8_t *new_bits;
    size_t new_bits_len;
    size_t i;

    while (new_size <= required_distance && new_size < SD_XQ_RX_MAX_WINDOW)
        new_size *= 2u;
    if (new_size > SD_XQ_RX_MAX_WINDOW)
        new_size = SD_XQ_RX_MAX_WINDOW;
    if (new_size <= required_distance)
        return -1;
    if (new_size == receiver->window_size)
        return 0;

    new_slots = (sd_xq_rx_slot *)calloc(new_size, sizeof(*new_slots));
    new_bits_len = new_size / 8u;
    new_bits = (uint8_t *)calloc(new_bits_len, 1u);
    if (new_slots == NULL || new_bits == NULL) {
        free(new_slots);
        free(new_bits);
        return -1;
    }

    for (i = 0; i < receiver->window_size; ++i) {
        sd_xq_rx_slot *old_slot = &receiver->slots[i];
        if (old_slot->occupied) {
            size_t index = (size_t)old_slot->sequence & (new_size - 1u);
            new_slots[index] = *old_slot;
            new_bits[index >> 3] |= (uint8_t)(1u << (index & 7u));
        }
    }

    free(receiver->slots);
    free(receiver->sack_bits);
    receiver->slots = new_slots;
    receiver->sack_bits = new_bits;
    receiver->sack_bits_len = new_bits_len;
    receiver->window_size = new_size;
    receiver->window_mask = new_size - 1u;
    return 0;
}

static void clear_slot(sd_xq_receiver *receiver, sd_xq_rx_slot *slot) {
    size_t index = (size_t)slot->sequence & receiver->window_mask;
    if (index < receiver->window_size)
        receiver->sack_bits[index >> 3] &=
            (uint8_t)~(uint8_t)(1u << (index & 7u));
    if (receiver->out_of_order_bytes >= slot->length)
        receiver->out_of_order_bytes -= slot->length;
    else
        receiver->out_of_order_bytes = 0u;
    if (receiver->out_of_order_count != 0u)
        receiver->out_of_order_count--;
    free(slot->data);
    memset(slot, 0, sizeof(*slot));
}

static int drain_contiguous(sd_xq_receiver *receiver) {
    for (;;) {
        size_t index = (size_t)receiver->next_expected & receiver->window_mask;
        sd_xq_rx_slot *slot = &receiver->slots[index];

        if (!slot->occupied || slot->sequence != receiver->next_expected)
            return 0;
        if (append_stream(receiver, slot->data, slot->length) != 0)
            return -1;
        receiver->next_expected = (uint16_t)(receiver->next_expected + 1u);
        clear_slot(receiver, slot);
    }
}

int sd_xq_receiver_init(sd_xq_receiver *receiver, uint16_t initial_sequence,
                        size_t max_out_of_order_bytes) {
    if (receiver == NULL)
        return -1;

    memset(receiver, 0, sizeof(*receiver));
    receiver->window_size = SD_XQ_RX_INITIAL_WINDOW;
    receiver->window_mask = SD_XQ_RX_INITIAL_WINDOW - 1u;
    receiver->sack_bits_len = SD_XQ_RX_INITIAL_WINDOW / 8u;
    receiver->slots = (sd_xq_rx_slot *)calloc(
        receiver->window_size, sizeof(*receiver->slots));
    receiver->sack_bits = (uint8_t *)calloc(receiver->sack_bits_len, 1u);
    if (receiver->slots == NULL || receiver->sack_bits == NULL) {
        sd_xq_receiver_destroy(receiver);
        return -1;
    }
    receiver->next_expected = initial_sequence;
    receiver->highest_seen = initial_sequence;
    receiver->sack_cursor = (uint16_t)(initial_sequence + 1u);
    receiver->max_out_of_order_bytes = max_out_of_order_bytes;
    return 0;
}

void sd_xq_receiver_destroy(sd_xq_receiver *receiver) {
    size_t i;
    if (receiver == NULL)
        return;
    for (i = 0; i < receiver->window_size; ++i)
        free(receiver->slots != NULL ? receiver->slots[i].data : NULL);
    free(receiver->slots);
    free(receiver->sack_bits);
    free(receiver->stream_data);
    memset(receiver, 0, sizeof(*receiver));
}

sd_xq_rx_result sd_xq_receiver_on_chunk(sd_xq_receiver *receiver,
                                        uint16_t sequence,
                                        const uint8_t *data, size_t data_len) {
    int32_t distance;
    size_t index;
    sd_xq_rx_slot *slot;

    if (receiver == NULL || (data_len != 0u && data == NULL))
        return SD_XQ_RX_DROPPED_BUFFER_LIMIT;

    distance = serial_diff(sequence, receiver->next_expected);
    if (distance < 0) {
        receiver->dropped_old_or_duplicate++;
        return SD_XQ_RX_DROPPED_OLD_OR_DUPLICATE;
    }

    if (distance == 0) {
        if (append_stream(receiver, data, data_len) != 0) {
            receiver->dropped_buffer_limit++;
            return SD_XQ_RX_DROPPED_BUFFER_LIMIT;
        }
        receiver->next_expected = (uint16_t)(receiver->next_expected + 1u);
        if (drain_contiguous(receiver) != 0) {
            receiver->dropped_buffer_limit++;
            return SD_XQ_RX_DROPPED_BUFFER_LIMIT;
        }
        return SD_XQ_RX_ACCEPTED_IN_ORDER;
    }

    if ((size_t)distance >= receiver->window_size &&
        grow_window(receiver, (size_t)distance) != 0) {
        receiver->dropped_out_of_window++;
        return SD_XQ_RX_DROPPED_OUT_OF_WINDOW;
    }

    index = (size_t)sequence & receiver->window_mask;
    slot = &receiver->slots[index];
    if (slot->occupied) {
        if (slot->sequence == sequence) {
            receiver->dropped_old_or_duplicate++;
            return SD_XQ_RX_DROPPED_OLD_OR_DUPLICATE;
        }
        receiver->dropped_out_of_window++;
        return SD_XQ_RX_DROPPED_OUT_OF_WINDOW;
    }

    if (receiver->max_out_of_order_bytes != 0u &&
        (data_len > receiver->max_out_of_order_bytes ||
         receiver->out_of_order_bytes >
             receiver->max_out_of_order_bytes - data_len)) {
        receiver->dropped_buffer_limit++;
        return SD_XQ_RX_DROPPED_BUFFER_LIMIT;
    }
    if (data_len > (size_t)-1 - receiver->out_of_order_bytes) {
        receiver->dropped_buffer_limit++;
        return SD_XQ_RX_RX_DROPPED_BUFFER_LIMIT;
    }

    slot->data = NULL;
    if (data_len != 0u) {
        slot->data = (uint8_t *)malloc(data_len);
        if (slot->data == NULL) {
            receiver->dropped_buffer_limit++;
            return SD_XQ_RX_DROPPED_BUFFER_LIMIT;
        }
        memcpy(slot->data, data, data_len);
    }
    slot->sequence = sequence;
    slot->length = data_len;
    slot->occupied = 1;
    receiver->sack_bits[index >> 3] |= (uint8_t)(1u << (index & 7u));
    receiver->out_of_order_count++;
    receiver->out_of_order_bytes += data_len;

    if (!receiver->have_highest_seen ||
        serial_diff(sequence, receiver->highest_seen) > 0) {
        receiver->highest_seen = sequence;
        receiver->have_highest_seen = 1;
    }
    return SD_XQ_RX_BUFFERED_OUT_OF_ORDER;
}

size_t sd_xq_receiver_read(sd_xq_receiver *receiver,
                           uint8_t *output, size_t output_capacity) {
    size_t count;
    if (receiver == NULL || output == NULL || output_capacity == 0u ||
        receiver->stream_length == 0u)
        return 0u;

    count = receiver->stream_length < output_capacity
                ? receiver->stream_length : output_capacity;
    memcpy(output, receiver->stream_data + receiver->stream_head, count);
    receiver->stream_head += count;
    receiver->stream_length -= count;
    if (receiver->stream_length == 0u)
        receiver->stream_head = 0u;
    return count;
}

int sd_xq_receiver_append_sack(sd_xq_receiver *receiver,
                               size_t max_bitmap_bytes,
                               uint16_t *sack_base,
                               uint8_t *bitmap,
                               size_t bitmap_capacity,
                               size_t *bitmap_length) {
    size_t byte_limit;
    size_t bytes_needed;
    size_t bit_count;
    size_t i;
    uint16_t start;
    int32_t highest_distance;
    int32_t cursor_after_expected;
    int32_t cursor_after_highest;

    if (receiver == NULL || sack_base == NULL || bitmap == NULL ||
        bitmap_length == NULL)
        return -1;
    *bitmap_length = 0u;
    if (receiver->out_of_order_count == 0u || max_bitmap_bytes == 0u ||
        !receiver->have_highest_seen)
        return 0;

    byte_limit = max_bitmap_bytes > 255u ? 255u : max_bitmap_bytes;
    highest_distance = serial_diff(receiver->highest_seen,
                                   receiver->next_expected);
    if (highest_distance <= 0)
        return 0;

    start = (uint16_t)(receiver->next_expected + 1u);
    if ((size_t)highest_distance > byte_limit * 8u) {
        cursor_after_expected =
            serial_diff(receiver->sack_cursor, receiver->next_expected) - 1;
        cursor_after_highest =
            serial_diff(receiver->sack_cursor, receiver->highest_seen) - 1;
        if (cursor_after_expected > 0 && cursor_after_highest <= 0)
            start = receiver->sack_cursor;
    }

    bit_count = (size_t)serial_diff(receiver->highest_seen, start) + 1u;
    if (bit_count == 0u)
        return 0;
    bytes_needed = (bit_count + 7u) / 8u;
    if (bytes_needed > byte_limit)
        bytes_needed = byte_limit;
    if (bytes_needed > bitmap_capacity)
        return -1;

    memset(bitmap, 0, bytes_needed);
    for (i = 0; i < bytes_needed * 8u; ++i) {
        uint16_t sequence = (uint16_t)(start + (uint16_t)i);
        size_t index = (size_t)sequence & receiver->window_mask;
        const sd_xq_rx_slot *slot = &receiver->slots[index];
        if (slot->occupied && slot->sequence == sequence)
            bitmap[i >> 3] |= (uint8_t)(1u << (i & 7u));
    }

    *sack_base = start;
    *bitmap_length = bytes_needed;
    receiver->sack_cursor =
        (uint16_t)(start + (uint16_t)(bytes_needed * 8u));
    return 1;
}
