#include "xq_packet.h"

#include <string.h>

static uint16_t read_be16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static void write_be16(uint8_t *p, uint16_t value) {
    p[0] = (uint8_t)(value >> 8);
    p[1] = (uint8_t)value;
}

int sd_xq_packet_parse(const uint8_t *wire, size_t wire_len,
                       sd_xq_packet *packet) {
    sd_xq_packet parsed;
    size_t offset = 0;

    if (wire == NULL || packet == NULL || wire_len < 3u)
        return -1;

    memset(&parsed, 0, sizeof(parsed));
    parsed.flags = wire[offset++];
    if ((parsed.flags & SD_XQ_FLAG_RESERVED) != 0u)
        return -1;

    if ((parsed.flags & SD_XQ_FLAG_COUNTER) != 0u) {
        if (wire_len - offset < 2u)
            return -1;
        parsed.counter = read_be16(wire + offset);
        offset += 2u;
    }

    /* Every recovered packet contains a cumulative ACK field. */
    if (wire_len - offset < 2u)
        return -1;
    parsed.cumulative_ack = read_be16(wire + offset);
    offset += 2u;

    if ((parsed.flags & SD_XQ_FLAG_SACK) != 0u) {
        if (wire_len - offset < 3u)
            return -1;
        parsed.sack_len = wire[offset++];
        parsed.sack_base = read_be16(wire + offset);
        offset += 2u;
        if (parsed.sack_len > wire_len - offset)
            return -1;
        parsed.sack_bitmap = wire + offset;
        offset += parsed.sack_len;
    }

    if ((parsed.flags & SD_XQ_FLAG_DATA) != 0u) {
        if (wire_len - offset < 2u)
            return -1;
        parsed.data_sequence = read_be16(wire + offset);
        offset += 2u;
        parsed.data = wire + offset;
        parsed.data_len = wire_len - offset;
        offset = wire_len;
    }

    /* No unparsed trailer is valid on ACK/control-only packets. */
    if (offset != wire_len)
        return -1;

    *packet = parsed;
    return 0;
}

int sd_xq_packet_build(const sd_xq_packet *packet,
                       uint8_t *wire, size_t wire_capacity,
                       size_t *wire_len) {
    size_t required = 3u;
    size_t offset = 0;

    if (packet == NULL || wire == NULL || wire_len == NULL ||
        (packet->flags & SD_XQ_FLAG_RESERVED) != 0u)
        return -1;

    if ((packet->flags & SD_XQ_FLAG_COUNTER) != 0u) {
        if (required > (size_t)-1 - 2u)
            return -1;
        required += 2u;
    }

    if ((packet->flags & SD_XQ_FLAG_SACK) != 0u) {
        if (packet->sack_len > 255u ||
            (packet->sack_len != 0u && packet->sack_bitmap == NULL) ||
            packet->sack_len > (size_t)-1 - required - 3u)
            return -1;
        required += 3u + packet->sack_len;
    } else if (packet->sack_len != 0u || packet->sack_bitmap != NULL) {
        return -1;
    }

    if ((packet->flags & SD_XQ_FLAG_DATA) != 0u) {
        if (packet->data_len != 0u && packet->data == NULL)
            return -1;
        if (packet->data_len > (size_t)-1 - required - 2u)
            return -1;
        required += 2u + packet->data_len;
    } else if (packet->data_len != 0u || packet->data != NULL) {
        return -1;
    }

    if (wire_capacity < required)
        return -1;

    wire[offset++] = packet->flags;
    if ((packet->flags & SD_XQ_FLAG_COUNTER) != 0u) {
        write_be16(wire + offset, packet->counter);
        offset += 2u;
    }
    write_be16(wire + offset, packet->cumulative_ack);
    offset += 2u;

    if ((packet->flags & SD_XQ_FLAG_SACK) != 0u) {
        wire[offset++] = (uint8_t)packet->sack_len;
        write_be16(wire + offset, packet->sack_base);
        offset += 2u;
        if (packet->sack_len != 0u) {
            memcpy(wire + offset, packet->sack_bitmap, packet->sack_len);
            offset += packet->sack_len;
        }
    }

    if ((packet->flags & SD_XQ_FLAG_DATA) != 0u) {
        write_be16(wire + offset, packet->data_sequence);
        offset += 2u;
        if (packet->data_len != 0u) {
            memcpy(wire + offset, packet->data, packet->data_len);
            offset += packet->data_len;
        }
    }

    *wire_len = offset;
    return 0;
}
