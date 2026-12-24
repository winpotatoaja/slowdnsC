#include "xq_carrier.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* Constants and word order match the native ARM64 xq.Mask path. */
static uint64_t sd_xq_splitmix64_next(uint64_t *state) {
    uint64_t z;

    *state += UINT64_C(0x9e3779b97f4a7c15);
    z = *state;
    z = (z ^ (z >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
    z = (z ^ (z >> 27)) * UINT64_C(0x94d049bb133111eb);
    return z ^ (z >> 31);
}

static uint64_t sd_xq_load_le64(const uint8_t *src) {
    uint64_t value = 0u;
    size_t i;

    for (i = 0u; i < 8u; ++i) {
        value |= (uint64_t)src[i] << (i * 8u);
    }
    return value;
}

static void sd_xq_store_le64(uint8_t *dst, uint64_t value) {
    size_t i;

    for (i = 0u; i < 8u; ++i) {
        dst[i] = (uint8_t)(value >> (i * 8u));
    }
}

int sd_xq_carrier_mask(uint8_t seed, uint8_t *data, size_t data_len) {
    uint64_t state = (uint64_t)seed;
    size_t offset = 0u;

    if (data == NULL && data_len != 0u) {
        return -1;
    }

    while (data_len - offset >= 8u) {
        uint64_t word = sd_xq_load_le64(data + offset);
        word ^= sd_xq_splitmix64_next(&state);
        sd_xq_store_le64(data + offset, word);
        offset += 8u;
    }

    if (offset < data_len) {
        uint64_t mask = sd_xq_splitmix64_next(&state);
        size_t i = 0u;

        while (offset < data_len) {
            data[offset] ^= (uint8_t)(mask >> (i * 8u));
            ++offset;
            ++i;
        }
    }

    return 0;
}

static size_t sd_xq_base32_unpadded_len(size_t input_len) {
    /* The caller has already checked that input_len * 8 + 4 cannot overflow. */
    return (input_len * 8u + 4u) / 5u;
}

static void sd_xq_base32_encode(const uint8_t *input, size_t input_len,
                                char *output) {
    static const char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    uint32_t accumulator = 0u;
    unsigned int bit_count = 0u;
    size_t in_pos;
    size_t out_pos = 0u;

    for (in_pos = 0u; in_pos < input_len; ++in_pos) {
        accumulator = (accumulator << 8) | input[in_pos];
        bit_count += 8u;

        while (bit_count >= 5u) {
            bit_count -= 5u;
            output[out_pos++] = alphabet[(accumulator >> bit_count) & 0x1fu];
        }
    }

    if (bit_count != 0u) {
        output[out_pos++] = alphabet[(accumulator << (5u - bit_count)) & 0x1fu];
    }
}

int sd_xq_carrier_encode(const uint8_t client_id[SD_XQ_CARRIER_CLIENT_ID_LEN],
                         uint16_t dns_transaction_id,
                         const uint8_t *packet, size_t packet_len,
                         char *output, size_t output_capacity,
                         size_t *output_len) {
    const size_t prefix_len =
        SD_XQ_CARRIER_CLIENT_ID_LEN + SD_XQ_CARRIER_SEED_LEN;
    size_t raw_len;
    size_t encoded_len;
    uint8_t *raw;
    uint8_t seed;

    if (client_id == NULL || output == NULL || output_len == NULL ||
        (packet == NULL && packet_len != 0u)) {
        return -1;
    }
    if (packet_len > SIZE_MAX - prefix_len) {
        return -1;
    }

    raw_len = prefix_len + packet_len;
    if (raw_len > (SIZE_MAX - 4u) / 8u) {
        return -1;
    }

    encoded_len = sd_xq_base32_unpadded_len(raw_len);
    if (output_capacity <= encoded_len) {
        return -1;
    }

    raw = (uint8_t *)malloc(raw_len == 0u ? 1u : raw_len);
    if (raw == NULL) {
        return -1;
    }

    seed = (uint8_t)(dns_transaction_id & 0xffu);
    memcpy(raw, client_id, SD_XQ_CARRIER_CLIENT_ID_LEN);
    raw[SD_XQ_CARRIER_CLIENT_ID_LEN] = seed;
    if (packet_len != 0u) {
        memcpy(raw + prefix_len, packet, packet_len);
        if (sd_xq_carrier_mask(seed, raw + prefix_len, packet_len) != 0) {
            free(raw);
            return -1;
        }
    }

    sd_xq_base32_encode(raw, raw_len, output);
    output[encoded_len] = '\0';
    *output_len = encoded_len;

    free(raw);
    return 0;
}
