#include "xq_carrier.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static void test_native_mask_vector(void) {
    static const uint8_t original[17] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10
    };
    static const uint8_t expected[17] = {
        0x4a, 0x41, 0xb6, 0x04, 0xc9, 0x4b, 0xb2, 0xfe,
        0xe4, 0xde, 0x04, 0x39, 0x4d, 0x4e, 0xd6, 0x38,
        0xb2
    };
    uint8_t actual[sizeof(original)];

    memcpy(actual, original, sizeof(actual));
    assert(sd_xq_carrier_mask(0x34u, actual, sizeof(actual)) == 0);
    assert(memcmp(actual, expected, sizeof(actual)) == 0);

    /* The XOR stream is symmetric and can be applied again to recover input. */
    assert(sd_xq_carrier_mask(0x34u, actual, sizeof(actual)) == 0);
    assert(memcmp(actual, original, sizeof(actual)) == 0);
}

static void test_unpadded_base32_carrier_vector(void) {
    static const uint8_t client_id[SD_XQ_CARRIER_CLIENT_ID_LEN] = {
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef
    };
    static const uint8_t packet[17] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10
    };
    static const char expected[] =
        "AERUKZ4JVPG66NCKIG3AJSKLWL7OJXQEHFGU5VRYWI";
    char encoded[sizeof(expected) + 4u];
    size_t encoded_len = 0u;

    assert(sd_xq_carrier_encode(client_id, 0x1234u,
                                packet, sizeof(packet),
                                encoded, sizeof(encoded),
                                &encoded_len) == 0);
    assert(encoded_len == sizeof(expected) - 1u);
    assert(strcmp(encoded, expected) == 0);
    assert(strchr(encoded, '=') == NULL);
}

static void test_empty_packet_and_low_byte_seed(void) {
    static const uint8_t client_id[SD_XQ_CARRIER_CLIENT_ID_LEN] = {
        0, 1, 2, 3, 4, 5, 6, 7
    };
    char encoded_a[64], encoded_b[64];
    size_t len_a = 0u, len_b = 0u;

    assert(sd_xq_carrier_encode(client_id, 0x0034u, NULL, 0u,
                                encoded_a, sizeof(encoded_a), &len_a) == 0);
    assert(sd_xq_carrier_encode(client_id, 0x1234u, NULL, 0u,
                                encoded_b, sizeof(encoded_b), &len_b) == 0);
    assert(len_a == 15u);
    assert(len_b == 15u);
    assert(strcmp(encoded_a, encoded_b) == 0);
}

static void test_invalid_arguments_and_capacity(void) {
    static const uint8_t client_id[SD_XQ_CARRIER_CLIENT_ID_LEN] = {0};
    static const uint8_t one_byte[] = {0x5a};
    char encoded[64];
    size_t encoded_len = 123u;

    assert(sd_xq_carrier_mask(1u, NULL, 0u) == 0);
    assert(sd_xq_carrier_mask(1u, NULL, 1u) != 0);
    assert(sd_xq_carrier_encode(NULL, 1u, NULL, 0u,
                                encoded, sizeof(encoded), &encoded_len) != 0);
    assert(sd_xq_carrier_encode(client_id, 1u, one_byte, 1u,
                                NULL, sizeof(encoded), &encoded_len) != 0);
    assert(sd_xq_carrier_encode(client_id, 1u, NULL, 1u,
                                encoded, sizeof(encoded), &encoded_len) != 0);
    assert(sd_xq_carrier_encode(client_id, 1u, one_byte, sizeof(one_byte),
                                encoded, 10u, &encoded_len) != 0);
    assert(sd_xq_carrier_encode(client_id, 1u, one_byte, sizeof(one_byte),
                                encoded, sizeof(encoded), NULL) != 0);
}

int main(void) {
    test_native_mask_vector();
    test_unpadded_base32_carrier_vector();
    test_empty_packet_and_low_byte_seed();
    test_invalid_arguments_and_capacity();
    puts("Engine B XQ DNS carrier codec tests: PASS");
    return 0;
}
