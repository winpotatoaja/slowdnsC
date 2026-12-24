#include "xq_qname.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static void test_single_payload_label_and_suffix(void) {
    static const char payload[] = "AERUKZ4JVPG66NCKIG3AJSKLWL7OJXQEHFGU5VRYWI";
    static const uint8_t suffix[] = {
        3u, 'n', 's', '1',
        6u, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
        3u, 'n', 'e', 't',
        0u
    };
    static const uint8_t expected[] = {
        42u,
        'A','E','R','U','K','Z','4','J','V','P','G','6','6','N','C','K',
        'I','G','3','A','J','S','K','L','W','L','7','O','J','X','Q','E',
        'H','F','G','U','5','V','R','Y','W','I',
        3u, 'n','s','1',
        6u, 'e','x','a','m','p','l','e',
        3u, 'n','e','t',
        0u
    };
    uint8_t output[255];
    size_t output_len = 0u;

    assert(sd_xq_qname_build(payload, sizeof(payload) - 1u,
                             suffix, sizeof(suffix),
                             output, sizeof(output), &output_len) == 0);
    assert(output_len == sizeof(expected));
    assert(memcmp(output, expected, sizeof(expected)) == 0);
}

static void test_payload_is_split_into_63_octet_labels(void) {
    char payload[130];
    static const uint8_t suffix[] = {3u, 'c','o','m', 0u};
    uint8_t output[255];
    size_t output_len = 0u;
    size_t i;

    for (i = 0u; i < 129u; ++i) {
        payload[i] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"[i % 32u];
    }
    payload[129] = '\0';

    assert(sd_xq_qname_build(payload, 129u, suffix, sizeof(suffix),
                             output, sizeof(output), &output_len) == 0);
    assert(output[0] == 63u);
    assert(output[64] == 63u);
    assert(output[128] == 3u);
    assert(output[132] == 3u);
    assert(output[136] == 0u);
    assert(output_len == 137u);
}

static void test_exact_255_byte_dns_name_limit(void) {
    char payload[249];
    uint8_t suffix[5] = {3u, 'c','o','m', 0u};
    uint8_t output[255];
    size_t output_len = 0u;
    size_t i;

    /* 249-byte payload => 4 labels => 253 bytes; suffix would exceed limit. */
    for (i = 0u; i < 248u; ++i) {
        payload[i] = 'A';
    }
    payload[248] = '\0';

    assert(sd_xq_qname_build(payload, 248u, suffix, sizeof(suffix),
                             output, sizeof(output), &output_len) != 0);
    assert(sd_xq_qname_build(payload, 248u, suffix, sizeof(suffix),
                             output, 254u, &output_len) != 0);
}

static void test_invalid_payload_suffix_and_capacity(void) {
    static const uint8_t valid_suffix[] = {2u, 'i','d', 0u};
    static const uint8_t missing_root[] = {2u, 'i','d'};
    static const uint8_t trailing_after_root[] = {2u, 'i','d', 0u, 1u, 'x'};
    static const uint8_t overlong_label[] = {64u};
    static const uint8_t compression_pointer[] = {0xc0u, 0x0cu};
    uint8_t output[255];
    size_t output_len = 99u;

    assert(sd_xq_qname_build("ABCD", 4u, valid_suffix, sizeof(valid_suffix),
                             output, sizeof(output), &output_len) == 0);
    assert(sd_xq_qname_build("ABCD=", 5u, valid_suffix, sizeof(valid_suffix),
                             output, sizeof(output), &output_len) != 0);
    assert(sd_xq_qname_build("abcd", 4u, valid_suffix, sizeof(valid_suffix),
                             output, sizeof(output), &output_len) != 0);
    assert(sd_xq_qname_build("", 0u, valid_suffix, sizeof(valid_suffix),
                             output, sizeof(output), &output_len) != 0);
    assert(sd_xq_qname_build("ABCD", 4u, missing_root, sizeof(missing_root),
                             output, sizeof(output), &output_len) != 0);
    assert(sd_xq_qname_build("ABCD", 4u, trailing_after_root,
                             sizeof(trailing_after_root),
                             output, sizeof(output), &output_len) != 0);
    assert(sd_xq_qname_build("ABCD", 4u, overlong_label,
                             sizeof(overlong_label),
                             output, sizeof(output), &output_len) != 0);
    assert(sd_xq_qname_build("ABCD", 4u, compression_pointer,
                             sizeof(compression_pointer),
                             output, sizeof(output), &output_len) != 0);
    assert(sd_xq_qname_build("ABCD", 4u, valid_suffix, sizeof(valid_suffix),
                             output, 7u, &output_len) != 0);
    assert(sd_xq_qname_build(NULL, 4u, valid_suffix, sizeof(valid_suffix),
                             output, sizeof(output), &output_len) != 0);
    assert(sd_xq_qname_build("ABCD", 4u, valid_suffix, sizeof(valid_suffix),
                             output, sizeof(output), NULL) != 0);
}

int main(void) {
    test_single_payload_label_and_suffix();
    test_payload_is_split_into_63_octet_labels();
    test_exact_255_byte_dns_name_limit();
    test_invalid_payload_suffix_and_capacity();
    puts("Engine B XQ DNS QNAME tests: PASS");
    return 0;
}
