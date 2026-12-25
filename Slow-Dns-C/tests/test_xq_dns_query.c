#include "xq_dns_query.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static void test_exact_engineb_dns_query(void) {
    static const char payload[] = "ABCD";
    static const uint8_t domain_suffix[] = {
        3u, 'n', 's', '1',
        7u, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
        3u, 'n', 'e', 't',
        0u
    };
    static const uint8_t expected[] = {
        /* DNS header: ID=0x1234, RD=1, QDCOUNT=1, ARCOUNT=1. */
        0x12u, 0x34u, 0x01u, 0x00u,
        0x00u, 0x01u, 0x00u, 0x00u,
        0x00u, 0x00u, 0x00u, 0x01u,

        /* QNAME: Base32 payload, Engine B's "0" label, configured suffix. */
        4u, 'A', 'B', 'C', 'D',
        1u, '0',
        3u, 'n', 's', '1',
        7u, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
        3u, 'n', 'e', 't',
        0u,

        /* QTYPE=TXT (16), QCLASS=IN (1). */
        0x00u, 0x10u, 0x00u, 0x01u,

        /* Empty EDNS OPT: TYPE=41, UDP payload size=4096, zero TTL/RDLEN. */
        0x00u, 0x00u, 0x29u, 0x10u, 0x00u,
        0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u
    };
    uint8_t output[282];
    size_t output_len = 0u;

    assert(sd_xq_dns_query_build(0x1234u, 16u,
                                 payload, sizeof(payload) - 1u,
                                 domain_suffix, sizeof(domain_suffix),
                                 output, sizeof(output), &output_len) == 0);
    assert(output_len == sizeof(expected));
    assert(memcmp(output, expected, sizeof(expected)) == 0);
}

static void test_all_native_qtypes_and_transaction_id_bytes(void) {
    static const uint16_t qtypes[] = {
        16u, 10u, 2u, 5u, 15u, 33u, 1u,
        28u, 64u, 65u, 52u, 44u, 37u, 61u
    };
    static const uint8_t suffix[] = {3u, 'c', 'o', 'm', 0u};
    uint8_t packet[282];
    size_t packet_len = 0u;
    size_t i;

    for (i = 0u; i < sizeof(qtypes) / sizeof(qtypes[0]); ++i) {
        assert(sd_xq_dns_query_build(0xffffu, qtypes[i], "ABCD", 4u,
                                     suffix, sizeof(suffix),
                                     packet, sizeof(packet), &packet_len) == 0);
        assert(packet[0] == 0xffu && packet[1] == 0xffu);
        assert(packet[2] == 0x01u && packet[3] == 0x00u);
        assert(packet[packet_len - 15u] == (uint8_t)(qtypes[i] >> 8));
        assert(packet[packet_len - 14u] == (uint8_t)qtypes[i]);
        assert(packet[packet_len - 13u] == 0x00u);
        assert(packet[packet_len - 12u] == 0x01u);
    }
}

static void test_engineb_auto_query_uses_unpadded_base32(void) {
    static const uint8_t suffix[] = {
        3u, 'n', 's', '1',
        7u, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
        3u, 'n', 'e', 't',
        0u
    };
    static const char expected_label[] = "aaaqeayeaudaocajbifqydiob4ia";
    uint8_t random_bytes[17];
    uint8_t packet[282];
    uint8_t expected_qname[255];
    size_t packet_len = 0u;
    size_t expected_qname_len = 0u;
    size_t i;
    const uint16_t qtypes[] = {16u, 10u};

    for (i = 0u; i < sizeof(random_bytes); ++i)
        random_bytes[i] = (uint8_t)i;

    for (i = 0u; i < sizeof(qtypes) / sizeof(qtypes[0]); ++i) {
        size_t question_offset;

        assert(sd_xq_dns_auto_query_build(
                   random_bytes, qtypes[i], suffix, sizeof(suffix),
                   packet, sizeof(packet), &packet_len,
                   expected_qname, sizeof(expected_qname),
                   &expected_qname_len) == 0);

        assert(expected_qname[0] == 28u);
        assert(expected_qname_len == 1u + 28u + sizeof(suffix));
        assert(memcmp(expected_qname + 1u, expected_label, 28u) == 0);
        assert(memcmp(expected_qname + 29u, suffix, sizeof(suffix)) == 0);
        for (size_t j = 0u; j < 28u; ++j)
            assert(expected_qname[1u + j] != (uint8_t)'=');

        assert(packet[0] == random_bytes[0]);
        assert(packet[1] == random_bytes[1]);
        assert(packet[2] == 0x01u && packet[3] == 0x00u);
        assert(packet[4] == 0x00u && packet[5] == 0x01u);
        assert(packet[10] == 0x00u && packet[11] == 0x01u);
        assert(memcmp(packet + 12u, expected_qname, expected_qname_len) == 0);

        question_offset = 12u + expected_qname_len;
        assert(packet[question_offset] == (uint8_t)(qtypes[i] >> 8));
        assert(packet[question_offset + 1u] == (uint8_t)qtypes[i]);
        assert(packet[question_offset + 2u] == 0x00u);
        assert(packet[question_offset + 3u] == 0x01u);
        assert(packet[packet_len - 11u] == 0x00u);
        assert(packet[packet_len - 10u] == 0x00u);
        assert(packet[packet_len - 9u] == 0x29u);
        assert(packet[packet_len - 8u] == 0x04u);
        assert(packet[packet_len - 7u] == 0xd0u);
        assert(packet[packet_len - 6u] == 0x00u);
        assert(packet[packet_len - 5u] == 0x00u);
        assert(packet[packet_len - 4u] == 0x00u);
        assert(packet[packet_len - 3u] == 0x00u);
        assert(packet[packet_len - 2u] == 0x00u);
        assert(packet[packet_len - 1u] == 0x00u);
    }
}

static void test_reject_invalid_inputs_and_capacity(void) {
    static const uint8_t valid_suffix[] = {2u, 'i', 'd', 0u};
    static const uint8_t malformed_suffix[] = {2u, 'i', 'd'};
    uint8_t packet[282];
    size_t packet_len = 77u;

    assert(sd_xq_dns_query_build(1u, 0u, "ABCD", 4u,
                                 valid_suffix, sizeof(valid_suffix),
                                 packet, sizeof(packet), &packet_len) != 0);
    assert(packet_len == 77u);
    assert(sd_xq_dns_query_build(1u, 16u, "ABCD", 4u,
                                 malformed_suffix, sizeof(malformed_suffix),
                                 packet, sizeof(packet), &packet_len) != 0);
    assert(sd_xq_dns_query_build(1u, 16u, "abcd", 4u,
                                 valid_suffix, sizeof(valid_suffix),
                                 packet, sizeof(packet), &packet_len) != 0);
    assert(sd_xq_dns_query_build(1u, 16u, "ABCD", 4u,
                                 valid_suffix, sizeof(valid_suffix),
                                 packet, 37u, &packet_len) != 0);
    assert(sd_xq_dns_query_build(1u, 16u, "ABCD", 4u,
                                 valid_suffix, sizeof(valid_suffix),
                                 packet, sizeof(packet), NULL) != 0);
    assert(sd_xq_dns_query_build(1u, 16u, NULL, 4u,
                                 valid_suffix, sizeof(valid_suffix),
                                 packet, sizeof(packet), &packet_len) != 0);
}

int main(void) {
    test_exact_engineb_dns_query();
    test_all_native_qtypes_and_transaction_id_bytes();
    test_engineb_auto_query_uses_unpadded_base32();
    test_reject_invalid_inputs_and_capacity();
    puts("Engine B XQ DNS query packet tests: PASS");
    return 0;
}
