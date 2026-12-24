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
    test_reject_invalid_inputs_and_capacity();
    puts("Engine B XQ DNS query packet tests: PASS");
    return 0;
}
