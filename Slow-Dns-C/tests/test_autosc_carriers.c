#include "autosc_carriers.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum {
    QTYPE_A = 1, QTYPE_AAAA = 28, QTYPE_CERT = 37, QTYPE_HTTPS = 65,
    QTYPE_OPENPGPKEY = 61, QTYPE_SSHFP = 44, QTYPE_SVCB = 64, QTYPE_TLSA = 52
};

static void round_trip(uint16_t type, const uint8_t *expected_rdata,
                       size_t expected_len) {
    static const uint8_t input[] = {'D','N','S','T','T'};
    autosc_rr_record *records = NULL;
    uint8_t *output = NULL;
    size_t count = 0, output_len = 0;

    assert(autosc_carrier_encode_answers(type, input, sizeof(input), 60,
                                         &records, &count) == 0);
    assert(count == 1 && records[0].type == type);
    assert(records[0].class_code == AUTOSC_DNS_CLASS_IN);
    assert(records[0].ttl == 60 && records[0].rdlength == expected_len);
    assert(memcmp(records[0].rdata, expected_rdata, expected_len) == 0);
    assert(autosc_carrier_decode_answers(type, records, count,
                                         &output, &output_len) == 0);
    assert(output_len == sizeof(input));
    assert(memcmp(output, input, sizeof(input)) == 0);
    free(output);
    autosc_carrier_free_records(records, count);
}

static void test_golden_vectors(void) {
    static const uint8_t a0[] = {0x00,0x00,0x05,0x44};
    static const uint8_t a1[] = {0x01,0x4e,0x53,0x54};
    static const uint8_t a2[] = {0x02,0x54,0x00,0x00};
    static const uint8_t aaaa[] = {
        0x00,0x00,0x05,0x44,0x4e,0x53,0x54,0x54,
        0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    };
    static const uint8_t opaque[] = {'D','N','S','T','T'};
    static const uint8_t svcb[] = {
        0x00,0x01,0x00,0xff,0x00,0x00,0x05,'D','N','S','T','T'
    };
    static const uint8_t input[] = {'D','N','S','T','T'};
    autosc_rr_record *records = NULL;
    size_t count = 0;

    assert(autosc_carrier_encode_answers(QTYPE_A, input, sizeof(input), 60,
                                         &records, &count) == 0);
    assert(count == 3);
    assert(records[0].rdlength == sizeof(a0) &&
           memcmp(records[0].rdata, a0, sizeof(a0)) == 0);
    assert(records[1].rdlength == sizeof(a1) &&
           memcmp(records[1].rdata, a1, sizeof(a1)) == 0);
    assert(records[2].rdlength == sizeof(a2) &&
           memcmp(records[2].rdata, a2, sizeof(a2)) == 0);
    autosc_carrier_free_records(records, count);

    round_trip(QTYPE_AAAA, aaaa, sizeof(aaaa));
    round_trip(QTYPE_CERT, opaque, sizeof(opaque));
    round_trip(QTYPE_SSHFP, opaque, sizeof(opaque));
    round_trip(QTYPE_TLSA, opaque, sizeof(opaque));
    round_trip(QTYPE_OPENPGPKEY, opaque, sizeof(opaque));
    round_trip(QTYPE_SVCB, svcb, sizeof(svcb));
    round_trip(QTYPE_HTTPS, svcb, sizeof(svcb));
}

static void test_fragment_order_and_duplicates(void) {
    static const uint8_t input[] = {'D','N','S','T','T'};
    autosc_rr_record *records = NULL, reordered[4];
    uint8_t *output = NULL;
    size_t count = 0, output_len = 0;

    assert(autosc_carrier_encode_answers(QTYPE_A, input, sizeof(input), 1,
                                         &records, &count) == 0);
    assert(count == 3);
    reordered[0] = records[2];
    reordered[1] = records[0];
    reordered[2] = records[1];
    reordered[3] = records[1]; /* Exact duplicate is ignored. */
    assert(autosc_carrier_decode_answers(QTYPE_A, reordered, 4,
                                         &output, &output_len) == 0);
    assert(output_len == sizeof(input) &&
           memcmp(output, input, sizeof(input)) == 0);
    free(output);
    output = NULL;

    reordered[3].rdata = malloc(reordered[3].rdlength);
    assert(reordered[3].rdata != NULL);
    memcpy(reordered[3].rdata, reordered[2].rdata, reordered[3].rdlength);
    reordered[3].rdata[1] ^= 0xff; /* Conflicting duplicate is rejected. */
    assert(autosc_carrier_decode_answers(QTYPE_A, reordered, 4,
                                         &output, &output_len) != 0);
    free(reordered[3].rdata);

    reordered[0] = records[1];
    reordered[1] = records[2]; /* Missing index zero. */
    assert(autosc_carrier_decode_answers(QTYPE_A, reordered, 2,
                                         &output, &output_len) != 0);
    reordered[0] = records[0];
    reordered[1] = records[1];
    reordered[1].rdlength--;
    assert(autosc_carrier_decode_answers(QTYPE_A, reordered, 2,
                                         &output, &output_len) != 0);
    reordered[1] = records[1];
    reordered[1].class_code = 3;
    assert(autosc_carrier_decode_answers(QTYPE_A, reordered, 2,
                                         &output, &output_len) != 0);
    autosc_carrier_free_records(records, count);
}

static void test_empty_and_capacity_edges(void) {
    autosc_rr_record *records = NULL;
    uint8_t *buffer = malloc(3839u), *output = NULL;
    size_t count = 0, output_len = 0;
    assert(buffer != NULL);
    memset(buffer, 0x5a, 3839u);

    assert(autosc_carrier_encode_answers(QTYPE_A, NULL, 0, 1,
                                         &records, &count) == 0);
    assert(count == 1 && records[0].rdlength == 4);
    assert(records[0].rdata[0] == 0 &&
           records[0].rdata[1] == 0 &&
           records[0].rdata[2] == 0);
    assert(autosc_carrier_decode_answers(QTYPE_A, records, count,
                                         &output, &output_len) == 0);
    assert(output_len == 0);
    free(output);
    autosc_carrier_free_records(records, count);

    assert(autosc_carrier_encode_answers(QTYPE_A, buffer, 766u, 1,
                                         &records, &count) == 0);
    assert(count == 256u);
    autosc_carrier_free_records(records, count);
    assert(autosc_carrier_encode_answers(QTYPE_A, buffer, 767u, 1,
                                         &records, &count) != 0);

    assert(autosc_carrier_encode_answers(QTYPE_AAAA, buffer, 3838u, 1,
                                         &records, &count) == 0);
    assert(count == 256u);
    autosc_carrier_free_records(records, count);
    assert(autosc_carrier_encode_answers(QTYPE_AAAA, buffer, 3839u, 1,
                                         &records, &count) != 0);
    free(buffer);
}

static void test_invalid_svcb_and_registry(void) {
    static const uint8_t input[] = {'x'};
    const uint16_t supported[] = {
        QTYPE_A, QTYPE_AAAA, QTYPE_CERT, QTYPE_HTTPS,
        QTYPE_OPENPGPKEY, QTYPE_SSHFP, QTYPE_SVCB, QTYPE_TLSA
    };
    autosc_rr_record *records = NULL;
    uint8_t *saved, *output = NULL;
    size_t count = 0, saved_len, output_len = 0, i;

    for (i = 0; i < sizeof(supported) / sizeof(supported[0]); ++i) {
        assert(autosc_carrier_is_supported(supported[i]));
        assert(strcmp(autosc_carrier_name(supported[i]), "UNKNOWN") != 0);
    }
    assert(!autosc_carrier_is_supported(2));
    assert(!autosc_carrier_is_supported(5));
    assert(!autosc_carrier_is_supported(10));
    assert(!autosc_carrier_is_supported(15));
    assert(!autosc_carrier_is_supported(16));
    assert(!autosc_carrier_is_supported(33));

    assert(autosc_carrier_encode_answers(QTYPE_SVCB, input, sizeof(input), 1,
                                         &records, &count) == 0);
    saved = records[0].rdata;
    saved_len = records[0].rdlength;

    records[0].rdata = malloc(saved_len);
    assert(records[0].rdata != NULL);
    memcpy(records[0].rdata, saved, saved_len);
    records[0].rdata[1] = 0; /* Invalid priority. */
    assert(autosc_carrier_decode_answers(QTYPE_SVCB, records, count,
                                         &output, &output_len) != 0);
    free(records[0].rdata);

    records[0].rdata = malloc(saved_len);
    assert(records[0].rdata != NULL);
    memcpy(records[0].rdata, saved, saved_len);
    records[0].rdata[3] = 0; /* Wrong SvcParam key. */
    assert(autosc_carrier_decode_answers(QTYPE_SVCB, records, count,
                                         &output, &output_len) != 0);
    free(records[0].rdata);

    records[0].rdata = malloc(saved_len);
    assert(records[0].rdata != NULL);
    memcpy(records[0].rdata, saved, saved_len);
    records[0].rdata[6]++; /* Inconsistent SvcParam length. */
    assert(autosc_carrier_decode_answers(QTYPE_SVCB, records, count,
                                         &output, &output_len) != 0);
    free(records[0].rdata);

    records[0].rdata = saved;
    autosc_carrier_free_records(records, count);
}

int main(void) {
    test_golden_vectors();
    test_fragment_order_and_duplicates();
    test_empty_and_capacity_edges();
    test_invalid_svcb_and_registry();
    puts("AutoSC response carrier codec tests: PASS");
    return 0;
}
