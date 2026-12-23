#include "autosc_dns.h"
#include "autosc_carriers.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum {
    QTYPE_A = 1, QTYPE_AAAA = 28, QTYPE_CERT = 37, QTYPE_HTTPS = 65,
    QTYPE_OPENPGPKEY = 61, QTYPE_SSHFP = 44, QTYPE_SVCB = 64, QTYPE_TLSA = 52
};

static uint16_t get16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static void put16(uint8_t *p, uint16_t value) {
    p[0] = (uint8_t)(value >> 8);
    p[1] = (uint8_t)value;
}

static void put32(uint8_t *p, uint32_t value) {
    p[0] = (uint8_t)(value >> 24);
    p[1] = (uint8_t)(value >> 16);
    p[2] = (uint8_t)(value >> 8);
    p[3] = (uint8_t)value;
}

static size_t query_question_end(const uint8_t *query, size_t query_len) {
    size_t pos = 12;
    while (pos < query_len && query[pos] != 0) {
        size_t label_len = query[pos++];
        assert(label_len <= 63 && label_len <= query_len - pos);
        pos += label_len;
    }
    assert(pos < query_len && query[pos] == 0);
    ++pos;
    assert(pos + 4 <= query_len);
    return pos + 4;
}

static void query_name_to_text(const uint8_t *query, size_t query_len,
                               char *out, size_t out_cap) {
    size_t pos = 12, used = 0;
    assert(out && out_cap);
    while (pos < query_len) {
        size_t len = query[pos++];
        if (len == 0) break;
        assert(len <= 63 && len <= query_len - pos);
        if (used && used + 1 < out_cap) out[used++] = '.';
        assert(used + len < out_cap);
        memcpy(out + used, query + pos, len);
        used += len;
        pos += len;
    }
    assert(pos <= query_len);
    out[used] = '\0';
}

static size_t response_from_query(const uint8_t *query, size_t query_len,
                                  const autosc_rr_record *records,
                                  size_t record_count,
                                  uint8_t *response, size_t response_cap) {
    size_t question_end = query_question_end(query, query_len);
    size_t offset = 12, i;
    assert(records && record_count > 0 && record_count <= 256);
    assert(response_cap >= 12 + question_end - 12 + 4 + 11);

    memset(response, 0, 12);
    memcpy(response, query, 2);
    put16(response + 2, 0x8180); /* QR=1, RD=1, RA=1, NOERROR. */
    put16(response + 4, 1);
    put16(response + 6, (uint16_t)record_count);
    put16(response + 10, 1); /* OPT additional. */

    memcpy(response + offset, query + 12, question_end - 12);
    offset += question_end - 12;

    for (i = 0; i < record_count; ++i) {
        assert(records[i].rdlength <= 65535u);
        assert(offset + 2u + 10u + records[i].rdlength <= response_cap);
        response[offset++] = 0xc0;
        response[offset++] = 0x0c; /* owner name -> QNAME at DNS offset 12 */
        put16(response + offset, records[i].type); offset += 2;
        put16(response + offset, records[i].class_code); offset += 2;
        put32(response + offset, records[i].ttl); offset += 4;
        put16(response + offset, (uint16_t)records[i].rdlength); offset += 2;
        if (records[i].rdlength) {
            memcpy(response + offset, records[i].rdata, records[i].rdlength);
            offset += records[i].rdlength;
        }
    }

    /* OPT: root owner, type 41, UDP 1232, no flags or options. */
    assert(offset + 11u <= response_cap);
    response[offset++] = 0;
    put16(response + offset, 41); offset += 2;
    put16(response + offset, 1232); offset += 2;
    put32(response + offset, 0); offset += 4;
    put16(response + offset, 0); offset += 2;
    return offset;
}

static size_t make_query(uint16_t qtype, const uint8_t *packet,
                         size_t packet_len, uint8_t *query, size_t query_cap) {
    static const uint8_t client_id[8] = {'C','L','I','E','N','T','I','D'};
    static const uint8_t pad_data[3] = {0xd9, 0xa3, 0x15};
    static const uint8_t pad_poll[8] = {1,2,3,4,5,6,7,8};
    size_t query_len = 0;
    int rc = autosc_dns_build_query(client_id, packet, packet_len,
                                    packet_len ? pad_data : pad_poll,
                                    packet_len ? sizeof(pad_data) : sizeof(pad_poll),
                                    "t.example.com", qtype, 0x1234, 1232,
                                    query, query_cap, &query_len);
    if (rc != 0)
        fprintf(stderr, "build query failed qtype=%u packet_len=%zu cap=%zu\n",
                qtype, packet_len, query_cap);
    assert(rc == 0);
    return query_len;
}

static void test_upstream_qname_golden_vector(void) {
    static const uint8_t packet[] = "supercalifragilisticexpialidocious";
    uint8_t query[1024];
    char qname[512];
    size_t query_len;

    query_len = make_query(QTYPE_A, packet, sizeof(packet) - 1u,
                           query, sizeof(query));
    query_name_to_text(query, query_len, qname, sizeof(qname));
    assert(strcmp(qname,
        "ingesrkokreujy6zumkse43vobsxey3bnruwm4tbm5uwy2ltoruwgzlyobuwc3d."
        "jmrxwg2lpovzq.t.example.com") == 0);
    assert(get16(query) == 0x1234);
    assert(get16(query + 2) == 0x0100);
    assert(get16(query + 4) == 1);
    assert(get16(query + 10) == 1);
    {
        size_t end = query_question_end(query, query_len);
        assert(get16(query + end - 4) == QTYPE_A);
        assert(get16(query + end - 2) == 1);
        assert(query_len == end + 11u);
        assert(query[end] == 0 && get16(query + end + 1) == 41);
        assert(get16(query + end + 3) == 1232);
        assert(get16(query + end + 9) == 0);
    }
}

static void test_all_qtypes_build_same_uplink_codec(void) {
    static const uint16_t types[] = {
        QTYPE_A, QTYPE_AAAA, QTYPE_CERT, QTYPE_HTTPS,
        QTYPE_OPENPGPKEY, QTYPE_SSHFP, QTYPE_SVCB, QTYPE_TLSA
    };
    static const uint8_t packet[] = {0x01,0x02,0x03,0x04};
    uint8_t first[1024], current[1024];
    size_t first_len = 0, current_len = 0, i;

    for (i = 0; i < sizeof(types) / sizeof(types[0]); ++i) {
        current_len = make_query(types[i], packet, sizeof(packet),
                                 current, sizeof(current));
        if (i == 0) {
            memcpy(first, current, current_len);
            first_len = current_len;
        } else {
            /* Only QTYPE differs; QNAME/frame bytes are independent of RR. */
            assert(first_len == current_len);
            assert(memcmp(first + 12, current + 12,
                          query_question_end(first, first_len) - 12 - 4) == 0);
        }
        assert(get16(current + query_question_end(current, current_len) - 4) == types[i]);
    }

    /* Empty polls use the standard E8 marker plus eight padding bytes. */
    {
        static const uint8_t client_id[8] = {'C','L','I','E','N','T','I','D'};
        static const uint8_t pad[8] = {1,2,3,4,5,6,7,8};
        uint8_t query[1024];
        size_t n = 0;
        char qname[256];
        assert(autosc_dns_build_query(client_id, NULL, 0, pad, sizeof(pad),
                                      "t.example.com", QTYPE_HTTPS,
                                      9, 1232, query, sizeof(query), &n) == 0);
        query_name_to_text(query, n, qname, sizeof(qname));
        assert(strstr(qname, "t.example.com") != NULL);
    }
}

static void test_complete_dns_response_round_trips(void) {
    static const uint16_t types[] = {
        QTYPE_A, QTYPE_AAAA, QTYPE_CERT, QTYPE_HTTPS,
        QTYPE_OPENPGPKEY, QTYPE_SSHFP, QTYPE_SVCB, QTYPE_TLSA
    };
    uint8_t input[97], query[2048], response[8192];
    size_t i, j;

    for (i = 0; i < sizeof(input); ++i) input[i] = (uint8_t)(i * 29u + 7u);

    for (i = 0; i < sizeof(types) / sizeof(types[0]); ++i) {
        autosc_rr_record *records = NULL;
        uint8_t *decoded = NULL;
        size_t record_count = 0, query_len, response_len = 0, decoded_len = 0;
        query_len = make_query(types[i], input, sizeof(input),
                               query, sizeof(query));
        assert(autosc_carrier_encode_answers(types[i], input, sizeof(input), 60,
                                             &records, &record_count) == 0);
        assert(record_count >= 1 && record_count <= 256);
        response_len = response_from_query(query, query_len, records,
                                           record_count, response,
                                           sizeof(response));
        /* The DNS transaction ID may be rewritten by the resolver. */
        put16(response, 0xbeef);
        assert(autosc_dns_decode_response(response, response_len, "example.com",
                                          types[i], &decoded, &decoded_len) == 0);
        assert(decoded_len == sizeof(input));
        assert(memcmp(decoded, input, sizeof(input)) == 0);
        free(decoded);
        autosc_carrier_free_records(records, record_count);
    }

    /* Long A and AAAA payloads must cross multiple answer records. */
    for (i = 0; i < 2; ++i) {
        uint16_t type = i == 0 ? QTYPE_A : QTYPE_AAAA;
        uint8_t large[512], *decoded = NULL;
        autosc_rr_record *records = NULL;
        size_t count = 0, query_len, response_len, decoded_len = 0;
        for (j = 0; j < sizeof(large); ++j) large[j] = (uint8_t)(j ^ 0xa5u);
        {
            static const uint8_t small_upstream_packet[] = {0x7a,0x7b,0x7c};
            query_len = make_query(type, small_upstream_packet,
                                   sizeof(small_upstream_packet), query, sizeof(query));
        }
        assert(autosc_carrier_encode_answers(type, large, sizeof(large), 30,
                                             &records, &count) == 0);
        assert(count > 1);
        response_len = response_from_query(query, query_len, records, count,
                                           response, sizeof(response));
        assert(autosc_dns_decode_response(response, response_len, "t.example.com",
                                          type, &decoded, &decoded_len) == 0);
        assert(decoded_len == sizeof(large) &&
               memcmp(decoded, large, sizeof(large)) == 0);
        free(decoded);
        autosc_carrier_free_records(records, count);
    }
}

static void test_rejects_invalid_dns_envelopes(void) {
    static const uint8_t payload[] = {0x41,0x42,0x43};
    uint8_t query[1024], response[4096], broken[4096];
    autosc_rr_record *records = NULL;
    size_t count = 0, query_len, response_len;
    uint8_t *decoded = NULL;
    size_t decoded_len = 0, answer_offset;

    query_len = make_query(QTYPE_CERT, payload, sizeof(payload), query, sizeof(query));
    assert(autosc_carrier_encode_answers(QTYPE_CERT, payload, sizeof(payload), 60,
                                         &records, &count) == 0);
    response_len = response_from_query(query, query_len, records, count,
                                       response, sizeof(response));
    answer_offset = query_question_end(query, query_len);

    assert(autosc_dns_decode_response(response, response_len, "t.example.com",
                                      QTYPE_CERT, &decoded, &decoded_len) == 0);
    free(decoded); decoded = NULL;

    memcpy(broken, response, response_len);
    broken[2] |= 0x02; /* TC=1: truncated. */
    assert(autosc_dns_decode_response(broken, response_len, "t.example.com",
                                      QTYPE_CERT, &decoded, &decoded_len) != 0);

    memcpy(broken, response, response_len);
    broken[3] = (uint8_t)((broken[3] & 0xf0u) | 3u); /* NXDOMAIN. */
    assert(autosc_dns_decode_response(broken, response_len, "t.example.com",
                                      QTYPE_CERT, &decoded, &decoded_len) != 0);

    assert(autosc_dns_decode_response(response, response_len, "wrong.example",
                                      QTYPE_CERT, &decoded, &decoded_len) != 0);
    assert(autosc_dns_decode_response(response, response_len, "t.example.com",
                                      QTYPE_TLSA, &decoded, &decoded_len) != 0);

    memcpy(broken, response, response_len);
    put16(broken + answer_offset + 2u, QTYPE_TLSA); /* Answer type mismatch. */
    assert(autosc_dns_decode_response(broken, response_len, "t.example.com",
                                      QTYPE_CERT, &decoded, &decoded_len) != 0);

    memcpy(broken, response, response_len);
    put16(broken + answer_offset + 10u, 0xffffu); /* RDLENGTH exceeds packet. */
    assert(autosc_dns_decode_response(broken, response_len, "t.example.com",
                                      QTYPE_CERT, &decoded, &decoded_len) != 0);

    memcpy(broken, response, response_len);
    broken[answer_offset] = 0xc0;
    broken[answer_offset + 1u] = (uint8_t)(answer_offset + 2u); /* Forward pointer. */
    assert(autosc_dns_decode_response(broken, response_len, "t.example.com",
                                      QTYPE_CERT, &decoded, &decoded_len) != 0);

    memcpy(broken, response, response_len);
    put16(broken + 10u, 2u); /* More than one additional is not accepted. */
    assert(autosc_dns_decode_response(broken, response_len, "t.example.com",
                                      QTYPE_CERT, &decoded, &decoded_len) != 0);

    /* QNAME outside selected zone is rejected even if answers are internally valid. */
    {
        uint8_t bad_query[1024];
        static const uint8_t cid[8] = {'C','L','I','E','N','T','I','D'};
        static const uint8_t pad[3] = {1,2,3};
        size_t bad_query_len = 0;
        autosc_rr_record *bad_records = NULL;
        size_t bad_count = 0, bad_response_len;
        assert(autosc_dns_build_query(cid, payload, sizeof(payload), pad, sizeof(pad),
                                      "evil.example.org", QTYPE_CERT, 77, 1232,
                                      bad_query, sizeof(bad_query), &bad_query_len) == 0);
        assert(autosc_carrier_encode_answers(QTYPE_CERT, payload, sizeof(payload), 1,
                                             &bad_records, &bad_count) == 0);
        bad_response_len = response_from_query(bad_query, bad_query_len, bad_records,
                                               bad_count, broken, sizeof(broken));
        assert(autosc_dns_decode_response(broken, bad_response_len, "example.com",
                                          QTYPE_CERT, &decoded, &decoded_len) != 0);
        autosc_carrier_free_records(bad_records, bad_count);
    }

    assert(autosc_dns_build_query(NULL, payload, sizeof(payload), payload, 3,
                                  "t.example.com", QTYPE_CERT, 1, 1232,
                                  query, sizeof(query), &query_len) != 0);
    assert(autosc_dns_build_query((const uint8_t *)"CLIENTID", payload, 224,
                                  payload, 3, "t.example.com", QTYPE_CERT,
                                  1, 1232, query, sizeof(query), &query_len) != 0);
    assert(autosc_dns_build_query((const uint8_t *)"CLIENTID", payload, sizeof(payload),
                                  payload, 2, "t.example.com", QTYPE_CERT,
                                  1, 1232, query, sizeof(query), &query_len) != 0);
    assert(autosc_dns_build_query((const uint8_t *)"CLIENTID", payload, sizeof(payload),
                                  payload, 3, "t.example.com", 16,
                                  1, 1232, query, sizeof(query), &query_len) != 0);
    assert(autosc_dns_build_query((const uint8_t *)"CLIENTID", payload, sizeof(payload),
                                  payload, 3, "t.example.com", QTYPE_CERT,
                                  1, 511, query, sizeof(query), &query_len) != 0);

    autosc_carrier_free_records(records, count);
}

int main(void) {
    test_upstream_qname_golden_vector();
    test_all_qtypes_build_same_uplink_codec();
    test_complete_dns_response_round_trips();
    test_rejects_invalid_dns_envelopes();
    puts("AutoSC DNS adapter Phase 3 tests: PASS");
    return 0;
}
