#include "xq_dns_response.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

#define DNS_MAX 4096u

static void put_u16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

static size_t add_question(uint8_t *p, size_t off,
                           const uint8_t *name, size_t name_len,
                           uint16_t qtype) {
    memcpy(p + off, name, name_len);
    off += name_len;
    put_u16(p + off, qtype);
    put_u16(p + off + 2u, 1u);
    return off + 4u;
}

static size_t add_answer(uint8_t *p, size_t off, const uint8_t *owner,
                         size_t owner_len, uint16_t type, uint16_t class_code,
                         const uint8_t *rdata, size_t rdata_len) {
    memcpy(p + off, owner, owner_len);
    off += owner_len;
    put_u16(p + off, type);
    put_u16(p + off + 2u, class_code);
    memset(p + off + 4u, 0, 4u);
    put_u16(p + off + 8u, (uint16_t)rdata_len);
    off += 10u;
    memcpy(p + off, rdata, rdata_len);
    return off + rdata_len;
}

static size_t start_message(uint8_t *p, const uint8_t *qname,
                            size_t qname_len, uint16_t qtype,
                            uint16_t ancount) {
    memset(p, 0, 12u);
    put_u16(p, 0x1234u);
    put_u16(p + 2u, 0x8000u);
    put_u16(p + 4u, 1u);
    put_u16(p + 6u, ancount);
    return add_question(p, 12u, qname, qname_len, qtype);
}

static void test_txt_and_raw_record_types(void) {
    static const uint8_t qname[] = {
        1u, 'q', 1u, '0', 7u, 'e','x','a','m','p','l','e', 3u, 'c','o','m', 0u
    };
    static const uint8_t suffix[] = {
        1u, '0', 7u, 'e','x','a','m','p','l','e', 3u, 'c','o','m', 0u
    };
    static const uint8_t owner[] = {0xc0u, 0x0cu};
    static const uint8_t txt[] = {2u, 'h','i', 3u, 'x','y','z'};
    static const uint8_t raw[] = {0u, 1u, 2u, 0xffu};
    const uint16_t types[] = {16u, 10u, 37u, 44u, 52u, 61u};
    uint8_t packet[DNS_MAX], output[64];
    size_t len, out_len = 0u, i;

    len = start_message(packet, qname, sizeof(qname), 16u, 1u);
    len = add_answer(packet, len, owner, sizeof(owner), 16u, 1u,
                     txt, sizeof(txt));
    assert(sd_xq_dns_response_decode(packet, len, suffix, sizeof(suffix),
                                     16u, output, sizeof(output), &out_len) == 0);
    assert(out_len == 5u && memcmp(output, "hixyz", 5u) == 0);

    for (i = 0u; i < sizeof(types) / sizeof(types[0]); ++i) {
        uint16_t type = types[i];
        const uint8_t *data = type == 16u ? txt : raw;
        size_t data_len = type == 16u ? sizeof(txt) : sizeof(raw);

        len = start_message(packet, qname, sizeof(qname), type, 1u);
        len = add_answer(packet, len, owner, sizeof(owner), type, 1u,
                         data, data_len);
        assert(sd_xq_dns_response_decode(packet, len, suffix, sizeof(suffix),
                                         type, output, sizeof(output), &out_len) == 0);
        if (type == 16u) {
            assert(out_len == 5u);
        } else {
            assert(out_len == sizeof(raw) &&
                   memcmp(output, raw, sizeof(raw)) == 0);
        }
    }
}

static void test_null_txt_malformed_and_flags(void) {
    static const uint8_t qname[] = {1u, 'q', 1u, '0', 3u, 'c','o','m', 0u};
    static const uint8_t suffix[] = {1u, '0', 3u, 'c','o','m', 0u};
    static const uint8_t owner[] = {0xc0u, 0x0cu};
    static const uint8_t malformed_txt[] = {4u, 'a'};
    static const uint8_t raw[] = {1u, 2u};
    uint8_t packet[DNS_MAX], output[64];
    size_t len, out_len = 0u;

    len = start_message(packet, qname, sizeof(qname), 16u, 1u);
    len = add_answer(packet, len, owner, sizeof(owner), 16u, 1u,
                     malformed_txt, sizeof(malformed_txt));
    assert(sd_xq_dns_response_decode(packet, len, suffix, sizeof(suffix),
                                     16u, output, sizeof(output), &out_len) != 0);

    len = start_message(packet, qname, sizeof(qname), 10u, 1u);
    len = add_answer(packet, len, owner, sizeof(owner), 10u, 1u,
                     raw, sizeof(raw));
    packet[2] |= 0x02u; /* TC=1 is rejected by native mask 0x820f. */
    assert(sd_xq_dns_response_decode(packet, len, suffix, sizeof(suffix),
                                     10u, output, sizeof(output), &out_len) != 0);

    packet[2] = 0x80u;
    packet[3] = 0x03u; /* NXDOMAIN. */
    assert(sd_xq_dns_response_decode(packet, len, suffix, sizeof(suffix),
                                     10u, output, sizeof(output), &out_len) != 0);
}

static void test_base32_name_carriers_and_compression(void) {
    static const uint8_t qname[] = {
        1u, 'q', 1u, '0', 5u, 'd','n','s','t','t',
        7u, 'i','n','v','a','l','i','d', 0u
    };
    static const uint8_t suffix[] = {
        1u, '0', 5u, 'd','n','s','t','t',
        7u, 'i','n','v','a','l','i','d', 0u
    };
    static const uint8_t owner[] = {0xc0u, 0x0cu};
    static const uint8_t cname_uncompressed[] = {
        5u, 'A','E','B','A','G',
        5u, 'd','n','s','t','t',
        7u, 'i','n','v','a','l','i','d',
        0u
    };
    static const uint8_t cname_compressed[] = {
        5u, 'A','E','B','A','G', 0xc0u, 0x10u
    };
    uint8_t packet[DNS_MAX], output[64];
    size_t len, out_len = 0u;

    len = start_message(packet, qname, sizeof(qname), 5u, 1u);
    len = add_answer(packet, len, owner, sizeof(owner), 5u, 1u,
                     cname_uncompressed, sizeof(cname_uncompressed));
    assert(sd_xq_dns_response_decode(packet, len, suffix, sizeof(suffix),
                                     5u, output, sizeof(output), &out_len) == 0);
    assert(out_len == 3u && output[0] == 1u && output[1] == 2u && output[2] == 3u);

    /* In qname, the suffix "dnstt.invalid" begins at offset 16 (0x10). */
    len = start_message(packet, qname, sizeof(qname), 5u, 1u);
    len = add_answer(packet, len, owner, sizeof(owner), 5u, 1u,
                     cname_compressed, sizeof(cname_compressed));
    assert(sd_xq_dns_response_decode(packet, len, suffix, sizeof(suffix),
                                     5u, output, sizeof(output), &out_len) == 0);
    assert(out_len == 3u && output[0] == 1u && output[1] == 2u && output[2] == 3u);
}

static void test_mx_srv_prefix_and_svcb_https(void) {
    static const uint8_t qname[] = {1u, 'q', 1u, '0', 3u, 'c','o','m', 0u};
    static const uint8_t suffix[] = {1u, '0', 3u, 'c','o','m', 0u};
    static const uint8_t owner[] = {0xc0u, 0x0cu};
    static const uint8_t mx[] = {
        0u, 10u, 5u, 'A','E','B','A','G', 5u, 'd','n','s','t','t',
        7u, 'i','n','v','a','l','i','d', 0u
    };
    static const uint8_t srv[] = {
        0u, 0u, 0u, 0u, 0u, 7u, 5u, 'A','E','B','A','G',
        5u, 'd','n','s','t','t', 7u, 'i','n','v','a','l','i','d', 0u
    };
    static const uint8_t ns_rdata[] = {
        5u, 'A','E','B','A','G',
        5u, 'd','n','s','t','t',
        7u, 'i','n','v','a','l','i','d',
        0u
    };
    static const uint8_t svcb[] = {
        0u, 1u, 0u, 0xffu, 0u, 0u, 3u, 'x','y','z'
    };
    uint8_t packet[DNS_MAX], output[64];
    size_t len, out_len = 0u;

    len = start_message(packet, qname, sizeof(qname), 2u, 1u);
    len = add_answer(packet, len, owner, sizeof(owner), 2u, 1u,
                     ns_rdata, sizeof(ns_rdata));
    assert(sd_xq_dns_response_decode(packet, len, suffix, sizeof(suffix),
                                     2u, output, sizeof(output), &out_len) == 0);
    assert(out_len == 3u && output[0] == 1u && output[1] == 2u && output[2] == 3u);

    len = start_message(packet, qname, sizeof(qname), 15u, 1u);
    len = add_answer(packet, len, owner, sizeof(owner), 15u, 1u, mx, sizeof(mx));
    assert(sd_xq_dns_response_decode(packet, len, suffix, sizeof(suffix),
                                     15u, output, sizeof(output), &out_len) == 0);
    assert(out_len == 3u && output[0] == 1u && output[1] == 2u && output[2] == 3u);

    len = start_message(packet, qname, sizeof(qname), 33u, 1u);
    len = add_answer(packet, len, owner, sizeof(owner), 33u, 1u, srv, sizeof(srv));
    assert(sd_xq_dns_response_decode(packet, len, suffix, sizeof(suffix),
                                     33u, output, sizeof(output), &out_len) == 0);
    assert(out_len == 3u && output[0] == 1u && output[1] == 2u && output[2] == 3u);

    for (uint16_t type = 64u; type <= 65u; ++type) {
        len = start_message(packet, qname, sizeof(qname), type, 1u);
        len = add_answer(packet, len, owner, sizeof(owner), type, 1u, svcb, sizeof(svcb));
        assert(sd_xq_dns_response_decode(packet, len, suffix, sizeof(suffix),
                                         type, output, sizeof(output), &out_len) == 0);
        assert(out_len == 3u && memcmp(output, "xyz", 3u) == 0);
    }
}

static void test_a_aaaa_indexed_fragment_assembly(void) {
    static const uint8_t qname[] = {1u, 'q', 1u, '0', 3u, 'c','o','m', 0u};
    static const uint8_t suffix[] = {1u, '0', 3u, 'c','o','m', 0u};
    static const uint8_t owner[] = {0xc0u, 0x0cu};
    uint8_t packet[DNS_MAX], output[64];
    uint8_t a0[] = {0u, 0u, 4u, 1u};
    uint8_t a1[] = {1u, 2u, 3u, 4u};
    uint8_t a_conflict[] = {0u, 2u, 3u, 9u};
    uint8_t aaaa0[16] = {0u};
    uint8_t aaaa1[16] = {1u};
    size_t len, out_len = 0u;
    size_t i;

    len = start_message(packet, qname, sizeof(qname), 1u, 2u);
    len = add_answer(packet, len, owner, sizeof(owner), 1u, 1u, a1, sizeof(a1));
    len = add_answer(packet, len, owner, sizeof(owner), 1u, 1u, a0, sizeof(a0));
    assert(sd_xq_dns_response_decode(packet, len, suffix, sizeof(suffix),
                                     1u, output, sizeof(output), &out_len) == 0);
    assert(out_len == 4u && output[0] == 1u && output[1] == 2u &&
           output[2] == 3u && output[3] == 4u);

    len = start_message(packet, qname, sizeof(qname), 1u, 2u);
    len = add_answer(packet, len, owner, sizeof(owner), 1u, 1u, a0, sizeof(a0));
    len = add_answer(packet, len, owner, sizeof(owner), 1u, 1u,
                     a_conflict, sizeof(a_conflict));
    assert(sd_xq_dns_response_decode(packet, len, suffix, sizeof(suffix),
                                     1u, output, sizeof(output), &out_len) != 0);

    aaaa0[1] = 0u; aaaa0[2] = 16u;
    for (i = 3u; i < 16u; ++i) {
        aaaa0[i] = (uint8_t)(i - 3u);
    }
    aaaa1[1] = 13u; aaaa1[2] = 14u; aaaa1[3] = 15u;
    /* A 16-byte payload needs two 15-byte fragments with a 2-byte length. */
    len = start_message(packet, qname, sizeof(qname), 28u, 2u);
    len = add_answer(packet, len, owner, sizeof(owner), 28u, 1u,
                     aaaa1, sizeof(aaaa1));
    len = add_answer(packet, len, owner, sizeof(owner), 28u, 1u,
                     aaaa0, sizeof(aaaa0));
    assert(sd_xq_dns_response_decode(packet, len, suffix, sizeof(suffix),
                                     28u, output, sizeof(output), &out_len) == 0);
    assert(out_len == 16u);
    for (i = 0u; i < 16u; ++i) assert(output[i] == (uint8_t)i);
}

static void test_a_aaaa_fragment_edge_cases(void) {
    static const uint8_t qname[] = {1u, 'q', 1u, '0', 3u, 'c','o','m', 0u};
    static const uint8_t suffix[] = {1u, '0', 3u, 'c','o','m', 0u};
    static const uint8_t owner[] = {0xc0u, 0x0cu};
    uint8_t packet[DNS_MAX], output[64];
    uint8_t a0[] = {0u, 0u, 4u, 1u};
    uint8_t a1[] = {1u, 2u, 3u, 4u};
    uint8_t a2[] = {2u, 3u, 4u, 5u};
    uint8_t a_oversized[] = {0u, 0xffu, 0xffu, 1u};
    uint8_t a_empty[] = {0u, 0u, 0u, 0u};
    size_t len, out_len;

    /* An identical duplicate index is accepted, as in the native collector. */
    len = start_message(packet, qname, sizeof(qname), 1u, 3u);
    len = add_answer(packet, len, owner, sizeof(owner), 1u, 1u, a0, sizeof(a0));
    len = add_answer(packet, len, owner, sizeof(owner), 1u, 1u, a1, sizeof(a1));
    len = add_answer(packet, len, owner, sizeof(owner), 1u, 1u, a0, sizeof(a0));
    out_len = 77u;
    assert(sd_xq_dns_response_decode(packet, len, suffix, sizeof(suffix),
                                     1u, output, sizeof(output), &out_len) == 0);
    assert(out_len == 4u && memcmp(output, (uint8_t[]){1u, 2u, 3u, 4u}, 4u) == 0);

    /* A gap in the fragment index sequence is rejected. */
    len = start_message(packet, qname, sizeof(qname), 1u, 2u);
    len = add_answer(packet, len, owner, sizeof(owner), 1u, 1u, a0, sizeof(a0));
    len = add_answer(packet, len, owner, sizeof(owner), 1u, 1u, a2, sizeof(a2));
    out_len = 77u;
    assert(sd_xq_dns_response_decode(packet, len, suffix, sizeof(suffix),
                                     1u, output, sizeof(output), &out_len) != 0);
    assert(out_len == 77u);

    /* A single fragment cannot satisfy a header declaring four payload bytes. */
    len = start_message(packet, qname, sizeof(qname), 1u, 1u);
    len = add_answer(packet, len, owner, sizeof(owner), 1u, 1u, a0, sizeof(a0));
    out_len = 77u;
    assert(sd_xq_dns_response_decode(packet, len, suffix, sizeof(suffix),
                                     1u, output, sizeof(output), &out_len) != 0);
    assert(out_len == 77u);

    /* A declared length larger than the assembled fragment bytes is rejected. */
    len = start_message(packet, qname, sizeof(qname), 1u, 1u);
    len = add_answer(packet, len, owner, sizeof(owner), 1u, 1u,
                     a_oversized, sizeof(a_oversized));
    out_len = 77u;
    assert(sd_xq_dns_response_decode(packet, len, suffix, sizeof(suffix),
                                     1u, output, sizeof(output), &out_len) != 0);
    assert(out_len == 77u);

    /* The native framing can represent a zero-byte payload in one fragment. */
    len = start_message(packet, qname, sizeof(qname), 1u, 1u);
    len = add_answer(packet, len, owner, sizeof(owner), 1u, 1u,
                     a_empty, sizeof(a_empty));
    out_len = 77u;
    assert(sd_xq_dns_response_decode(packet, len, suffix, sizeof(suffix),
                                     1u, output, sizeof(output), &out_len) == 0);
    assert(out_len == 0u);

    /* Output capacity is checked after successful reassembly. */
    len = start_message(packet, qname, sizeof(qname), 1u, 2u);
    len = add_answer(packet, len, owner, sizeof(owner), 1u, 1u, a1, sizeof(a1));
    len = add_answer(packet, len, owner, sizeof(owner), 1u, 1u, a0, sizeof(a0));
    out_len = 77u;
    assert(sd_xq_dns_response_decode(packet, len, suffix, sizeof(suffix),
                                     1u, output, 3u, &out_len) != 0);
    assert(out_len == 77u);
}

static void test_compressed_name_rdata_and_section_skips(void) {
    static const uint8_t qname[] = {
        5u, 'A','E','B','A','G', 1u, '0',
        5u, 'd','n','s','t','t', 7u, 'i','n','v','a','l','i','d', 0u
    };
    static const uint8_t suffix[] = {
        1u, '0', 5u, 'd','n','s','t','t',
        7u, 'i','n','v','a','l','i','d', 0u
    };
    static const uint8_t matching_owner[] = {0xc0u, 0x0cu};
    static const uint8_t unrelated_owner[] = {
        1u, 'x', 1u, '0', 5u, 'd','n','s','t','t',
        7u, 'i','n','v','a','l','i','d', 0u
    };
    static const uint8_t unrelated_rdata[] = {0xffu};
    static const uint8_t authority_rdata[] = {0u};
    static const uint8_t root_owner[] = {0u};
    static const uint8_t empty_rdata[] = {0u};
    static const uint8_t mx_compressed[] = {0u, 10u, 5u, 'A','E','B','A','G', 0xc0u, 0x14u};
    static const uint8_t srv_compressed[] = {
        0u, 0u, 0u, 0u, 0u, 7u, 5u, 'A','E','B','A','G', 0xc0u, 0x14u
    };
    uint8_t packet[DNS_MAX], output[64];
    const uint16_t types[] = {15u, 33u};
    size_t len, out_len, i;

    for (i = 0u; i < sizeof(types) / sizeof(types[0]); ++i) {
        uint16_t type = types[i];
        const uint8_t *rdata = type == 15u ? mx_compressed : srv_compressed;
        size_t rdata_len = type == 15u ? sizeof(mx_compressed) : sizeof(srv_compressed);

        /* The non-matching answer must be ignored before decoding its RDATA. */
        len = start_message(packet, qname, sizeof(qname), type, 2u);
        len = add_answer(packet, len, unrelated_owner, sizeof(unrelated_owner),
                         type, 1u, unrelated_rdata, sizeof(unrelated_rdata));
        len = add_answer(packet, len, matching_owner, sizeof(matching_owner),
                         type, 1u, rdata, rdata_len);

        /* Authority and additional records are parsed and skipped after answers. */
        put_u16(packet + 8u, 1u);
        put_u16(packet + 10u, 1u);
        len = add_answer(packet, len, matching_owner, sizeof(matching_owner),
                         6u, 1u, authority_rdata, sizeof(authority_rdata));
        len = add_answer(packet, len, root_owner, sizeof(root_owner),
                         41u, 4096u, empty_rdata, 0u);

        out_len = 77u;
        assert(sd_xq_dns_response_decode(packet, len, suffix, sizeof(suffix),
                                         type, output, sizeof(output), &out_len) == 0);
        assert(out_len == 3u &&
               memcmp(output, (uint8_t[]){1u, 2u, 3u}, 3u) == 0);
    }
}

static void test_native_qclass_behavior_and_malformed_wire(void) {
    static const uint8_t qname[] = {1u, 'q', 1u, '0', 3u, 'c','o','m', 0u};
    static const uint8_t suffix[] = {1u, '0', 3u, 'c','o','m', 0u};
    static const uint8_t owner[] = {0xc0u, 0x0cu};
    static const uint8_t raw[] = {1u, 2u};
    uint8_t packet[DNS_MAX], output[64];
    size_t len, out_len = 77u, owner_offset;

    /* The native decoder validates question QTYPE/name but does not reject
     * a non-IN question QCLASS. The answer itself must still be class IN. */
    len = start_message(packet, qname, sizeof(qname), 10u, 1u);
    put_u16(packet + 12u + sizeof(qname) + 2u, 3u);
    len = add_answer(packet, len, owner, sizeof(owner), 10u, 1u,
                     raw, sizeof(raw));
    assert(sd_xq_dns_response_decode(packet, len, suffix, sizeof(suffix),
                                     10u, output, sizeof(output), &out_len) == 0);
    assert(out_len == sizeof(raw) && memcmp(output, raw, sizeof(raw)) == 0);

    /* A self-referential compression pointer must hit the parser's pointer
     * limit and fail without changing the caller's output length. */
    len = start_message(packet, qname, sizeof(qname), 10u, 1u);
    owner_offset = len;
    assert(owner_offset < 0x4000u);
    packet[len++] = (uint8_t)(0xc0u | (uint8_t)(owner_offset >> 8));
    packet[len++] = (uint8_t)owner_offset;
    put_u16(packet + len, 10u);
    put_u16(packet + len + 2u, 1u);
    memset(packet + len + 4u, 0, 4u);
    put_u16(packet + len + 8u, (uint16_t)sizeof(raw));
    len += 10u;
    memcpy(packet + len, raw, sizeof(raw));
    len += sizeof(raw);
    out_len = 77u;
    assert(sd_xq_dns_response_decode(packet, len, suffix, sizeof(suffix),
                                     10u, output, sizeof(output), &out_len) != 0);
    assert(out_len == 77u);

    /* RDLENGTH says two bytes, but the wire packet ends after one. */
    len = start_message(packet, qname, sizeof(qname), 10u, 1u);
    len = add_answer(packet, len, owner, sizeof(owner), 10u, 1u,
                     raw, sizeof(raw));
    --len;
    out_len = 77u;
    assert(sd_xq_dns_response_decode(packet, len, suffix, sizeof(suffix),
                                     10u, output, sizeof(output), &out_len) != 0);
    assert(out_len == 77u);
}

static void test_rejects_question_rr_and_capacity_errors(void) {
    static const uint8_t qname[] = {1u, 'q', 1u, '0', 3u, 'c','o','m', 0u};
    static const uint8_t suffix[] = {1u, '0', 3u, 'c','o','m', 0u};
    static const uint8_t wrong_suffix[] = {1u, '0', 3u, 'n','e','t', 0u};
    static const uint8_t owner[] = {0xc0u, 0x0cu};
    static const uint8_t raw[] = {1u, 2u};
    uint8_t packet[DNS_MAX], output[64];
    size_t len, out_len = 77u;

    len = start_message(packet, qname, sizeof(qname), 10u, 1u);
    len = add_answer(packet, len, owner, sizeof(owner), 10u, 1u, raw, sizeof(raw));
    assert(sd_xq_dns_response_decode(packet, len, wrong_suffix, sizeof(wrong_suffix),
                                     10u, output, sizeof(output), &out_len) != 0);
    assert(out_len == 77u);

    len = start_message(packet, qname, sizeof(qname), 10u, 1u);
    len = add_answer(packet, len, owner, sizeof(owner), 10u, 3u, raw, sizeof(raw));
    assert(sd_xq_dns_response_decode(packet, len, suffix, sizeof(suffix),
                                     10u, output, sizeof(output), &out_len) != 0);

    len = start_message(packet, qname, sizeof(qname), 10u, 1u);
    len = add_answer(packet, len, owner, sizeof(owner), 10u, 1u, raw, sizeof(raw));
    assert(sd_xq_dns_response_decode(packet, len, suffix, sizeof(suffix),
                                     10u, output, 1u, &out_len) != 0);

    assert(sd_xq_dns_response_decode(packet, len, suffix, sizeof(suffix),
                                     10u, output, sizeof(output), NULL) != 0);
}

/* Complete DNS response fixture suite with corrected MX and SRV Base32 labels. */
int main(void) {
    test_txt_and_raw_record_types();
    test_null_txt_malformed_and_flags();
    test_base32_name_carriers_and_compression();
    test_mx_srv_prefix_and_svcb_https();
    test_a_aaaa_indexed_fragment_assembly();
    test_a_aaaa_fragment_edge_cases();
    test_compressed_name_rdata_and_section_skips();
    test_native_qclass_behavior_and_malformed_wire();
    test_rejects_question_rr_and_capacity_errors();
    puts("Engine B XQ DNS response decoder tests: PASS");
    return 0;
}
