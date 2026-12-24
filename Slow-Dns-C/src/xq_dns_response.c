#include "xq_dns_response.h"

#include "xq_record_type.h"

#include <string.h>

#define SD_XQ_DNS_HEADER_LEN 12u
#define SD_XQ_DNS_NAME_MAX 255u
#define SD_XQ_DNS_POINTER_LIMIT 10u
#define SD_XQ_DNS_CLASS_IN 1u
#define SD_XQ_DNS_TYPE_TXT 16u
#define SD_XQ_DNS_TYPE_SVCB 64u
#define SD_XQ_DNS_TYPE_HTTPS 65u
#define SD_XQ_DNS_TYPE_CERT 37u
#define SD_XQ_DNS_TYPE_SSHFP 44u
#define SD_XQ_DNS_TYPE_TLSA 52u
#define SD_XQ_DNS_TYPE_OPENPGPKEY 61u

typedef struct sd_xq_dns_rr_view {
    uint8_t owner[SD_XQ_DNS_NAME_MAX];
    size_t owner_len;
    uint16_t type;
    uint16_t class_code;
    const uint8_t *rdata;
    size_t rdata_len;
    size_t rdata_offset;
    size_t end_offset;
} sd_xq_dns_rr_view;

static uint16_t sd_xq_get_u16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static int sd_xq_ascii_equal(unsigned char a, unsigned char b) {
    if (a >= (unsigned char)'A' && a <= (unsigned char)'Z') {
        a = (unsigned char)(a + ('a' - 'A'));
    }
    if (b >= (unsigned char)'A' && b <= (unsigned char)'Z') {
        b = (unsigned char)(b + ('a' - 'A'));
    }
    return a == b;
}

static int sd_xq_wire_name_equal(const uint8_t *a, size_t a_len,
                                 const uint8_t *b, size_t b_len) {
    size_t i;

    if (a == NULL || b == NULL || a_len != b_len) {
        return 0;
    }
    for (i = 0u; i < a_len; ++i) {
        if (!sd_xq_ascii_equal(a[i], b[i])) {
            return 0;
        }
    }
    return 1;
}

/* Parse an uncompressed DNS name supplied as a standalone wire suffix. */
static int sd_xq_validate_plain_name(const uint8_t *name, size_t name_len) {
    size_t offset = 0u;

    if (name == NULL || name_len == 0u || name_len > SD_XQ_DNS_NAME_MAX) {
        return -1;
    }
    while (offset < name_len) {
        uint8_t label_len = name[offset++];

        if (label_len == 0u) {
            return offset == name_len ? 0 : -1;
        }
        if ((label_len & 0xc0u) != 0u || label_len > 63u ||
            (size_t)label_len > name_len - offset) {
            return -1;
        }
        offset += (size_t)label_len;
    }
    return -1;
}

/*
 * Expand a possibly compressed DNS name. next_offset points just after the
 * original encoded name (after its first compression pointer, if any).
 */
static int sd_xq_read_name(const uint8_t *wire, size_t wire_len,
                           size_t start, uint8_t *expanded,
                           size_t expanded_capacity, size_t *expanded_len,
                           size_t *next_offset) {
    size_t cursor = start;
    size_t consumed = 0u;
    size_t out = 0u;
    unsigned int pointers = 0u;
    int jumped = 0;

    if (wire == NULL || expanded == NULL || expanded_len == NULL ||
        next_offset == NULL || start >= wire_len) {
        return -1;
    }

    for (;;) {
        uint8_t lead;

        if (cursor >= wire_len) {
            return -1;
        }
        lead = wire[cursor++];

        if ((lead & 0xc0u) == 0u) {
            size_t label_len = (size_t)lead;

            if (label_len == 0u) {
                if (out >= expanded_capacity || out >= SD_XQ_DNS_NAME_MAX) {
                    return -1;
                }
                expanded[out++] = 0u;
                if (!jumped) {
                    consumed = cursor;
                }
                *expanded_len = out;
                *next_offset = consumed;
                return 0;
            }
            if (label_len > 63u || label_len > wire_len - cursor ||
                label_len + 1u > expanded_capacity - out ||
                label_len + 1u > SD_XQ_DNS_NAME_MAX - out) {
                return -1;
            }
            expanded[out++] = (uint8_t)label_len;
            memcpy(expanded + out, wire + cursor, label_len);
            out += label_len;
            cursor += label_len;
            continue;
        }

        if ((lead & 0xc0u) == 0xc0u) {
            size_t target;

            if (cursor >= wire_len) {
                return -1;
            }
            target = ((size_t)(lead & 0x3fu) << 8) | (size_t)wire[cursor++];
            if (target >= wire_len || ++pointers > SD_XQ_DNS_POINTER_LIMIT) {
                return -1;
            }
            if (!jumped) {
                consumed = cursor;
                jumped = 1;
            }
            cursor = target;
            continue;
        }

        /* 01 and 10 label encodings are reserved. */
        return -1;
    }
}

static int sd_xq_question_suffix_matches(const uint8_t *question,
                                         size_t question_len,
                                         const uint8_t *suffix,
                                         size_t suffix_len) {
    size_t question_offsets[128];
    size_t suffix_offsets[128];
    size_t question_count = 0u;
    size_t suffix_count = 0u;
    size_t offset = 0u;
    size_t i;

    if (question == NULL || suffix == NULL ||
        question_len == 0u || suffix_len == 0u ||
        question_len > SD_XQ_DNS_NAME_MAX ||
        suffix_len > SD_XQ_DNS_NAME_MAX) {
        return 0;
    }

    while (offset < question_len) {
        size_t label_len = (size_t)question[offset];
        if (label_len == 0u) {
            if (offset + 1u != question_len) return 0;
            break;
        }
        if (label_len > 63u || label_len > question_len - offset - 1u ||
            question_count >= sizeof(question_offsets) / sizeof(question_offsets[0])) {
            return 0;
        }
        question_offsets[question_count++] = offset;
        offset += label_len + 1u;
    }
    if (offset >= question_len || question[offset] != 0u) {
        return 0;
    }

    offset = 0u;
    while (offset < suffix_len) {
        size_t label_len = (size_t)suffix[offset];
        if (label_len == 0u) {
            if (offset + 1u != suffix_len) return 0;
            break;
        }
        if (label_len > 63u || label_len > suffix_len - offset - 1u ||
            suffix_count >= sizeof(suffix_offsets) / sizeof(suffix_offsets[0])) {
            return 0;
        }
        suffix_offsets[suffix_count++] = offset;
        offset += label_len + 1u;
    }
    if (offset >= suffix_len || suffix[offset] != 0u ||
        question_count < suffix_count) {
        return 0;
    }

    for (i = 0u; i < suffix_count; ++i) {
        size_t qoff = question_offsets[question_count - suffix_count + i];
        size_t soff = suffix_offsets[i];
        size_t qlabel_len = (size_t)question[qoff];
        size_t slabel_len = (size_t)suffix[soff];

        if (qlabel_len != slabel_len ||
            !sd_xq_wire_name_equal(question + qoff + 1u, qlabel_len,
                                   suffix + soff + 1u, slabel_len)) {
            return 0;
        }
    }
    return 1;
}

static int sd_xq_read_u16_at(const uint8_t *wire, size_t wire_len,
                             size_t *offset, uint16_t *value) {
    if (wire == NULL || offset == NULL || value == NULL ||
        *offset > wire_len || wire_len - *offset < 2u) {
        return -1;
    }
    *value = sd_xq_get_u16(wire + *offset);
    *offset += 2u;
    return 0;
}

static int sd_xq_read_rr(const uint8_t *wire, size_t wire_len,
                         size_t *offset, sd_xq_dns_rr_view *rr) {
    size_t name_next;
    size_t cursor;
    uint8_t owner[SD_XQ_DNS_NAME_MAX];
    size_t owner_len = 0u;
    uint16_t rdlength;

    if (wire == NULL || offset == NULL || rr == NULL ||
        sd_xq_read_name(wire, wire_len, *offset, owner, sizeof(owner),
                        &owner_len, &name_next) != 0) {
        return -1;
    }
    cursor = name_next;
    if (cursor > wire_len || wire_len - cursor < 10u) {
        return -1;
    }

    rr->type = sd_xq_get_u16(wire + cursor);
    rr->class_code = sd_xq_get_u16(wire + cursor + 2u);
    cursor += 8u; /* TYPE, CLASS, and TTL. */
    rdlength = sd_xq_get_u16(wire + cursor);
    cursor += 2u;
    if ((size_t)rdlength > wire_len - cursor) {
        return -1;
    }

    memcpy(rr->owner, owner, owner_len);
    rr->owner_len = owner_len;
    rr->rdata = wire + cursor;
    rr->rdata_len = (size_t)rdlength;
    rr->rdata_offset = cursor;
    rr->end_offset = cursor + (size_t)rdlength;
    *offset = rr->end_offset;
    return 0;
}

static int sd_xq_skip_rrs(const uint8_t *wire, size_t wire_len,
                          size_t *offset, uint16_t count) {
    uint16_t i;

    for (i = 0u; i < count; ++i) {
        sd_xq_dns_rr_view ignored;
        if (sd_xq_read_rr(wire, wire_len, offset, &ignored) != 0) {
            return -1;
        }
    }
    return 0;
}

static int sd_xq_decode_txt(const uint8_t *rdata, size_t rdata_len,
                            uint8_t *decoded, size_t decoded_capacity,
                            size_t *decoded_len) {
    size_t input = 0u;
    size_t output = 0u;

    if (rdata == NULL || decoded == NULL || decoded_len == NULL ||
        rdata_len == 0u) {
        return -1;
    }

    while (input < rdata_len) {
        size_t part_len = (size_t)rdata[input++];

        if (part_len > rdata_len - input ||
            part_len > decoded_capacity - output) {
            return -1;
        }
        memcpy(decoded + output, rdata + input, part_len);
        input += part_len;
        output += part_len;
    }
    *decoded_len = output;
    return 0;
}

static int sd_xq_base32_value(unsigned char c) {
    if (c >= (unsigned char)'A' && c <= (unsigned char)'Z') {
        return (int)(c - (unsigned char)'A');
    }
    if (c >= (unsigned char)'a' && c <= (unsigned char)'z') {
        return (int)(c - (unsigned char)'a');
    }
    if (c >= (unsigned char)'2' && c <= (unsigned char)'7') {
        return 26 + (int)(c - (unsigned char)'2');
    }
    return -1;
}

static int sd_xq_base32_decode(const uint8_t *encoded, size_t encoded_len,
                               uint8_t *decoded, size_t decoded_capacity,
                               size_t *decoded_len) {
    uint32_t accumulator = 0u;
    unsigned int bits = 0u;
    size_t input;
    size_t output = 0u;

    if (encoded == NULL || decoded == NULL || decoded_len == NULL ||
        encoded_len == 0u) {
        return -1;
    }

    for (input = 0u; input < encoded_len; ++input) {
        int value = sd_xq_base32_value(encoded[input]);

        if (value < 0) {
            return -1;
        }
        accumulator = (accumulator << 5) | (uint32_t)value;
        bits += 5u;
        if (bits >= 8u) {
            bits -= 8u;
            if (output >= decoded_capacity) {
                return -1;
            }
            decoded[output++] = (uint8_t)(accumulator >> bits);
            accumulator &= bits == 0u ? 0u : ((1u << bits) - 1u);
        }
    }

    /* RFC 4648 unpadded Base32 permits only zero-valued residual pad bits. */
    if (bits > 4u || accumulator != 0u) {
        return -1;
    }
    *decoded_len = output;
    return 0;
}

static int sd_xq_decode_name_rdata(const uint8_t *wire, size_t wire_len,
                                   const sd_xq_dns_rr_view *rr,
                                   size_t prefix_len,
                                   uint8_t *decoded, size_t decoded_capacity,
                                   size_t *decoded_len) {
    static const uint8_t tunnel_suffix[] = {
        5u, 'd','n','s','t','t',
        7u, 'i','n','v','a','l','i','d',
        0u
    };
    uint8_t expanded[SD_XQ_DNS_NAME_MAX];
    uint8_t encoded[SD_XQ_DNS_NAME_MAX];
    size_t expanded_len = 0u;
    size_t next_offset = 0u;
    size_t offset = 0u;
    size_t encoded_len = 0u;
    size_t suffix_start;

    if (rr->rdata_len < prefix_len + 1u ||
        rr->rdata_offset > wire_len ||
        prefix_len > wire_len - rr->rdata_offset) {
        return -1;
    }

    if (sd_xq_read_name(wire, wire_len, rr->rdata_offset + prefix_len,
                        expanded, sizeof(expanded), &expanded_len,
                        &next_offset) != 0 ||
        next_offset != rr->end_offset) {
        return -1;
    }
    if (!sd_xq_question_suffix_matches(expanded, expanded_len,
                                       tunnel_suffix, sizeof(tunnel_suffix))) {
        return -1;
    }

    suffix_start = expanded_len - sizeof(tunnel_suffix);
    while (offset < suffix_start) {
        size_t label_len = (size_t)expanded[offset++];

        if (label_len == 0u || label_len > suffix_start - offset ||
            label_len > sizeof(encoded) - encoded_len) {
            return -1;
        }
        memcpy(encoded + encoded_len, expanded + offset, label_len);
        encoded_len += label_len;
        offset += label_len;
    }

    return sd_xq_base32_decode(encoded, encoded_len,
                               decoded, decoded_capacity, decoded_len);
}

static int sd_xq_decode_svcb_rdata(const sd_xq_dns_rr_view *rr,
                                   uint8_t *decoded, size_t decoded_capacity,
                                   size_t *decoded_len) {
    size_t value_len;

    if (rr->rdata_len < 7u || rr->rdata[2] != 0u ||
        sd_xq_get_u16(rr->rdata + 3u) != 65280u) {
        return -1;
    }
    value_len = (size_t)sd_xq_get_u16(rr->rdata + 5u);
    if (value_len != rr->rdata_len - 7u || value_len > decoded_capacity) {
        return -1;
    }
    memcpy(decoded, rr->rdata + 7u, value_len);
    *decoded_len = value_len;
    return 0;
}

/* Host-test decoder mirrors native DecodeTunnelResponse without runtime linkage. */
static int sd_xq_dns_response_decode_internal(const uint8_t *wire, size_t wire_len,
                              const uint8_t *expected_question_suffix_wire,
                              size_t expected_question_suffix_wire_len,
                              uint16_t qtype,
                              uint8_t *output, size_t output_capacity,
                              size_t *output_len, int exact_question_name) {
    uint8_t question_name[SD_XQ_DNS_NAME_MAX];
    uint8_t decoded[4096];
    size_t question_name_len = 0u;
    size_t offset = SD_XQ_DNS_HEADER_LEN;
    size_t next_offset = 0u;
    size_t decoded_len = 0u;
    uint16_t flags;
    uint16_t qdcount;
    uint16_t ancount;
    uint16_t nscount;
    uint16_t arcount;
    uint16_t question_type;
    uint16_t question_class;
    uint16_t i;
    int is_fragment_type = (qtype == 1u || qtype == 28u);
    int is_direct_type = (qtype == 16u || qtype == 10u ||
                          qtype == SD_XQ_DNS_TYPE_CERT ||
                          qtype == SD_XQ_DNS_TYPE_SSHFP ||
                          qtype == SD_XQ_DNS_TYPE_TLSA ||
                          qtype == SD_XQ_DNS_TYPE_OPENPGPKEY);
    int found = 0;
    const uint8_t *single_data = NULL;
    size_t single_len = 0u;
    uint8_t fragments[256][15];
    uint8_t fragment_present[256] = {0};
    size_t fragment_count = 0u;
    size_t fragment_width = qtype == 28u ? 15u : 3u;
    size_t address_width = qtype == 28u ? 16u : 4u;

    if (wire == NULL || expected_question_suffix_wire == NULL ||
        output == NULL || output_len == NULL || wire_len < SD_XQ_DNS_HEADER_LEN ||
        !sd_xq_record_type_is_supported(qtype) ||
        sd_xq_validate_plain_name(expected_question_suffix_wire,
                                  expected_question_suffix_wire_len) != 0) {
        return -1;
    }

    flags = sd_xq_get_u16(wire + 2u);
    if ((flags & 0x820fu) != 0x8000u) {
        return -1;
    }

    qdcount = sd_xq_get_u16(wire + 4u);
    ancount = sd_xq_get_u16(wire + 6u);
    nscount = sd_xq_get_u16(wire + 8u);
    arcount = sd_xq_get_u16(wire + 10u);
    if (qdcount != 1u ||
        sd_xq_read_name(wire, wire_len, offset,
                        question_name, sizeof(question_name),
                        &question_name_len, &next_offset) != 0) {
        return -1;
    }
    offset = next_offset;
    if (sd_xq_read_u16_at(wire, wire_len, &offset, &question_type) != 0 ||
        sd_xq_read_u16_at(wire, wire_len, &offset, &question_class) != 0 ||
        question_type != qtype ||
        !(exact_question_name
              ? sd_xq_wire_name_equal(question_name, question_name_len,
                                       expected_question_suffix_wire,
                                       expected_question_suffix_wire_len)
              : sd_xq_question_suffix_matches(question_name, question_name_len,
                                              expected_question_suffix_wire,
                                              expected_question_suffix_wire_len))) {
        return -1;
    }
    (void)question_class; /* Native decoder checks QTYPE and name, not QCLASS. */

    if (is_direct_type && ancount != 1u) {
        return -1;
    }

    for (i = 0u; i < ancount; ++i) {
        sd_xq_dns_rr_view rr;
        int owner_matches;

        if (sd_xq_read_rr(wire, wire_len, &offset, &rr) != 0) {
            return -1;
        }
        owner_matches = sd_xq_wire_name_equal(rr.owner, rr.owner_len,
                                              question_name, question_name_len);
        if (rr.type != qtype || rr.class_code != SD_XQ_DNS_CLASS_IN ||
            !owner_matches) {
            continue;
        }

        if (is_direct_type) {
            if (qtype == SD_XQ_DNS_TYPE_TXT) {
                if (sd_xq_decode_txt(rr.rdata, rr.rdata_len, decoded,
                                     sizeof(decoded), &decoded_len) != 0) {
                    return -1;
                }
                single_data = decoded;
                single_len = decoded_len;
            } else {
                single_data = rr.rdata;
                single_len = rr.rdata_len;
            }
            found = 1;
            continue;
        }

        if (is_fragment_type) {
            size_t index;

            if (rr.rdata_len != address_width) {
                return -1;
            }
            index = (size_t)rr.rdata[0];
            if (fragment_present[index] != 0u) {
                if (memcmp(fragments[index], rr.rdata + 1u,
                           fragment_width) != 0) {
                    return -1;
                }
            } else {
                memcpy(fragments[index], rr.rdata + 1u, fragment_width);
                fragment_present[index] = 1u;
                ++fragment_count;
            }
            continue;
        }

        if (found) {
            return -1;
        }
        if (qtype == 2u || qtype == 5u || qtype == 15u || qtype == 33u) {
            size_t prefix_len = qtype == 15u ? 2u : (qtype == 33u ? 6u : 0u);
            if (sd_xq_decode_name_rdata(wire, wire_len, &rr, prefix_len,
                                        decoded, sizeof(decoded),
                                        &decoded_len) != 0) {
                return -1;
            }
        } else if (qtype == SD_XQ_DNS_TYPE_SVCB ||
                   qtype == SD_XQ_DNS_TYPE_HTTPS) {
            if (sd_xq_decode_svcb_rdata(&rr, decoded, sizeof(decoded),
                                        &decoded_len) != 0) {
                return -1;
            }
        } else {
            return -1;
        }
        single_data = decoded;
        single_len = decoded_len;
        found = 1;
    }

    if (sd_xq_skip_rrs(wire, wire_len, &offset, nscount) != 0 ||
        sd_xq_skip_rrs(wire, wire_len, &offset, arcount) != 0 ||
        offset != wire_len) {
        return -1;
    }

    if (is_fragment_type) {
        uint8_t joined[256u * 15u];
        size_t joined_len;
        size_t expected_parts;
        size_t wanted_len;
        size_t part_index;

        if (fragment_count == 0u) {
            return -1;
        }
        joined_len = fragment_count * fragment_width;
        for (part_index = 0u; part_index < fragment_count; ++part_index) {
            if (fragment_present[part_index] == 0u) {
                return -1;
            }
            memcpy(joined + part_index * fragment_width,
                   fragments[part_index], fragment_width);
        }
        if (joined_len < 2u) {
            return -1;
        }
        wanted_len = (size_t)sd_xq_get_u16(joined);
        if (wanted_len > joined_len - 2u) {
            return -1;
        }
        expected_parts = (wanted_len + 2u + fragment_width - 1u) /
                         fragment_width;
        if (expected_parts != fragment_count) {
            return -1;
        }
        if (wanted_len > output_capacity) {
            return -1;
        }
        memcpy(output, joined + 2u, wanted_len);
        *output_len = wanted_len;
        return 0;
    }

    if (!found || single_len > output_capacity) {
        return -1;
    }
    if (single_len != 0u) {
        memcpy(output, single_data, single_len);
    }
    *output_len = single_len;
    return 0;
}

/* Preserve suffix semantics for ordinary, variable-length XQ carrier names. */
int sd_xq_dns_response_decode(const uint8_t *wire, size_t wire_len,
                              const uint8_t *expected_question_suffix_wire,
                              size_t expected_question_suffix_wire_len,
                              uint16_t qtype,
                              uint8_t *output, size_t output_capacity,
                              size_t *output_len) {
    return sd_xq_dns_response_decode_internal(
        wire, wire_len, expected_question_suffix_wire,
        expected_question_suffix_wire_len, qtype, output,
        output_capacity, output_len, 0);
}

int sd_xq_dns_response_decode_exact(const uint8_t *wire, size_t wire_len,
                                    const uint8_t *expected_qname_wire,
                                    size_t expected_qname_wire_len,
                                    uint16_t qtype,
                                    uint8_t *output, size_t output_capacity,
                                    size_t *output_len) {
    return sd_xq_dns_response_decode_internal(
        wire, wire_len, expected_qname_wire, expected_qname_wire_len,
        qtype, output, output_capacity, output_len, 1);
}
