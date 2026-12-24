#include "autosc_dns.h"
#include "autosc_carriers.h"

#include <ctype.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define DNS_HEADER_LEN 12u
#define DNS_CLASS_IN 1u
#define DNS_TYPE_OPT 41u
#define DNS_NAME_MAX_LABELS 128u
#define DNS_MAX_AUTHORITY 32u
#define DNS_MAX_ADDITIONAL 1u

typedef struct dns_name_view {
    uint8_t labels[DNS_NAME_MAX_LABELS][64];
    uint8_t lengths[DNS_NAME_MAX_LABELS];
    size_t count;
    size_t wire_length;
} dns_name_view;

typedef struct dns_rr_view {
    dns_name_view owner;
    uint16_t type;
    uint16_t class_code;
    uint32_t ttl;
    const uint8_t *rdata;
    size_t rdlength;
} dns_rr_view;

static uint16_t read_be16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static uint32_t read_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static void write_be16(uint8_t *p, uint16_t value) {
    p[0] = (uint8_t)(value >> 8);
    p[1] = (uint8_t)value;
}

static void write_be32(uint8_t *p, uint32_t value) {
    p[0] = (uint8_t)(value >> 24);
    p[1] = (uint8_t)(value >> 16);
    p[2] = (uint8_t)(value >> 8);
    p[3] = (uint8_t)value;
}

static int ascii_label_equal(const uint8_t *a, size_t a_len,
                             const uint8_t *b, size_t b_len) {
    size_t i;
    if (a_len != b_len) return 0;
    for (i = 0; i < a_len; ++i) {
        unsigned char x = a[i];
        unsigned char y = b[i];
        if (x >= 'A' && x <= 'Z') x = (unsigned char)(x + ('a' - 'A'));
        if (y >= 'A' && y <= 'Z') y = (unsigned char)(y + ('a' - 'A'));
        if (x != y) return 0;
    }
    return 1;
}

static int name_equal(const dns_name_view *a, const dns_name_view *b) {
    size_t i;
    if (!a || !b || a->count != b->count) return 0;
    for (i = 0; i < a->count; ++i) {
        if (!ascii_label_equal(a->labels[i], a->lengths[i],
                               b->labels[i], b->lengths[i]))
            return 0;
    }
    return 1;
}

static int name_has_suffix(const dns_name_view *name,
                           const dns_name_view *suffix) {
    size_t offset, i;
    if (!name || !suffix || suffix->count == 0 ||
        name->count <= suffix->count)
        return 0;
    offset = name->count - suffix->count;
    for (i = 0; i < suffix->count; ++i) {
        if (!ascii_label_equal(name->labels[offset + i],
                               name->lengths[offset + i],
                               suffix->labels[i], suffix->lengths[i]))
            return 0;
    }
    return 1;
}

static int parse_domain(const char *domain, dns_name_view *name) {
    const char *start, *p;
    size_t wire_length = 1;

    if (!domain || !*domain || !name) return -1;
    memset(name, 0, sizeof(*name));
    start = domain;
    for (p = domain;; ++p) {
        if (*p == '.' || *p == '\0') {
            size_t len = (size_t)(p - start);
            size_t i;
            if (len == 0 || len > 63 || name->count >= DNS_NAME_MAX_LABELS)
                return -1;
            for (i = 0; i < len; ++i) {
                unsigned char ch = (unsigned char)start[i];
                if (ch <= 0x20 || ch >= 0x7f || ch == '.') return -1;
            }
            memcpy(name->labels[name->count], start, len);
            name->lengths[name->count] = (uint8_t)len;
            name->count++;
            wire_length += 1u + len;
            if (wire_length > 255u) return -1;
            if (*p == '\0') break;
            start = p + 1;
        }
    }
    name->wire_length = wire_length;
    return 0;
}

static int parse_wire_name(const uint8_t *wire, size_t wire_len,
                           size_t *offset, dns_name_view *name) {
    size_t pos, resume = SIZE_MAX, steps = 0, total = 1;
    size_t seen[DNS_NAME_MAX_LABELS];
    size_t seen_count = 0;

    if (!wire || !offset || !name || *offset >= wire_len) return -1;
    memset(name, 0, sizeof(*name));
    pos = *offset;

    for (;;) {
        uint8_t n;
        if (pos >= wire_len || ++steps > 256u) return -1;
        n = wire[pos];
        if (n == 0) {
            if (resume == SIZE_MAX) *offset = pos + 1u;
            else *offset = resume;
            name->wire_length = total;
            return 0;
        }
        if ((n & 0xc0u) == 0xc0u) {
            size_t pointer, i;
            if (pos + 1u >= wire_len) return -1;
            pointer = ((size_t)(n & 0x3fu) << 8) | wire[pos + 1u];
            if (pointer >= pos || pointer >= wire_len ||
                seen_count >= DNS_NAME_MAX_LABELS)
                return -1;
            for (i = 0; i < seen_count; ++i)
                if (seen[i] == pointer) return -1;
            seen[seen_count++] = pointer;
            if (resume == SIZE_MAX) resume = pos + 2u;
            pos = pointer;
            continue;
        }
        if ((n & 0xc0u) != 0 || n > 63u ||
            pos + 1u + n > wire_len ||
            name->count >= DNS_NAME_MAX_LABELS)
            return -1;
        if (total + 1u + n > 255u) return -1;
        memcpy(name->labels[name->count], wire + pos + 1u, n);
        name->lengths[name->count] = n;
        name->count++;
        total += 1u + n;
        pos += 1u + n;
    }
}

static int base32_encode_lower(const uint8_t *src, size_t src_len,
                               char *dst, size_t dst_capacity,
                               size_t *dst_len) {
    static const char alphabet[] = "abcdefghijklmnopqrstuvwxyz234567";
    uint32_t accumulator = 0;
    unsigned bits = 0;
    size_t i, used = 0;

    if ((!src && src_len) || !dst || !dst_len) return -1;
    for (i = 0; i < src_len; ++i) {
        accumulator = (accumulator << 8) | src[i];
        bits += 8;
        while (bits >= 5u) {
            bits -= 5u;
            if (used >= dst_capacity) return -1;
            dst[used++] = alphabet[(accumulator >> bits) & 31u];
        }
    }
    if (bits) {
        if (used >= dst_capacity) return -1;
        dst[used++] = alphabet[(accumulator << (5u - bits)) & 31u];
    }
    *dst_len = used;
    return 0;
}

static int valid_autosc_qtype(uint16_t qtype) {
    return autosc_carrier_is_supported(qtype);
}

int autosc_dns_build_query(const uint8_t client_id[AUTOSC_DNS_CLIENT_ID_LEN],
                           const uint8_t *packet, size_t packet_len,
                           const uint8_t *padding, size_t padding_len,
                           const char *domain, uint16_t qtype,
                           uint16_t dns_id, uint16_t edns_udp_size,
                           uint8_t *wire, size_t wire_capacity,
                           size_t *wire_len) {
    dns_name_view suffix;
    uint8_t frame[AUTOSC_DNS_CLIENT_ID_LEN + 1u + 8u + 1u +
                  AUTOSC_DNS_MAX_PACKET_LEN];
    char encoded[512];
    size_t frame_len = 0, encoded_len = 0, labels, i, pos = 0;
    size_t offset = DNS_HEADER_LEN;
    size_t name_wire_len;
    uint8_t *label_bytes = NULL;

    if (!client_id || !wire || !wire_len || !padding ||
        (!packet && packet_len) || !valid_autosc_qtype(qtype) ||
        packet_len > AUTOSC_DNS_MAX_PACKET_LEN || edns_udp_size < 512u ||
        parse_domain(domain, &suffix) != 0)
        return -1;
    if ((packet_len == 0 && padding_len != 8u) ||
        (packet_len != 0 && padding_len != 3u))
        return -1;

    memcpy(frame + frame_len, client_id, AUTOSC_DNS_CLIENT_ID_LEN);
    frame_len += AUTOSC_DNS_CLIENT_ID_LEN;
    frame[frame_len++] = (uint8_t)(224u + padding_len);
    memcpy(frame + frame_len, padding, padding_len);
    frame_len += padding_len;
    if (packet_len) {
        frame[frame_len++] = (uint8_t)packet_len;
        memcpy(frame + frame_len, packet, packet_len);
        frame_len += packet_len;
    }
    if (base32_encode_lower(frame, frame_len, encoded, sizeof(encoded),
                            &encoded_len) != 0)
        return -1;

    labels = (encoded_len + 62u) / 63u;
    name_wire_len = suffix.wire_length;
    for (i = 0; i < labels; ++i) {
        size_t len = encoded_len - pos;
        if (len > 63u) len = 63u;
        name_wire_len += 1u + len;
        pos += len;
    }
    if (name_wire_len > 255u || labels == 0 ||
        wire_capacity < DNS_HEADER_LEN + name_wire_len + 4u + 11u)
        return -1;

    label_bytes = malloc(name_wire_len);
    if (!label_bytes) return -1;
    pos = 0;
    {
        size_t label_offset = 0;
        for (i = 0; i < labels; ++i) {
            size_t len = encoded_len - pos;
            if (len > 63u) len = 63u;
            label_bytes[label_offset++] = (uint8_t)len;
            memcpy(label_bytes + label_offset, encoded + pos, len);
            label_offset += len;
            pos += len;
        }
        for (i = 0; i < suffix.count; ++i) {
            size_t len = suffix.lengths[i];
            label_bytes[label_offset++] = (uint8_t)len;
            memcpy(label_bytes + label_offset, suffix.labels[i], len);
            label_offset += len;
        }
        label_bytes[label_offset++] = 0;
        if (label_offset != name_wire_len) {
            free(label_bytes);
            return -1;
        }
    }

    memset(wire, 0, DNS_HEADER_LEN);
    write_be16(wire, dns_id);
    write_be16(wire + 2u, 0x0100u); /* QR=0, RD=1 */
    write_be16(wire + 4u, 1u);      /* QDCOUNT */
    write_be16(wire + 10u, 1u);     /* ARCOUNT: EDNS(0) OPT */
    memcpy(wire + offset, label_bytes, name_wire_len);
    offset += name_wire_len;
    free(label_bytes);

    write_be16(wire + offset, qtype);
    offset += 2u;
    write_be16(wire + offset, DNS_CLASS_IN);
    offset += 2u;

    /* Root owner, OPT, advertised UDP payload, zero flags and no options. */
    wire[offset++] = 0;
    write_be16(wire + offset, DNS_TYPE_OPT);
    offset += 2u;
    write_be16(wire + offset, edns_udp_size);
    offset += 2u;
    write_be32(wire + offset, 0u);
    offset += 4u;
    write_be16(wire + offset, 0u);
    offset += 2u;

    *wire_len = offset;
    return 0;
}

static int parse_rr(const uint8_t *wire, size_t wire_len,
                    size_t *offset, dns_rr_view *rr) {
    size_t pos;
    if (!wire || !offset || !rr) return -1;
    pos = *offset;
    if (parse_wire_name(wire, wire_len, &pos, &rr->owner) != 0 ||
        pos > wire_len || wire_len - pos < 10u)
        return -1;
    rr->type = read_be16(wire + pos);
    rr->class_code = read_be16(wire + pos + 2u);
    rr->ttl = read_be32(wire + pos + 4u);
    rr->rdlength = read_be16(wire + pos + 8u);
    pos += 10u;
    if (rr->rdlength > wire_len - pos) return -1;
    rr->rdata = wire + pos;
    pos += rr->rdlength;
    *offset = pos;
    return 0;
}

int autosc_dns_decode_response(const uint8_t *wire, size_t wire_len,
                               const char *domain, uint16_t qtype,
                               uint8_t **payload, size_t *payload_len) {
    dns_name_view suffix, question_name;
    autosc_rr_record answers[AUTOSC_DNS_MAX_ANSWERS];
    size_t offset = DNS_HEADER_LEN, answer_count, i;
    uint16_t flags, question_count, authority_count, additional_count;

    if (!wire || !payload || !payload_len || wire_len < DNS_HEADER_LEN ||
        !valid_autosc_qtype(qtype) || parse_domain(domain, &suffix) != 0)
        return -1;
    *payload = NULL;
    *payload_len = 0;

    flags = read_be16(wire + 2u);
    question_count = read_be16(wire + 4u);
    answer_count = read_be16(wire + 6u);
    authority_count = read_be16(wire + 8u);
    additional_count = read_be16(wire + 10u);

    /* Standard DNS response, opcode QUERY, NOERROR, not truncated. */
    if ((flags & 0x8000u) == 0 || (flags & 0x7800u) != 0 ||
        (flags & 0x0200u) != 0 || (flags & 0x000fu) != 0 ||
        question_count != 1u || answer_count == 0 ||
        answer_count > AUTOSC_DNS_MAX_ANSWERS ||
        authority_count > DNS_MAX_AUTHORITY ||
        additional_count > DNS_MAX_ADDITIONAL)
        return -1;

    if (parse_wire_name(wire, wire_len, &offset, &question_name) != 0 ||
        offset > wire_len || wire_len - offset < 4u)
        return -1;
    if (!name_has_suffix(&question_name, &suffix) ||
        read_be16(wire + offset) != qtype ||
        read_be16(wire + offset + 2u) != DNS_CLASS_IN)
        return -1;
    offset += 4u;

    memset(answers, 0, sizeof(answers));
    for (i = 0; i < answer_count; ++i) {
        dns_rr_view rr;
        if (parse_rr(wire, wire_len, &offset, &rr) != 0 ||
            !name_equal(&rr.owner, &question_name) || rr.type != qtype ||
            rr.class_code != DNS_CLASS_IN)
            return -1;
        answers[i].type = rr.type;
        answers[i].class_code = rr.class_code;
        answers[i].ttl = rr.ttl;
        answers[i].rdata = (uint8_t *)rr.rdata;
        answers[i].rdlength = rr.rdlength;
    }

    /* AutoSC's response extension does not use authority records. */
    if (authority_count != 0) return -1;

    for (i = 0; i < additional_count; ++i) {
        dns_rr_view rr;
        if (parse_rr(wire, wire_len, &offset, &rr) != 0 ||
            rr.owner.count != 0 || rr.type != DNS_TYPE_OPT)
            return -1;
    }
    if (offset != wire_len) return -1;

    return autosc_carrier_decode_answers(qtype, answers, answer_count,
                                         payload, payload_len);
}
