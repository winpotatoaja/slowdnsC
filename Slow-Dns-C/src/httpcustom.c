#include "httpcustom.h"
#include "carrier_registry.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define DNS_HEADER_LEN 12u
#define DNS_CLASS_IN 1u
#define DNS_TYPE_OPT 41u
#define KCP_HEADER_LEN 24u

static uint16_t read_be16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static uint32_t read_le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void write_be16(uint8_t *p, uint16_t value) {
    p[0] = (uint8_t)(value >> 8);
    p[1] = (uint8_t)value;
}

static int random_bytes(uint8_t *out, size_t len) {
    size_t done = 0;
    int fd;

    if (!out && len) return -1;
    fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0) return -1;
    while (done < len) {
        ssize_t n = read(fd, out + done, len - done);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) {
            close(fd);
            return -1;
        }
        done += (size_t)n;
    }
    close(fd);
    return 0;
}

static int domain_split(const char *domain, char labels[128][64],
                        size_t *count) {
    const char *start;
    const char *p;
    size_t n = 0;
    size_t wire_len = 1;

    if (!domain || !*domain || !count) return -1;
    start = domain;
    for (p = domain;; ++p) {
        if (*p == '.' || *p == '\0') {
            size_t len = (size_t)(p - start);
            if (!len || len > 63 || n >= 128) return -1;
            memcpy(labels[n], start, len);
            labels[n][len] = '\0';
            wire_len += len + 1;
            ++n;
            if (*p == '\0') break;
            start = p + 1;
        }
    }
    if (wire_len > 255) return -1;
    *count = n;
    return 0;
}

static int put_name(uint8_t *out, size_t cap, size_t *offset,
                    char labels[128][64], size_t count) {
    size_t i;
    for (i = 0; i < count; ++i) {
        size_t len = strlen(labels[i]);
        if (!len || len > 63 || *offset + len + 1 > cap) return -1;
        out[(*offset)++] = (uint8_t)len;
        memcpy(out + *offset, labels[i], len);
        *offset += len;
    }
    if (*offset >= cap) return -1;
    out[(*offset)++] = 0;
    return 0;
}

static int base32_encode(const uint8_t *src, size_t src_len,
                         char *dst, size_t dst_cap, size_t *dst_len) {
    static const char alphabet[] = "abcdefghijklmnopqrstuvwxyz234567";
    uint32_t accumulator = 0;
    unsigned bits = 0;
    size_t i, out = 0;

    if ((!src && src_len) || !dst || !dst_len) return -1;
    for (i = 0; i < src_len; ++i) {
        accumulator = (accumulator << 8) | src[i];
        bits += 8;
        while (bits >= 5) {
            bits -= 5;
            if (out >= dst_cap) return -1;
            dst[out++] = alphabet[(accumulator >> bits) & 31u];
        }
    }
    if (bits) {
        if (out >= dst_cap) return -1;
        dst[out++] = alphabet[(accumulator << (5u - bits)) & 31u];
    }
    *dst_len = out;
    return 0;
}

static int base32_decode(const uint8_t *src, size_t src_len,
                         uint8_t **out, size_t *out_len) {
    uint8_t *decoded;
    uint32_t accumulator = 0;
    unsigned bits = 0;
    size_t i, used = 0;
    size_t cap;

    if ((!src && src_len) || !out || !out_len) return -1;
    cap = src_len * 5u / 8u + 1u;
    decoded = malloc(cap ? cap : 1);
    if (!decoded) return -1;

    for (i = 0; i < src_len; ++i) {
        unsigned value;
        uint8_t ch = src[i];
        if (ch >= 'a' && ch <= 'z') ch = (uint8_t)(ch - 'a' + 'A');
        if (ch >= 'A' && ch <= 'Z') value = (unsigned)(ch - 'A');
        else if (ch >= '2' && ch <= '7') value = (unsigned)(ch - '2') + 26u;
        else {
            free(decoded);
            return -1;
        }
        accumulator = (accumulator << 5) | value;
        bits += 5;
        if (bits >= 8) {
            bits -= 8;
            if (used >= cap) {
                free(decoded);
                return -1;
            }
            decoded[used++] = (uint8_t)(accumulator >> bits);
        }
    }
    if (bits && (accumulator & ((1u << bits) - 1u))) {
        free(decoded);
        return -1;
    }
    *out = decoded;
    *out_len = used;
    return 0;
}

static int compact_base64_encode(const uint8_t *src, size_t src_len,
                                 char *dst, size_t dst_cap,
                                 size_t *dst_len) {
    static const char alphabet[] =
        "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ-0123456789+";
    uint32_t accumulator = 0;
    unsigned bits = 0;
    size_t i, out = 0;

    if ((!src && src_len) || !dst || !dst_len) return -1;
    for (i = 0; i < src_len; ++i) {
        accumulator = (accumulator << 8) | src[i];
        bits += 8;
        while (bits >= 6) {
            bits -= 6;
            if (out >= dst_cap) return -1;
            dst[out++] = alphabet[(accumulator >> bits) & 63u];
        }
    }
    if (bits) {
        if (out >= dst_cap) return -1;
        dst[out++] = alphabet[(accumulator << (6u - bits)) & 63u];
    }
    *dst_len = out;
    return 0;
}

int hc_parse_qtype(const char *text, uint16_t *qtype) {
    return hc_carrier_parse(text, qtype);
}

const char *hc_qtype_name(uint16_t qtype) {
#ifndef SD_AUTOSC_PROBE
    if (qtype == HC_QTYPE_AUTO) return "AUTO";
#endif
    return hc_carrier_name(qtype);
}

int hc_is_supported_qtype(uint16_t qtype) {
    return hc_carrier_is_supported(qtype);
}

uint16_t hc_next_auto_qtype(uint16_t current) {
    return hc_carrier_next_auto(current);
}

int hc_encode_frame(const uint8_t client_id[HC_CLIENT_ID_LEN],
                    const uint8_t *packet, size_t packet_len,
                    const uint8_t *padding, size_t padding_len,
                    uint8_t *out, size_t out_cap, size_t *out_len) {
    size_t expected_padding = packet_len ? 3u : 8u;
    size_t offset = 0;

    if (!client_id || !padding || !out || !out_len ||
        (!packet && packet_len) || packet_len > HC_MAX_KCP_PACKET ||
        padding_len != expected_padding ||
        out_cap < HC_CLIENT_ID_LEN + 1u + expected_padding +
                  (packet_len ? 1u + packet_len : 0u))
        return -1;

    memcpy(out + offset, client_id, HC_CLIENT_ID_LEN);
    offset += HC_CLIENT_ID_LEN;
    out[offset++] = packet_len ? HC_MARKER_DATA : HC_MARKER_POLL;
    memcpy(out + offset, padding, padding_len);
    offset += padding_len;
    if (packet_len) {
        out[offset++] = (uint8_t)packet_len;
        memcpy(out + offset, packet, packet_len);
        offset += packet_len;
    }
    *out_len = offset;
    return 0;
}

int hc_transport_mtu_ex(const char *domain, uint16_t qtype,
                        uint16_t qname_wire_budget) {
    char labels[128][64];
    const hc_carrier_definition *carrier;
    size_t count = 0, i;
    int capacity;
    int encoded_capacity, frame_capacity, mtu;

    if (qname_wire_budget < HC_QNAME_MIN_WIRE_BUDGET ||
        qname_wire_budget > HC_QNAME_MAX_WIRE_BUDGET ||
        domain_split(domain, labels, &count))
        return 0;
    /* QNAME budget includes every label-length octet and the root octet. */
    capacity = (int)qname_wire_budget - 1;
#ifdef SD_AUTOSC_PROBE
    carrier = hc_carrier_find(qtype);
#else
    carrier = hc_carrier_find(qtype == HC_QTYPE_AUTO ? HC_QTYPE_TXT : qtype);
#endif
    if (!carrier) return 0;
    for (i = 0; i < count; ++i) {
        int len = (int)strlen(labels[i]);
        if (capacity < len + 1) return 0;
        capacity -= len + 1;
    }
    if (capacity <= 0) return 0;

    /* Every encoded label carries one length octet and at most 63 data octets. */
    encoded_capacity = capacity * 63 / 64;
    if (carrier->query_encoding == HC_CARRIER_QUERY_COMPACT_BASE64)
        frame_capacity = encoded_capacity * 3 / 4;
    else
        frame_capacity = encoded_capacity * 5 / 8;

    mtu = frame_capacity - 13;
    if (mtu > (int)HC_MAX_KCP_PACKET) mtu = (int)HC_MAX_KCP_PACKET;
    return mtu > 0 ? mtu : 0;
}

int hc_transport_mtu(const char *domain, uint16_t qtype) {
    return hc_transport_mtu_ex(domain, qtype,
                               HC_QNAME_DEFAULT_WIRE_BUDGET);
}

int hc_edns_udp_size_is_valid(uint16_t udp_size) {
    return udp_size == HC_EDNS_DISABLED_UDP_SIZE ||
           (udp_size >= HC_EDNS_MIN_UDP_SIZE &&
            udp_size <= HC_EDNS_MAX_UDP_SIZE);
}

int hc_build_query(const uint8_t client_id[HC_CLIENT_ID_LEN],
                   const uint8_t *packet, size_t packet_len,
                   const char *domain, uint16_t qtype,
                   uint8_t *out, size_t out_cap, size_t *out_len) {
    return hc_build_query_ex(client_id, packet, packet_len, domain, qtype,
                             HC_EDNS_DEFAULT_UDP_SIZE,
                             out, out_cap, out_len);
}

int hc_build_query_ex(const uint8_t client_id[HC_CLIENT_ID_LEN],
                      const uint8_t *packet, size_t packet_len,
                      const char *domain, uint16_t qtype,
                      uint16_t edns_udp_size,
                      uint8_t *out, size_t out_cap, size_t *out_len) {
    return hc_build_query_profile(client_id, packet, packet_len, domain,
                                  qtype, edns_udp_size,
                                  HC_QNAME_DEFAULT_WIRE_BUDGET,
                                  out, out_cap, out_len);
}

int hc_build_query_profile(const uint8_t client_id[HC_CLIENT_ID_LEN],
                           const uint8_t *packet, size_t packet_len,
                           const char *domain, uint16_t qtype,
                           uint16_t edns_udp_size,
                           uint16_t qname_wire_budget,
                           uint8_t *out, size_t out_cap, size_t *out_len) {
    char domain_labels[128][64];
    char query_labels[128][64];
    char encoded[512];
    uint8_t frame[HC_CLIENT_ID_LEN + 1u + 8u + 1u + HC_MAX_KCP_PACKET];
    uint8_t padding[8];
    uint8_t dns_id[2];
    size_t domain_count = 0, encoded_len = 0, frame_len = 0;
    size_t query_count, pos = 0, i, offset = DNS_HEADER_LEN;
    const hc_carrier_definition *carrier;

    if (!client_id || !domain || !out || !out_len ||
        !hc_edns_udp_size_is_valid(edns_udp_size) ||
        qname_wire_budget < HC_QNAME_MIN_WIRE_BUDGET ||
        qname_wire_budget > HC_QNAME_MAX_WIRE_BUDGET ||
        (!packet && packet_len) ||
        (qtype != HC_QTYPE_AUTO && !hc_is_supported_qtype(qtype)) ||
        domain_split(domain, domain_labels, &domain_count) ||
        packet_len > (size_t)hc_transport_mtu_ex(domain, qtype,
                                                  qname_wire_budget))
        return -1;
#ifndef SD_AUTOSC_PROBE
    if (qtype == HC_QTYPE_AUTO) qtype = HC_QTYPE_TXT;
#endif
    carrier = hc_carrier_find(qtype);
    if (!carrier) return -1;

    if (random_bytes(padding, packet_len ? 3u : 8u) ||
        hc_encode_frame(client_id, packet, packet_len, padding,
                        packet_len ? 3u : 8u, frame, sizeof(frame), &frame_len))
        return -1;

    if (carrier->query_encoding == HC_CARRIER_QUERY_COMPACT_BASE64) {
        if (compact_base64_encode(frame, frame_len, encoded,
                                  sizeof(encoded), &encoded_len))
            return -1;
    } else if (base32_encode(frame, frame_len, encoded,
                             sizeof(encoded), &encoded_len)) {
        return -1;
    }
    if (random_bytes(dns_id, sizeof(dns_id))) return -1;

    query_count = (encoded_len + 62u) / 63u;
    if (query_count + domain_count > 128u || out_cap < 27u) return -1;
    for (i = 0; i < query_count; ++i) {
        size_t len = encoded_len - pos;
        if (len > 63u) len = 63u;
        memcpy(query_labels[i], encoded + pos, len);
        query_labels[i][len] = '\0';
        pos += len;
    }
    for (i = 0; i < domain_count; ++i)
        strcpy(query_labels[query_count + i], domain_labels[i]);

    {
        size_t qname_wire_len = 1u;
        for (i = 0; i < query_count + domain_count; ++i) {
            size_t label_len = strlen(query_labels[i]);
            if (!label_len || label_len > 63u ||
                qname_wire_len > (size_t)qname_wire_budget -
                                 (label_len + 1u))
                return -1;
            qname_wire_len += label_len + 1u;
        }
    }

    memset(out, 0, DNS_HEADER_LEN);
    memcpy(out, dns_id, sizeof(dns_id));
    out[2] = 0x01;
    write_be16(out + 4, 1);
    write_be16(out + 10, edns_udp_size ? 1u : 0u);
    if (put_name(out, out_cap, &offset, query_labels,
                 query_count + domain_count) ||
        offset + 4u + (edns_udp_size ? 11u : 0u) > out_cap)
        return -1;

    write_be16(out + offset, qtype);
    offset += 2;
    write_be16(out + offset, DNS_CLASS_IN);
    offset += 2;
    if (edns_udp_size) {
        out[offset++] = 0;
        write_be16(out + offset, DNS_TYPE_OPT);
        offset += 2;
        write_be16(out + offset, edns_udp_size);
        offset += 2;
        memset(out + offset, 0, 6);
        offset += 6;
    }
    *out_len = offset;
    return 0;
}

typedef struct hc_dns_name {
    uint8_t labels[128][64];
    size_t lengths[128];
    size_t count;
} hc_dns_name;

static int get_name(const uint8_t *wire, size_t wire_len, size_t offset,
                    size_t encoded_end, hc_dns_name *name,
                    size_t *consumed) {
    size_t pos = offset;
    size_t resume = SIZE_MAX;
    size_t steps = 0;
    uint8_t visited[4096] = {0};

    memset(name, 0, sizeof(*name));
    if (offset >= wire_len || encoded_end > wire_len || encoded_end < offset)
        return -1;

    for (;;) {
        size_t limit = resume == SIZE_MAX ? encoded_end : wire_len;
        uint8_t len;
        if (pos >= limit || ++steps > 128u) return -1;
        len = wire[pos];
        if (len == 0) {
            *consumed = resume == SIZE_MAX ? pos + 1u : resume;
            return 0;
        }
        if ((len & 0xC0u) == 0xC0u) {
            size_t pointer;
            if (pos + 2u > limit) return -1;
            pointer = ((size_t)(len & 0x3Fu) << 8) | wire[pos + 1u];
            if (pointer >= pos || pointer >= wire_len ||
                pointer >= sizeof(visited) || visited[pointer])
                return -1;
            visited[pointer] = 1;
            if (resume == SIZE_MAX) resume = pos + 2u;
            pos = pointer;
            continue;
        }
        if ((len & 0xC0u) || len > 63u || pos + 1u + len > limit ||
            name->count >= 128u)
            return -1;
        memcpy(name->labels[name->count], wire + pos + 1u, len);
        name->lengths[name->count] = len;
        name->count++;
        pos += 1u + len;
    }
}

static int label_equals(const uint8_t *label, size_t len, const char *text) {
    size_t i;
    if (len != strlen(text)) return 0;
    for (i = 0; i < len; ++i)
        if (tolower((unsigned char)label[i]) !=
            tolower((unsigned char)text[i]))
            return 0;
    return 1;
}

static int name_has_suffix(const hc_dns_name *name,
                           char labels[128][64], size_t count,
                           size_t *prefix_count) {
    size_t i, start;
    if (name->count < count) return 0;
    start = name->count - count;
    for (i = 0; i < count; ++i) {
        if (!label_equals(name->labels[start + i],
                          name->lengths[start + i], labels[i]))
            return 0;
    }
    *prefix_count = start;
    return 1;
}

static int name_has_placeholder(const hc_dns_name *name,
                                size_t *prefix_count) {
    size_t i;
    if (name->count < 2u) return 0;
    i = name->count - 2u;
    if (!label_equals(name->labels[i], name->lengths[i], "dnstt") ||
        !label_equals(name->labels[i + 1u], name->lengths[i + 1u], "invalid"))
        return 0;
    *prefix_count = i;
    return 1;
}

static int append_bytes(uint8_t **buffer, size_t *length,
                        const uint8_t *part, size_t part_len) {
    uint8_t *next;
    if (part_len > SIZE_MAX - *length) return -1;
    if (part_len == 0) return 0;
    next = realloc(*buffer, *length + part_len);
    if (!next) return -1;
    memcpy(next + *length, part, part_len);
    *buffer = next;
    *length += part_len;
    return 0;
}

int hc_response_is_truncated(const uint8_t *wire, size_t wire_len) {
    uint16_t flags;
    if (!wire || wire_len < DNS_HEADER_LEN) return -1;
    flags = read_be16(wire + 2);
    if (!(flags & 0x8000u)) return -1;
    return (flags & 0x0200u) ? 1 : 0;
}

int hc_response_edns_udp_size(const uint8_t *wire, size_t wire_len,
                              uint16_t *udp_size) {
    size_t offset = DNS_HEADER_LEN;
    size_t i, section;
    uint16_t qd, counts[3];
    int found = 0;

    if (!wire || !udp_size || wire_len < DNS_HEADER_LEN) return -1;
    *udp_size = 0;
    if (!(read_be16(wire + 2) & 0x8000u)) return -1;
    qd = read_be16(wire + 4);
    counts[0] = read_be16(wire + 6);
    counts[1] = read_be16(wire + 8);
    counts[2] = read_be16(wire + 10);

    for (i = 0; i < qd; ++i) {
        hc_dns_name question;
        size_t consumed = 0;
        if (get_name(wire, wire_len, offset, wire_len,
                     &question, &consumed) || consumed + 4u > wire_len)
            return -1;
        offset = consumed + 4u;
    }

    for (section = 0; section < 3u; ++section) {
        for (i = 0; i < counts[section]; ++i) {
            hc_dns_name owner;
            size_t consumed = 0, rd, rdlen, rdend;
            uint16_t type, class_code;
            if (get_name(wire, wire_len, offset, wire_len,
                         &owner, &consumed) || consumed + 10u > wire_len)
                return -1;
            type = read_be16(wire + consumed);
            class_code = read_be16(wire + consumed + 2u);
            rdlen = read_be16(wire + consumed + 8u);
            rd = consumed + 10u;
            if (rd > wire_len || rdlen > wire_len - rd) return -1;
            rdend = rd + rdlen;

            if (type == DNS_TYPE_OPT) {
                size_t option_offset = rd;
                if (section != 2u || owner.count != 0u || found)
                    return -1;
                while (option_offset < rdend) {
                    uint16_t option_len;
                    if (rdend - option_offset < 4u) return -1;
                    option_len = read_be16(wire + option_offset + 2u);
                    option_offset += 4u;
                    if ((size_t)option_len > rdend - option_offset)
                        return -1;
                    option_offset += option_len;
                }
                found = 1;
                *udp_size = class_code;
            }
            offset = rdend;
        }
    }
    if (offset != wire_len) return -1;
    return found ? 1 : 0;
}

static int decode_name_carrier(const uint8_t *wire, size_t wire_len,
                               size_t rdata, size_t rdlen, size_t skip,
                               char domain_labels[128][64],
                               size_t domain_count,
                               uint8_t **decoded, size_t *decoded_len) {
    hc_dns_name target;
    size_t consumed = 0, rdata_end, prefix = 0, encoded_len = 0, i;
    uint8_t *encoded;
    int suffix_ok;

    if (rdata > wire_len || rdlen > wire_len - rdata ||
        skip > rdlen || rdlen - skip < 2u)
        return -1;
    rdata_end = rdata + rdlen;
    if (get_name(wire, wire_len, rdata + skip, rdata_end,
                 &target, &consumed) || consumed > rdata_end)
        return -1;

    suffix_ok = name_has_suffix(&target, domain_labels, domain_count, &prefix);
    if (!suffix_ok && !name_has_placeholder(&target, &prefix)) return -1;
    if (prefix == 0) return -1;
    for (i = 0; i < prefix; ++i)
        encoded_len += target.lengths[i];
    if (!encoded_len || encoded_len > 4096u) return -1;

    encoded = malloc(encoded_len);
    if (!encoded) return -1;
    encoded_len = 0;
    for (i = 0; i < prefix; ++i) {
        size_t j;
        for (j = 0; j < target.lengths[i]; ++j)
            encoded[encoded_len++] =
                (uint8_t)toupper((unsigned char)target.labels[i][j]);
    }
    if (base32_decode(encoded, encoded_len, decoded, decoded_len)) {
        free(encoded);
        return -1;
    }
    free(encoded);
    return 0;
}

static int decode_txt_rdata(const uint8_t *wire, size_t rd, size_t rdlen,
                            uint8_t **decoded, size_t *decoded_len) {
    size_t pos = rd;
    size_t end = rd + rdlen;
    uint8_t *all = NULL;
    size_t total = 0;

    while (pos < end) {
        size_t len = wire[pos++];
        if (len > end - pos) {
            free(all);
            return -1;
        }
        if (append_bytes(&all, &total, wire + pos, len)) {
            free(all);
            return -1;
        }
        pos += len;
    }
    *decoded = all;
    *decoded_len = total;
    return 0;
}

uint16_t hc_response_qtype(const uint8_t *wire, size_t wire_len,
                           uint16_t fallback) {
    hc_dns_name question;
    size_t consumed = 0;
    uint16_t qd, qtype;

    if (!wire || wire_len < DNS_HEADER_LEN) return fallback;
    qd = read_be16(wire + 4);
    if (qd == 0) return fallback;
    if (get_name(wire, wire_len, DNS_HEADER_LEN, wire_len,
                 &question, &consumed) || consumed + 4u > wire_len)
        return 0;
    qtype = read_be16(wire + consumed);
    return hc_is_supported_qtype(qtype) ? qtype : 0;
}

int hc_decode_response(const uint8_t *wire, size_t wire_len,
                       const char *domain, uint16_t qtype,
                       uint8_t **payload, size_t *payload_len) {
    char domain_labels[128][64];
    size_t domain_count = 0, offset = DNS_HEADER_LEN;
    size_t i, total = 0;
    uint16_t flags, qd, answer_count, authority_count, additional_count;
    uint8_t *all = NULL;
    uint16_t question_qtype = 0;
    const hc_carrier_definition *carrier;
#ifdef SD_AUTOSC_PROBE
    uint8_t address_parts[256][15] = {{0}};
    uint8_t address_part_lengths[256] = {0};
    uint8_t address_seen[256] = {0};
    int address_highest = -1;
#endif

    if (!wire || !payload || !payload_len || wire_len < DNS_HEADER_LEN ||
        domain_split(domain, domain_labels, &domain_count))
        return -1;
    *payload = NULL;
    *payload_len = 0;
#ifndef SD_AUTOSC_PROBE
    if (qtype == HC_QTYPE_AUTO)
        qtype = hc_response_qtype(wire, wire_len, 0);
#endif
    carrier = hc_carrier_find(qtype);
    if (!carrier) return -1;

    flags = read_be16(wire + 2);
    if (!(flags & 0x8000u) || (flags & 0x000Fu) ||
        (flags & 0x0200u)) return 0;
    qd = read_be16(wire + 4);
    answer_count = read_be16(wire + 6);
    authority_count = read_be16(wire + 8);
    additional_count = read_be16(wire + 10);

    for (i = 0; i < qd; ++i) {
        hc_dns_name question;
        size_t consumed = 0;
        if (get_name(wire, wire_len, offset, wire_len,
                     &question, &consumed) || consumed + 4u > wire_len)
            goto malformed;
        if (i == 0) question_qtype = read_be16(wire + consumed);
        offset = consumed + 4u;
    }
    if (question_qtype && question_qtype != qtype) return 0;

    for (i = 0; i < (size_t)answer_count + authority_count +
                    additional_count; ++i) {
        hc_dns_name owner;
        size_t consumed = 0, rd, rdlen, rdend, prefix = 0;
        uint16_t type, class_code;
        uint8_t *part = NULL;
        size_t part_len = 0;
        int decode_rc = -1;

        if (get_name(wire, wire_len, offset, wire_len,
                     &owner, &consumed) || consumed + 10u > wire_len)
            goto malformed;
        type = read_be16(wire + consumed);
        class_code = read_be16(wire + consumed + 2u);
        rdlen = read_be16(wire + consumed + 8u);
        rd = consumed + 10u;
        if (rd > wire_len || rdlen > wire_len - rd) goto malformed;
        rdend = rd + rdlen;

#ifdef SD_AUTOSC_PROBE
        if (i < answer_count && type == qtype &&
            class_code == DNS_CLASS_IN &&
            name_has_suffix(&owner, domain_labels, domain_count, &prefix)) {
#else
        if (i < answer_count && type == qtype &&
            class_code == DNS_CLASS_IN &&
            name_has_suffix(&owner, domain_labels, domain_count, &prefix) &&
            prefix > 0) {
#endif
            switch (carrier->response_encoding) {
            case HC_CARRIER_RESPONSE_OPAQUE:
                part = malloc(rdlen ? rdlen : 1u);
                if (part) {
                    if (rdlen) memcpy(part, wire + rd, rdlen);
                    part_len = rdlen;
                    decode_rc = 0;
                }
                break;
            case HC_CARRIER_RESPONSE_TXT:
                decode_rc = decode_txt_rdata(wire, rd, rdlen,
                                             &part, &part_len);
                break;
            case HC_CARRIER_RESPONSE_NAME:
                decode_rc = decode_name_carrier(
                    wire, wire_len, rd, rdlen,
                    carrier->response_prefix_len, domain_labels,
                    domain_count, &part, &part_len);
                break;
#ifdef SD_AUTOSC_PROBE
            case HC_CARRIER_RESPONSE_INDEXED_ADDRESS: {
                size_t expected = qtype == 1u ? 4u : 16u;
                uint8_t index;
                size_t fragment_len;
                if ((qtype != 1u && qtype != 28u) || rdlen != expected)
                    goto malformed;
                index = wire[rd];
                fragment_len = rdlen - 1u;
                if (address_seen[index]) {
                    if (address_part_lengths[index] != fragment_len ||
                        memcmp(address_parts[index], wire + rd + 1u,
                               fragment_len) != 0)
                        goto malformed;
                } else {
                    memcpy(address_parts[index], wire + rd + 1u,
                           fragment_len);
                    address_part_lengths[index] = (uint8_t)fragment_len;
                    address_seen[index] = 1u;
                    if ((int)index > address_highest)
                        address_highest = (int)index;
                }
                decode_rc = 1; /* Joined in fragment-index order after parsing. */
                break;
            }
            case HC_CARRIER_RESPONSE_SVCB_PRIVATE_PARAM: {
                size_t value_len;
                if (rdlen < 7u || read_be16(wire + rd) != 1u ||
                    wire[rd + 2u] != 0u ||
                    read_be16(wire + rd + 3u) != 65280u)
                    goto malformed;
                value_len = read_be16(wire + rd + 5u);
                if (value_len != rdlen - 7u) goto malformed;
                part = malloc(value_len ? value_len : 1u);
                if (!part) goto malformed;
                if (value_len) memcpy(part, wire + rd + 7u, value_len);
                part_len = value_len;
                decode_rc = 0;
                break;
            }
#endif
            default:
                break;
            }
            if (decode_rc == 0 &&
                append_bytes(&all, &total, part, part_len)) {
                free(part);
                goto malformed;
            }
            free(part);
        }
        offset = rdend;
    }
#ifdef SD_AUTOSC_PROBE
    if (carrier->response_encoding == HC_CARRIER_RESPONSE_INDEXED_ADDRESS &&
        address_highest >= 0) {
        uint8_t framed[256u * 15u];
        size_t framed_len = 0, expected_len, index;
        for (index = 0; index <= (size_t)address_highest; ++index) {
            if (!address_seen[index] ||
                address_part_lengths[index] > sizeof(framed) - framed_len)
                goto malformed;
            memcpy(framed + framed_len, address_parts[index],
                   address_part_lengths[index]);
            framed_len += address_part_lengths[index];
        }
        if (framed_len < 2u) goto malformed;
        expected_len = read_be16(framed);
        if (expected_len > framed_len - 2u ||
            append_bytes(&all, &total, framed + 2u, expected_len))
            goto malformed;
    }
#endif
    if (offset != wire_len) goto malformed;
    *payload = all;
    *payload_len = total;
    return 0;

malformed:
    free(all);
    return -1;
}

int hc_dispatch_packets(const uint8_t *payload, size_t payload_len,
                        hc_packet_cb callback, void *ctx) {
    size_t offset = 0;
    if ((!payload && payload_len) || !callback) return -1;
    while (offset < payload_len) {
        uint16_t len;
        if (payload_len - offset < 2u) return -1;
        len = read_be16(payload + offset);
        offset += 2u;
        if (!len || len > payload_len - offset ||
            callback(payload + offset, len, ctx))
            return -1;
        offset += len;
    }
    return 0;
}

int hc_has_matching_kcp_push(const uint8_t *packet, size_t packet_len,
                             uint32_t expected_conv) {
    size_t offset = 0;
    int found = 0;

    if (!packet || !packet_len) return 0;
    while (offset < packet_len) {
        uint32_t conv, data_len;
        uint8_t command;
        if (packet_len - offset < KCP_HEADER_LEN) return 0;
        conv = read_le32(packet + offset);
        command = packet[offset + 4u];
        data_len = read_le32(packet + offset + 20u);
        if (data_len > packet_len - offset - KCP_HEADER_LEN) return 0;
        if (conv == expected_conv && command == 81u && data_len)
            found = 1;
        offset += KCP_HEADER_LEN + (size_t)data_len;
    }
    return found;
}

/* Return the next PUSH identity (conversation, sequence number and payload
 * length), skipping other KCP segments. KCP changes the timestamp on retry,
 * so timestamps and payload bytes are intentionally excluded. */
static int next_kcp_push_identity(const uint8_t *packet, size_t packet_len,
                                  size_t *offset, uint32_t expected_conv,
                                  uint32_t *sequence, uint32_t *data_len_out) {
    while (*offset < packet_len) {
        size_t remaining = packet_len - *offset;
        uint32_t conv, data_len;
        uint8_t command;
        if (remaining < KCP_HEADER_LEN) return -1;
        conv = read_le32(packet + *offset);
        command = packet[*offset + 4u];
        data_len = read_le32(packet + *offset + 20u);
        if (data_len > remaining - KCP_HEADER_LEN) return -1;
        *offset += KCP_HEADER_LEN + (size_t)data_len;
        if (conv == expected_conv && command == 81u && data_len > 0) {
            *sequence = read_le32(packet + *offset -
                                  KCP_HEADER_LEN - (size_t)data_len + 12u);
            *data_len_out = data_len;
            return 1;
        }
    }
    return 0;
}

int hc_same_kcp_push_identity(const uint8_t *a, size_t a_len,
                              const uint8_t *b, size_t b_len,
                              uint32_t expected_conv) {
    size_t a_offset = 0, b_offset = 0;
    int matched = 0;
    if (!a || !b || !a_len || !b_len || !expected_conv) return 0;
    for (;;) {
        uint32_t a_sequence = 0, b_sequence = 0;
        uint32_t a_data_len = 0, b_data_len = 0;
        int a_rc = next_kcp_push_identity(
            a, a_len, &a_offset, expected_conv, &a_sequence, &a_data_len);
        int b_rc = next_kcp_push_identity(
            b, b_len, &b_offset, expected_conv, &b_sequence, &b_data_len);
        if (a_rc < 0 || b_rc < 0 || a_rc != b_rc) return 0;
        if (a_rc == 0) return matched;
        if (a_sequence != b_sequence || a_data_len != b_data_len) return 0;
        matched = 1;
    }
}

void hc_packet_queue_init(hc_packet_queue *queue, size_t limit) {
    if (!queue) return;
    memset(queue, 0, sizeof(*queue));
    queue->limit = limit ? limit : 128u;
}

void hc_packet_queue_destroy(hc_packet_queue *queue) {
    hc_packet *packet, *next;
    if (!queue) return;
    for (packet = queue->head; packet; packet = next) {
        next = packet->next;
        free(packet->data);
        free(packet);
    }
    memset(queue, 0, sizeof(*queue));
}

int hc_packet_queue_push(hc_packet_queue *queue, const uint8_t *data,
                         size_t len) {
    hc_packet *packet;
    if (!queue || (!data && len) || queue->count >= queue->limit) return -1;
    packet = calloc(1, sizeof(*packet));
    if (!packet) return -1;
    packet->data = malloc(len ? len : 1u);
    if (!packet->data) {
        free(packet);
        return -1;
    }
    if (len) memcpy(packet->data, data, len);
    packet->len = len;
    if (queue->tail) queue->tail->next = packet;
    else queue->head = packet;
    queue->tail = packet;
    queue->count++;
    return 0;
}

int hc_packet_queue_pop(hc_packet_queue *queue, uint8_t **data, size_t *len) {
    hc_packet *packet;
    if (!queue || !data || !len || !(packet = queue->head)) return 0;
    queue->head = packet->next;
    if (!queue->head) queue->tail = NULL;
    queue->count--;
    *data = packet->data;
    *len = packet->len;
    free(packet);
    return 1;
}

int hc_take_selected_poll(hc_packet_queue *replay,
                          hc_packet_queue *outgoing,
                          uint8_t **packet, size_t *packet_len,
                          int *is_replay) {
    int rc;
    if (!packet || !packet_len || !is_replay) return -1;
    *packet = NULL;
    *packet_len = 0;
    *is_replay = 0;
    rc = hc_packet_queue_pop(replay, packet, packet_len);
    if (rc) {
        *is_replay = 1;
        return 1;
    }
    return hc_packet_queue_pop(outgoing, packet, packet_len);
}
