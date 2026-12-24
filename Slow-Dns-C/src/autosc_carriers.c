#include "autosc_carriers.h"

#include <stdlib.h>
#include <string.h>

enum {
    AUTOSC_QTYPE_A = 1,
    AUTOSC_QTYPE_AAAA = 28,
    AUTOSC_QTYPE_CERT = 37,
    AUTOSC_QTYPE_HTTPS = 65,
    AUTOSC_QTYPE_OPENPGPKEY = 61,
    AUTOSC_QTYPE_SSHFP = 44,
    AUTOSC_QTYPE_SVCB = 64,
    AUTOSC_QTYPE_TLSA = 52
};

static uint16_t read_be16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static void write_be16(uint8_t *p, uint16_t value) {
    p[0] = (uint8_t)(value >> 8);
    p[1] = (uint8_t)value;
}

int autosc_carrier_is_supported(uint16_t qtype) {
    switch (qtype) {
    case AUTOSC_QTYPE_A:
    case AUTOSC_QTYPE_AAAA:
    case AUTOSC_QTYPE_CERT:
    case AUTOSC_QTYPE_HTTPS:
    case AUTOSC_QTYPE_OPENPGPKEY:
    case AUTOSC_QTYPE_SSHFP:
    case AUTOSC_QTYPE_SVCB:
    case AUTOSC_QTYPE_TLSA:
        return 1;
    default:
        return 0;
    }
}

const char *autosc_carrier_name(uint16_t qtype) {
    switch (qtype) {
    case AUTOSC_QTYPE_A: return "A";
    case AUTOSC_QTYPE_AAAA: return "AAAA";
    case AUTOSC_QTYPE_CERT: return "CERT";
    case AUTOSC_QTYPE_HTTPS: return "HTTPS";
    case AUTOSC_QTYPE_OPENPGPKEY: return "OPENPGPKEY";
    case AUTOSC_QTYPE_SSHFP: return "SSHFP";
    case AUTOSC_QTYPE_SVCB: return "SVCB";
    case AUTOSC_QTYPE_TLSA: return "TLSA";
    default: return "UNKNOWN";
    }
}

void autosc_carrier_free_records(autosc_rr_record *records,
                                 size_t record_count) {
    size_t i;
    if (!records) return;
    for (i = 0; i < record_count; ++i) free(records[i].rdata);
    free(records);
}

static int alloc_record_array(size_t count, autosc_rr_record **records) {
    autosc_rr_record *items;
    if (!records || count == 0 || count > AUTOSC_MAX_ANSWER_RECORDS) return -1;
    items = calloc(count, sizeof(*items));
    if (!items) return -1;
    *records = items;
    return 0;
}

static int encode_address_answers(uint16_t qtype,
                                  const uint8_t *payload, size_t payload_len,
                                  uint32_t ttl,
                                  autosc_rr_record **records,
                                  size_t *record_count) {
    const size_t width = qtype == AUTOSC_QTYPE_A ? 4u : 16u;
    const size_t chunk_len = width - 1u;
    uint8_t *framed;
    size_t framed_len, count, i;
    autosc_rr_record *items = NULL;

    if (payload_len > UINT16_MAX ||
        payload_len > chunk_len * AUTOSC_MAX_ANSWER_RECORDS - 2u)
        return -1;
    framed_len = payload_len + 2u;
    count = (framed_len + chunk_len - 1u) / chunk_len;
    if (count == 0 || count > AUTOSC_MAX_ANSWER_RECORDS ||
        alloc_record_array(count, &items) != 0)
        return -1;
    framed = malloc(framed_len);
    if (!framed) {
        free(items);
        return -1;
    }
    write_be16(framed, (uint16_t)payload_len);
    if (payload_len) memcpy(framed + 2u, payload, payload_len);

    for (i = 0; i < count; ++i) {
        size_t offset = i * chunk_len;
        size_t remaining = framed_len - offset;
        size_t copy_len = remaining < chunk_len ? remaining : chunk_len;
        items[i].type = qtype;
        items[i].class_code = AUTOSC_DNS_CLASS_IN;
        items[i].ttl = ttl;
        items[i].rdlength = width;
        items[i].rdata = calloc(width, 1u);
        if (!items[i].rdata) {
            free(framed);
            autosc_carrier_free_records(items, count);
            return -1;
        }
        items[i].rdata[0] = (uint8_t)i;
        memcpy(items[i].rdata + 1u, framed + offset, copy_len);
    }

    free(framed);
    *records = items;
    *record_count = count;
    return 0;
}

int autosc_carrier_encode_answers(uint16_t qtype,
                                  const uint8_t *payload, size_t payload_len,
                                  uint32_t ttl,
                                  autosc_rr_record **records,
                                  size_t *record_count) {
    autosc_rr_record *items;
    size_t rdata_len;

    if (!records || !record_count) return -1;
    *records = NULL;
    *record_count = 0;
    if ((!payload && payload_len) || !autosc_carrier_is_supported(qtype))
        return -1;

    if (qtype == AUTOSC_QTYPE_A || qtype == AUTOSC_QTYPE_AAAA)
        return encode_address_answers(qtype, payload, payload_len, ttl,
                                      records, record_count);

    if (qtype == AUTOSC_QTYPE_SVCB || qtype == AUTOSC_QTYPE_HTTPS) {
        if (payload_len > UINT16_MAX - AUTOSC_SVCB_FIXED_RDATA_LEN) return -1;
        rdata_len = AUTOSC_SVCB_FIXED_RDATA_LEN + payload_len;
    } else {
        if (payload_len > UINT16_MAX) return -1;
        rdata_len = payload_len;
    }

    if (alloc_record_array(1u, &items) != 0) return -1;
    items[0].type = qtype;
    items[0].class_code = AUTOSC_DNS_CLASS_IN;
    items[0].ttl = ttl;
    items[0].rdlength = rdata_len;
    items[0].rdata = malloc(rdata_len ? rdata_len : 1u);
    if (!items[0].rdata) {
        free(items);
        return -1;
    }

    if (qtype == AUTOSC_QTYPE_SVCB || qtype == AUTOSC_QTYPE_HTTPS) {
        /* SvcPriority=1, TargetName=root, one SvcParam (key 65280). */
        write_be16(items[0].rdata, 1u);
        items[0].rdata[2] = 0u;
        write_be16(items[0].rdata + 3u, AUTOSC_SVCB_PRIVATE_KEY);
        write_be16(items[0].rdata + 5u, (uint16_t)payload_len);
        if (payload_len) memcpy(items[0].rdata + 7u, payload, payload_len);
    } else if (payload_len) {
        /* CERT, SSHFP, TLSA and OPENPGPKEY carry opaque payload bytes. */
        memcpy(items[0].rdata, payload, payload_len);
    }

    *records = items;
    *record_count = 1u;
    return 0;
}

static int decode_address_answers(uint16_t qtype,
                                  const autosc_rr_record *records,
                                  size_t record_count,
                                  uint8_t **payload,
                                  size_t *payload_len) {
    const size_t width = qtype == AUTOSC_QTYPE_A ? 4u : 16u;
    const size_t chunk_len = width - 1u;
    uint8_t chunks[AUTOSC_MAX_ANSWER_RECORDS][15];
    uint8_t seen[AUTOSC_MAX_ANSWER_RECORDS] = {0};
    uint8_t framed[AUTOSC_MAX_ANSWER_RECORDS * 15u];
    size_t seen_count = 0, max_index = 0, i;
    size_t framed_len, decoded_len, expected_count;
    uint8_t *out;

    if (!records || record_count == 0 ||
        record_count > AUTOSC_MAX_ANSWER_RECORDS)
        return -1;
    memset(chunks, 0, sizeof(chunks));

    for (i = 0; i < record_count; ++i) {
        unsigned index;
        if (records[i].type != qtype ||
            records[i].class_code != AUTOSC_DNS_CLASS_IN ||
            records[i].rdlength != width || !records[i].rdata)
            return -1;
        index = records[i].rdata[0];
        if (seen[index]) {
            if (memcmp(chunks[index], records[i].rdata + 1u,
                       chunk_len) != 0)
                return -1;
            continue;
        }
        memcpy(chunks[index], records[i].rdata + 1u, chunk_len);
        seen[index] = 1u;
        ++seen_count;
        if (index > max_index) max_index = index;
    }

    if (seen_count == 0 || max_index + 1u != seen_count) return -1;
    framed_len = seen_count * chunk_len;
    for (i = 0; i < seen_count; ++i) {
        if (!seen[i]) return -1;
        memcpy(framed + i * chunk_len, chunks[i], chunk_len);
    }
    decoded_len = read_be16(framed);
    if (decoded_len > framed_len - 2u) return -1;
    expected_count = (decoded_len + 2u + chunk_len - 1u) / chunk_len;
    if (expected_count != seen_count) return -1;

    out = malloc(decoded_len ? decoded_len : 1u);
    if (!out) return -1;
    if (decoded_len) memcpy(out, framed + 2u, decoded_len);
    *payload = out;
    *payload_len = decoded_len;
    return 0;
}

int autosc_carrier_decode_answers(uint16_t qtype,
                                  const autosc_rr_record *records,
                                  size_t record_count,
                                  uint8_t **payload,
                                  size_t *payload_len) {
    const autosc_rr_record *rr;
    uint8_t *out;
    size_t len;

    if (!payload || !payload_len) return -1;
    *payload = NULL;
    *payload_len = 0;
    if (!records || record_count == 0 ||
        !autosc_carrier_is_supported(qtype))
        return -1;

    if (qtype == AUTOSC_QTYPE_A || qtype == AUTOSC_QTYPE_AAAA)
        return decode_address_answers(qtype, records, record_count,
                                      payload, payload_len);
    if (record_count != 1u) return -1;
    rr = &records[0];
    if (rr->type != qtype || rr->class_code != AUTOSC_DNS_CLASS_IN ||
        (!rr->rdata && rr->rdlength))
        return -1;

    if (qtype == AUTOSC_QTYPE_SVCB || qtype == AUTOSC_QTYPE_HTTPS) {
        if (rr->rdlength < AUTOSC_SVCB_FIXED_RDATA_LEN ||
            read_be16(rr->rdata) != 1u || rr->rdata[2] != 0u ||
            read_be16(rr->rdata + 3u) != AUTOSC_SVCB_PRIVATE_KEY)
            return -1;
        len = read_be16(rr->rdata + 5u);
        if (len != rr->rdlength - AUTOSC_SVCB_FIXED_RDATA_LEN) return -1;
        out = malloc(len ? len : 1u);
        if (!out) return -1;
        if (len) memcpy(out, rr->rdata + AUTOSC_SVCB_FIXED_RDATA_LEN, len);
    } else {
        len = rr->rdlength;
        out = malloc(len ? len : 1u);
        if (!out) return -1;
        if (len) memcpy(out, rr->rdata, len);
    }

    *payload = out;
    *payload_len = len;
    return 0;
}
