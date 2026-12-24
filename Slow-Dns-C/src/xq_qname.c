#include "xq_qname.h"

#include <string.h>

/* DNS wire-format constraints: 63 octets per label, 255 per expanded name. */
#define SD_XQ_DNS_LABEL_MAX 63u
#define SD_XQ_DNS_NAME_MAX 255u

static int sd_xq_is_base32_char(unsigned char c) {
    return (c >= (unsigned char)'A' && c <= (unsigned char)'Z') ||
           (c >= (unsigned char)'2' && c <= (unsigned char)'7');
}

static int sd_xq_validate_suffix(const uint8_t *suffix, size_t suffix_len) {
    size_t offset = 0u;

    if (suffix == NULL || suffix_len == 0u || suffix_len > SD_XQ_DNS_NAME_MAX) {
        return -1;
    }

    while (offset < suffix_len) {
        uint8_t label_len = suffix[offset++];

        if (label_len == 0u) {
            return offset == suffix_len ? 0 : -1;
        }
        if (label_len > SD_XQ_DNS_LABEL_MAX ||
            (size_t)label_len > suffix_len - offset) {
            return -1;
        }
        offset += (size_t)label_len;
    }

    return -1; /* Missing root-label terminator. */
}

int sd_xq_qname_build(const char *base32_payload, size_t payload_len,
                      const uint8_t *suffix_wire, size_t suffix_wire_len,
                      uint8_t *output, size_t output_capacity,
                      size_t *output_len) {
    size_t payload_labels;
    size_t payload_wire_len;
    size_t total_len;
    size_t offset = 0u;
    size_t consumed = 0u;

    if (base32_payload == NULL || output == NULL || output_len == NULL ||
        payload_len == 0u) {
        return -1;
    }
    if (sd_xq_validate_suffix(suffix_wire, suffix_wire_len) != 0) {
        return -1;
    }

    /* Count one length octet per carrier label, plus the payload bytes. */
    payload_labels = payload_len / SD_XQ_DNS_LABEL_MAX;
    if ((payload_len % SD_XQ_DNS_LABEL_MAX) != 0u) {
        ++payload_labels;
    }
    if (payload_len > SIZE_MAX - payload_labels) {
        return -1;
    }
    payload_wire_len = payload_len + payload_labels;
    if (payload_wire_len > SD_XQ_DNS_NAME_MAX - suffix_wire_len) {
        return -1;
    }
    total_len = payload_wire_len + suffix_wire_len;
    if (total_len > SD_XQ_DNS_NAME_MAX || output_capacity < total_len) {
        return -1;
    }

    while (consumed < payload_len) {
        size_t label_len = payload_len - consumed;
        size_t i;

        if (label_len > SD_XQ_DNS_LABEL_MAX) {
            label_len = SD_XQ_DNS_LABEL_MAX;
        }
        for (i = 0u; i < label_len; ++i) {
            if (!sd_xq_is_base32_char((unsigned char)base32_payload[consumed + i])) {
                return -1;
            }
        }

        output[offset++] = (uint8_t)label_len;
        memcpy(output + offset, base32_payload + consumed, label_len);
        offset += label_len;
        consumed += label_len;
    }

    memcpy(output + offset, suffix_wire, suffix_wire_len);
    offset += suffix_wire_len;
    *output_len = offset;
    return 0;
}
