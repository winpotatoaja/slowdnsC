#include "xq_dns_query.h"

#include "xq_qname.h"
#include "xq_record_type.h"

#include <string.h>

#define SD_XQ_DNS_HEADER_LEN 12u
#define SD_XQ_DNS_QTYPE_QCLASS_LEN 4u
#define SD_XQ_DNS_OPT_LEN 11u
#define SD_XQ_DNS_NAME_MAX 255u
#define SD_XQ_DNS_QUERY_MAX (SD_XQ_DNS_HEADER_LEN + SD_XQ_DNS_NAME_MAX + \
                             SD_XQ_DNS_QTYPE_QCLASS_LEN + SD_XQ_DNS_OPT_LEN)

/* RFC 6891 OPT: root owner, TYPE=41, UDP payload=4096, TTL=0, RDLEN=0. */
static const uint8_t sd_xq_empty_opt[SD_XQ_DNS_OPT_LEN] = {
    0x00u, 0x00u, 0x29u, 0x10u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u
};

static void sd_xq_put_u16(uint8_t *destination, uint16_t value) {
    destination[0] = (uint8_t)(value >> 8);
    destination[1] = (uint8_t)(value & 0xffu);
}

int sd_xq_dns_query_build(uint16_t transaction_id, uint16_t qtype,
                          const char *base32_payload, size_t payload_len,
                          const uint8_t *domain_suffix_wire,
                          size_t domain_suffix_wire_len,
                          uint8_t *output, size_t output_capacity,
                          size_t *output_len) {
    /* Native newXqTunnel places the one-character carrier label before the suffix. */
    static const uint8_t engineb_carrier_label[2] = {1u, (uint8_t)'0'};
    uint8_t effective_suffix[SD_XQ_DNS_NAME_MAX];
    uint8_t qname[SD_XQ_DNS_NAME_MAX];
    uint8_t packet[SD_XQ_DNS_QUERY_MAX];
    size_t effective_suffix_len;
    size_t qname_len = 0u;
    size_t question_offset;
    size_t total_len;

    if (base32_payload == NULL || domain_suffix_wire == NULL ||
        output == NULL || output_len == NULL || payload_len == 0u ||
        domain_suffix_wire_len == 0u) {
        return -1;
    }
    if (!sd_xq_record_type_is_supported(qtype)) {
        return -1;
    }
    if (domain_suffix_wire_len >
        SD_XQ_DNS_NAME_MAX - sizeof(engineb_carrier_label)) {
        return -1;
    }

    effective_suffix_len = sizeof(engineb_carrier_label) +
                           domain_suffix_wire_len;
    memcpy(effective_suffix, engineb_carrier_label,
           sizeof(engineb_carrier_label));
    memcpy(effective_suffix + sizeof(engineb_carrier_label),
           domain_suffix_wire, domain_suffix_wire_len);

    if (sd_xq_qname_build(base32_payload, payload_len,
                          effective_suffix, effective_suffix_len,
                          qname, sizeof(qname), &qname_len) != 0) {
        return -1;
    }

    total_len = SD_XQ_DNS_HEADER_LEN + qname_len +
                SD_XQ_DNS_QTYPE_QCLASS_LEN + SD_XQ_DNS_OPT_LEN;
    if (total_len > sizeof(packet) || output_capacity < total_len) {
        return -1;
    }

    memset(packet, 0, SD_XQ_DNS_HEADER_LEN);
    sd_xq_put_u16(packet, transaction_id);
    packet[2] = 0x01u; /* RD=1 */
    packet[3] = 0x00u;
    sd_xq_put_u16(packet + 4u, 1u);  /* QDCOUNT */
    sd_xq_put_u16(packet + 10u, 1u); /* ARCOUNT */

    memcpy(packet + SD_XQ_DNS_HEADER_LEN, qname, qname_len);
    question_offset = SD_XQ_DNS_HEADER_LEN + qname_len;
    sd_xq_put_u16(packet + question_offset, qtype);
    sd_xq_put_u16(packet + question_offset + 2u, 1u); /* QCLASS=IN */

    memcpy(packet + question_offset + SD_XQ_DNS_QTYPE_QCLASS_LEN,
           sd_xq_empty_opt, sizeof(sd_xq_empty_opt));
    memcpy(output, packet, total_len);
    *output_len = total_len;
    return 0;
}
