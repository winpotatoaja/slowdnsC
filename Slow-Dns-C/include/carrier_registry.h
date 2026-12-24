#ifndef SLOWDNS_CARRIER_REGISTRY_H
#define SLOWDNS_CARRIER_REGISTRY_H

#include <stddef.h>
#include <stdint.h>

/* Protocol-scoped metadata: DNS RR numbers are standard wire identifiers;
 * these codecs describe the existing client/server carrier payload contract. */
typedef enum hc_carrier_query_encoding {
    HC_CARRIER_QUERY_BASE32 = 1,
    HC_CARRIER_QUERY_COMPACT_BASE64 = 2
} hc_carrier_query_encoding;

typedef enum hc_carrier_response_encoding {
    HC_CARRIER_RESPONSE_TXT = 1,
    HC_CARRIER_RESPONSE_OPAQUE = 2,
    HC_CARRIER_RESPONSE_NAME = 3,
    /* Research-only response codecs enabled by SD_AUTOSC_PROBE builds. */
    HC_CARRIER_RESPONSE_INDEXED_ADDRESS = 4,
    HC_CARRIER_RESPONSE_SVCB_PRIVATE_PARAM = 5
} hc_carrier_response_encoding;

typedef struct hc_carrier_definition {
    uint16_t qtype;
    const char *name;
    hc_carrier_query_encoding query_encoding;
    hc_carrier_response_encoding response_encoding;
    uint8_t response_prefix_len;
} hc_carrier_definition;

const hc_carrier_definition *hc_carrier_find(uint16_t qtype);
const hc_carrier_definition *hc_carrier_at(size_t index);
size_t hc_carrier_count(void);
int hc_carrier_parse(const char *text, uint16_t *qtype);
const char *hc_carrier_name(uint16_t qtype);
int hc_carrier_is_supported(uint16_t qtype);
uint16_t hc_carrier_next_auto(uint16_t current);

#endif
