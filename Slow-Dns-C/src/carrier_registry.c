#include "carrier_registry.h"
#include "httpcustom.h"

#include <ctype.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* Keep the proven AUTO order. This is the single source of truth for all
 * currently implemented QTYPE names, encoders, response decoders and prefixes. */
static const hc_carrier_definition carriers[] = {
    { HC_QTYPE_TXT,   "TXT",   HC_CARRIER_QUERY_BASE32, HC_CARRIER_RESPONSE_TXT,    0 },
    { HC_QTYPE_NS,    "NS",    HC_CARRIER_QUERY_BASE32, HC_CARRIER_RESPONSE_NAME,   0 },
    { HC_QTYPE_CNAME, "CNAME", HC_CARRIER_QUERY_BASE32, HC_CARRIER_RESPONSE_NAME,   0 },
    { HC_QTYPE_SRV,   "SRV",   HC_CARRIER_QUERY_BASE32, HC_CARRIER_RESPONSE_NAME,   6 },
    { HC_QTYPE_MX,    "MX",    HC_CARRIER_QUERY_BASE32, HC_CARRIER_RESPONSE_NAME,   2 },
    { HC_QTYPE_NULL,  "NULL",  HC_CARRIER_QUERY_COMPACT_BASE64, HC_CARRIER_RESPONSE_OPAQUE, 0 }
};

size_t hc_carrier_count(void) {
    return sizeof(carriers) / sizeof(carriers[0]);
}

const hc_carrier_definition *hc_carrier_at(size_t index) {
    return index < hc_carrier_count() ? &carriers[index] : NULL;
}

const hc_carrier_definition *hc_carrier_find(uint16_t qtype) {
    size_t i;
    for (i = 0; i < hc_carrier_count(); ++i)
        if (carriers[i].qtype == qtype) return &carriers[i];
    return NULL;
}

static int ascii_case_equal(const char *left, const char *right) {
    size_t i;
    if (!left || !right) return 0;
    for (i = 0; left[i] && right[i]; ++i)
        if (tolower((unsigned char)left[i]) != tolower((unsigned char)right[i]))
            return 0;
    return left[i] == '\0' && right[i] == '\0';
}

int hc_carrier_parse(const char *text, uint16_t *qtype) {
    size_t i;
    unsigned long numeric = 0;
    const unsigned char *p;

    if (!text || !*text || !qtype) return -1;
    if (ascii_case_equal(text, "auto") || strcmp(text, "0") == 0) {
        *qtype = HC_QTYPE_AUTO;
        return 0;
    }
    for (i = 0; i < hc_carrier_count(); ++i) {
        if (ascii_case_equal(text, carriers[i].name)) {
            *qtype = carriers[i].qtype;
            return 0;
        }
    }
    p = (const unsigned char *)text;
    while (*p) {
        if (*p < '0' || *p > '9') return -1;
        numeric = numeric * 10u + (unsigned long)(*p - '0');
        if (numeric > UINT16_MAX) return -1;
        ++p;
    }
    for (i = 0; i < hc_carrier_count(); ++i) {
        if (carriers[i].qtype == (uint16_t)numeric) {
            *qtype = (uint16_t)numeric;
            return 0;
        }
    }
    return -1;
}

const char *hc_carrier_name(uint16_t qtype) {
    const hc_carrier_definition *carrier = hc_carrier_find(qtype);
    return carrier ? carrier->name : "UNKNOWN";
}

int hc_carrier_is_supported(uint16_t qtype) {
    return hc_carrier_find(qtype) != NULL;
}

uint16_t hc_carrier_next_auto(uint16_t current) {
    size_t i;
    for (i = 0; i < hc_carrier_count(); ++i)
        if (carriers[i].qtype == current)
            return carriers[(i + 1u) % hc_carrier_count()].qtype;
    return carriers[0].qtype;
}
