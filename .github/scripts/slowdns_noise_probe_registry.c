#include "carrier_registry.h"
#include "httpcustom.h"

#include <ctype.h>
#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define PROBE_QTYPE_MIN 0u
#define PROBE_QTYPE_MAX 265u
#define PROBE_QTYPE_COUNT (PROBE_QTYPE_MAX - PROBE_QTYPE_MIN + 1u)

static hc_carrier_definition probe_carriers[PROBE_QTYPE_COUNT];
static char probe_names[PROBE_QTYPE_COUNT][16];
static pthread_once_t probe_registry_once = PTHREAD_ONCE_INIT;

static const char *known_name(uint16_t qtype) {
    switch (qtype) {
    case 1: return "A";
    case 2: return "NS";
    case 5: return "CNAME";
    case 10: return "NULL";
    case 15: return "MX";
    case 16: return "TXT";
    case 28: return "AAAA";
    case 33: return "SRV";
    case 37: return "CERT";
    case 44: return "SSHFP";
    case 52: return "TLSA";
    case 61: return "OPENPGPKEY";
    case 64: return "SVCB";
    case 65: return "HTTPS";
    default: return NULL;
    }
}

static void initialize_probe_registry(void) {
    unsigned qtype;

    for (qtype = PROBE_QTYPE_MIN; qtype <= PROBE_QTYPE_MAX; ++qtype) {
        hc_carrier_definition *carrier = &probe_carriers[qtype];
        const char *name = known_name((uint16_t)qtype);

        carrier->qtype = (uint16_t)qtype;
        if (name) {
            (void)snprintf(probe_names[qtype], sizeof(probe_names[qtype]),
                           "%s", name);
        } else {
            (void)snprintf(probe_names[qtype], sizeof(probe_names[qtype]),
                           "TYPE%u", qtype);
        }
        carrier->name = probe_names[qtype];
        carrier->query_encoding = qtype == HC_QTYPE_NULL
            ? HC_CARRIER_QUERY_COMPACT_BASE64 : HC_CARRIER_QUERY_BASE32;
        carrier->response_encoding = HC_CARRIER_RESPONSE_OPAQUE;
        carrier->response_prefix_len = 0;
    }

    /* Legacy DNSTT codecs already implemented by the production client. */
    probe_carriers[HC_QTYPE_TXT].response_encoding =
        HC_CARRIER_RESPONSE_TXT;
    probe_carriers[HC_QTYPE_NS].response_encoding =
        HC_CARRIER_RESPONSE_NAME;
    probe_carriers[HC_QTYPE_CNAME].response_encoding =
        HC_CARRIER_RESPONSE_NAME;
    probe_carriers[HC_QTYPE_MX].response_encoding =
        HC_CARRIER_RESPONSE_NAME;
    probe_carriers[HC_QTYPE_MX].response_prefix_len = 2;
    probe_carriers[HC_QTYPE_SRV].response_encoding =
        HC_CARRIER_RESPONSE_NAME;
    probe_carriers[HC_QTYPE_SRV].response_prefix_len = 6;

    /* Experimental AutoSC response layouts from the preceding KCP sweep. */
    probe_carriers[1].response_encoding =
        HC_CARRIER_RESPONSE_INDEXED_ADDRESS;
    probe_carriers[28].response_encoding =
        HC_CARRIER_RESPONSE_INDEXED_ADDRESS;
    probe_carriers[64].response_encoding =
        HC_CARRIER_RESPONSE_SVCB_PRIVATE_PARAM;
    probe_carriers[65].response_encoding =
        HC_CARRIER_RESPONSE_SVCB_PRIVATE_PARAM;

    /*
     * All other numeric QTYPEs deliberately use opaque RDATA extraction.
     * This is a discovery fallback, not a claim that each RR type has a
     * standardized or production-ready SlowDNS carrier encoding.
     */
}

size_t hc_carrier_count(void) {
    (void)pthread_once(&probe_registry_once, initialize_probe_registry);
    return PROBE_QTYPE_COUNT;
}

const hc_carrier_definition *hc_carrier_at(size_t index) {
    (void)pthread_once(&probe_registry_once, initialize_probe_registry);
    return index < PROBE_QTYPE_COUNT ? &probe_carriers[index] : NULL;
}

const hc_carrier_definition *hc_carrier_find(uint16_t qtype) {
    (void)pthread_once(&probe_registry_once, initialize_probe_registry);
    if (qtype < PROBE_QTYPE_MIN || qtype > PROBE_QTYPE_MAX) return NULL;
    return &probe_carriers[qtype];
}

static int ascii_case_equal(const char *left, const char *right) {
    size_t i;
    if (!left || !right) return 0;
    for (i = 0; left[i] && right[i]; ++i) {
        if (tolower((unsigned char)left[i]) !=
            tolower((unsigned char)right[i]))
            return 0;
    }
    return left[i] == '\0' && right[i] == '\0';
}

int hc_carrier_parse(const char *text, uint16_t *qtype) {
    char *end = NULL;
    unsigned long value;
    size_t i;

    if (!text || !*text || !qtype) return -1;
    (void)pthread_once(&probe_registry_once, initialize_probe_registry);

    errno = 0;
    value = strtoul(text, &end, 10);
    if (!errno && end != text && *end == '\0' &&
        value <= PROBE_QTYPE_MAX) {
        *qtype = (uint16_t)value;
        return 0;
    }

    for (i = 0; i < PROBE_QTYPE_COUNT; ++i) {
        if (ascii_case_equal(text, probe_carriers[i].name)) {
            *qtype = probe_carriers[i].qtype;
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
    return current >= PROBE_QTYPE_MAX
        ? (uint16_t)PROBE_QTYPE_MIN : (uint16_t)(current + 1u);
}
