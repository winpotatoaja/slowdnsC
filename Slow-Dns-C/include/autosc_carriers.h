#ifndef AUTOSC_CARRIERS_H
#define AUTOSC_CARRIERS_H

#include <stddef.h>
#include <stdint.h>

#define AUTOSC_DNS_CLASS_IN 1u
#define AUTOSC_MAX_ANSWER_RECORDS 256u
#define AUTOSC_SVCB_PRIVATE_KEY 65280u
#define AUTOSC_SVCB_FIXED_RDATA_LEN 7u

typedef struct autosc_rr_record {
    uint16_t type;
    uint16_t class_code;
    uint32_t ttl;
    uint8_t *rdata;
    size_t rdlength;
} autosc_rr_record;

/* Experimental AutoSC response-RDATA codec only. This does not build DNS
 * packets/QNAMEs or define the query-side session frame. It is intentionally
 * separate from the legacy DNSTT carrier registry and production path. */
int autosc_carrier_is_supported(uint16_t qtype);
const char *autosc_carrier_name(uint16_t qtype);

int autosc_carrier_encode_answers(uint16_t qtype,
                                  const uint8_t *payload, size_t payload_len,
                                  uint32_t ttl,
                                  autosc_rr_record **records,
                                  size_t *record_count);

/* Caller validates DNS header, flags, response code, question, answer owner
 * names/zone and TC bit before passing answer RDATA to this function. */
int autosc_carrier_decode_answers(uint16_t qtype,
                                  const autosc_rr_record *records,
                                  size_t record_count,
                                  uint8_t **payload,
                                  size_t *payload_len);

void autosc_carrier_free_records(autosc_rr_record *records,
                                 size_t record_count);

#endif
