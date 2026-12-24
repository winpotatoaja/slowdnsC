#ifndef SLOWDNS_XQ_RECORD_TYPE_H
#define SLOWDNS_XQ_RECORD_TYPE_H

#include <stddef.h>
#include <stdint.h>

/* Engine B's literal profile selector "AUTO" is a mode, not a DNS QTYPE. */
typedef struct sd_xq_record_selection {
    uint16_t qtype;
    uint8_t is_auto;
} sd_xq_record_selection;

/*
 * Resolve one exact, case-sensitive Engine B selector label.
 * Returns 0 on success and -1 for an unknown label or invalid arguments.
 * For "AUTO", is_auto is set and qtype is set to 0.
 */
int sd_xq_record_type_parse(const char *label, size_t label_len,
                            sd_xq_record_selection *selection);

/* Return the Engine B selector label for a numeric supported QTYPE. */
const char *sd_xq_record_type_label(uint16_t qtype);

/* True only for the fourteen numeric QTYPEs accepted by scRunXQ. */
int sd_xq_record_type_is_supported(uint16_t qtype);

/*
 * Copy the two native AUTO probe candidates, in their observed order:
 * QTYPE 16, then QTYPE 10. Returns 0 on success, -1 for a null output.
 */
int sd_xq_record_type_auto_candidates(uint16_t candidates[2]);

#endif /* SLOWDNS_XQ_RECORD_TYPE_H */
