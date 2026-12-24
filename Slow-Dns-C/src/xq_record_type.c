#include "xq_record_type.h"

#include <string.h>

typedef struct sd_xq_record_type_entry {
    const char *label;
    size_t label_len;
    uint16_t qtype;
} sd_xq_record_type_entry;

/*
 * Exact string-to-QTYPE map recovered from Engine B's chooseRecordType.
 * Keep these labels case-sensitive and distinct from canonical RR names.
 * This host-only table does not alter the production slowdns executable.
 */
static const sd_xq_record_type_entry sd_xq_record_types[] = {
    {"1FT5",  4u, 16u},
    {"1FT6",  4u, 10u},
    {"1FT7",  4u,  2u},
    {"1FT8",  4u,  5u},
    {"1FT9",  4u, 15u},
    {"1FT10", 5u, 33u},
    {"1FT11", 5u,  1u},
    {"1FT12", 5u, 28u},
    {"1F",    2u, 64u},
    {"1FT2",  4u, 65u},
    {"1FT3",  4u, 52u},
    {"FORCR", 5u, 44u},
    {"AMY",   3u, 37u},
    {"1FT4",  4u, 61u}
};

#define SD_XQ_RECORD_TYPE_COUNT \
    (sizeof(sd_xq_record_types) / sizeof(sd_xq_record_types[0]))

int sd_xq_record_type_parse(const char *label, size_t label_len,
                            sd_xq_record_selection *selection) {
    size_t i;

    if (label == NULL || selection == NULL) {
        return -1;
    }

    selection->qtype = 0u;
    selection->is_auto = 0u;

    if (label_len == 4u && memcmp(label, "AUTO", 4u) == 0) {
        selection->is_auto = 1u;
        return 0;
    }

    for (i = 0u; i < SD_XQ_RECORD_TYPE_COUNT; ++i) {
        if (label_len == sd_xq_record_types[i].label_len &&
            memcmp(label, sd_xq_record_types[i].label, label_len) == 0) {
            selection->qtype = sd_xq_record_types[i].qtype;
            return 0;
        }
    }

    return -1;
}

const char *sd_xq_record_type_label(uint16_t qtype) {
    size_t i;

    for (i = 0u; i < SD_XQ_RECORD_TYPE_COUNT; ++i) {
        if (sd_xq_record_types[i].qtype == qtype) {
            return sd_xq_record_types[i].label;
        }
    }

    return NULL;
}

int sd_xq_record_type_is_supported(uint16_t qtype) {
    return sd_xq_record_type_label(qtype) != NULL;
}

int sd_xq_record_type_auto_candidates(uint16_t candidates[2]) {
    if (candidates == NULL) {
        return -1;
    }

    candidates[0] = 16u;
    candidates[1] = 10u;
    return 0;
}
