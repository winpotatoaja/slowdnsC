#include "xq_record_type.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

typedef struct alias_case {
    const char *label;
    uint16_t qtype;
} alias_case;

static void test_all_engineb_aliases(void) {
    static const alias_case cases[] = {
        {"1FT5", 16u},
        {"1FT6", 10u},
        {"1FT7",  2u},
        {"1FT8",  5u},
        {"1FT9", 15u},
        {"1FT10", 33u},
        {"1FT11",  1u},
        {"1FT12", 28u},
        {"1F",    64u},
        {"1FT2",  65u},
        {"1FT3",  52u},
        {"FORCR", 44u},
        {"AMY",   37u},
        {"1FT4",  61u}
    };
    size_t i;

    for (i = 0u; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        sd_xq_record_selection selection;
        assert(sd_xq_record_type_parse(cases[i].label,
                                       strlen(cases[i].label),
                                       &selection) == 0);
        assert(selection.is_auto == 0u);
        assert(selection.qtype == cases[i].qtype);
        assert(sd_xq_record_type_is_supported(cases[i].qtype) == 1);
        assert(strcmp(sd_xq_record_type_label(cases[i].qtype),
                      cases[i].label) == 0);
    }
}

static void test_auto_is_a_distinct_mode(void) {
    sd_xq_record_selection selection;
    uint16_t candidates[2] = {0u, 0u};

    assert(sd_xq_record_type_parse("AUTO", 4u, &selection) == 0);
    assert(selection.is_auto == 1u);
    assert(selection.qtype == 0u);
    assert(sd_xq_record_type_auto_candidates(candidates) == 0);
    assert(candidates[0] == 16u);
    assert(candidates[1] == 10u);
    assert(sd_xq_record_type_auto_candidates(NULL) != 0);
}

static void test_unknown_and_case_mismatched_labels(void) {
    static const char *const bad_labels[] = {
        "", "auto", "txt", "TXT", "1ft5", "1FT", "1FT13",
        "FORCE", "AMY ", "AAAA", "A"
    };
    sd_xq_record_selection selection;
    size_t i;

    for (i = 0u; i < sizeof(bad_labels) / sizeof(bad_labels[0]); ++i) {
        assert(sd_xq_record_type_parse(bad_labels[i],
                                       strlen(bad_labels[i]),
                                       &selection) != 0);
    }

    assert(sd_xq_record_type_parse(NULL, 0u, &selection) != 0);
    assert(sd_xq_record_type_parse("AUTO", 4u, NULL) != 0);
    assert(sd_xq_record_type_is_supported(0u) == 0);
    assert(sd_xq_record_type_is_supported(252u) == 0);
    assert(sd_xq_record_type_is_supported(65535u) == 0);
    assert(sd_xq_record_type_label(65535u) == NULL);
}

int main(void) {
    test_all_engineb_aliases();
    test_auto_is_a_distinct_mode();
    test_unknown_and_case_mismatched_labels();
    puts("Engine B XQ record type tests: PASS");
    return 0;
}
