#include "enginea_selector.h"

#include "carrier_registry.h"

#include <string.h>

int ea_select_single_session(const ea_candidate_stats *candidates,
                             size_t candidate_count,
                             const ea_score_policy *policy,
                             ea_ranked_candidate *selected) {
    uint16_t qtypes[EA_CAL_MAX_QTYPES];
    ea_ranked_candidate ranked[EA_CAL_MAX_RESULTS];
    size_t qtype_count = hc_carrier_count();
    size_t ranked_count = 0, i;
    int rc;

    if (!selected || (!candidates && candidate_count) ||
        candidate_count > EA_CAL_MAX_PROBES ||
        qtype_count != EA_CAL_MAX_QTYPES)
        return -1;

    memset(selected, 0, sizeof(*selected));
    for (i = 0; i < qtype_count; ++i) {
        const hc_carrier_definition *carrier = hc_carrier_at(i);
        if (!carrier || !ea_calibration_qtype_supported(carrier->qtype))
            return -1;
        qtypes[i] = carrier->qtype;
    }

    rc = ea_calibration_rank(candidates, candidate_count,
                             qtypes, qtype_count, policy,
                             ranked, EA_CAL_MAX_RESULTS, &ranked_count);
    if (rc != 0) return -1;
    if (ranked_count == 0u) return 0;

    /* Rank order is deterministic: score, goodput, p95, QTYPE, EDNS, QNAME. */
    *selected = ranked[0];
    return 1;
}
