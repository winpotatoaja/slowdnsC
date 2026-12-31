#ifndef SLOWDNS_ENGINEA_SELECTOR_H
#define SLOWDNS_ENGINEA_SELECTOR_H

#include <stddef.h>

#include "enginea_calibration.h"

/* Select the best single-session profile from authenticated, unexpired
 * calibration rows. Returns 1=selected, 0=no eligible profile, -1=invalid
 * input or ranking failure. No probing, retries or live-session mutation. */
int ea_select_single_session(const ea_candidate_stats *candidates,
                             size_t candidate_count,
                             const ea_score_policy *policy,
                             ea_ranked_candidate *selected);

#endif
