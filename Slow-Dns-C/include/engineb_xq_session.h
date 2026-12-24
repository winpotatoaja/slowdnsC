#ifndef SLOWDNS_ENGINEB_XQ_SESSION_H
#define SLOWDNS_ENGINEB_XQ_SESSION_H

#include "smux_session.h"

#include <stdint.h>

/*
 * Open the complete client-side Engine B stack:
 * DNS carrier -> XQ reliability -> Noise NK -> smux v2.
 *
 * The returned smux session owns the underlying XQ/Noise transport.
 * qtype_label must be one of Engine B's exact profile selectors; AUTO is
 * intentionally not accepted until its asynchronous negotiation policy is
 * implemented.
 */
sd_smux_session *sd_engineb_xq_session_open(
    const char *resolvers_csv,
    const char *domain_suffix,
    const uint8_t server_noise_public_key[32],
    const char *qtype_label,
    unsigned int paths_per_resolver,
    unsigned int dns_timeout_ms);

#endif
