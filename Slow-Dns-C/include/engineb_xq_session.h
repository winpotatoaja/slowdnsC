#ifndef SLOWDNS_ENGINEB_XQ_SESSION_H
#define SLOWDNS_ENGINEB_XQ_SESSION_H

#include "smux_session.h"

#include <stdint.h>

/*
 * Open the complete client-side Engine B stack:
 * DNS carrier -> XQ reliability -> Noise -> smux v2.
 *
 * sd_engineb_xq_session_open() uses the ordinary Noise_NK client pattern.
 * sd_engineb_xq_session_open_kk() uses the optional 1FTunnel app-lock
 * Noise_KK pattern and requires the corresponding 32-byte client static
 * private key from a trusted external source. Do not embed that private key
 * in this repository.
 *
 * qtype_label accepts one of Engine B's fixed selectors or "AUTO".
 * The returned smux session owns the underlying XQ/Noise transport.
 */
sd_smux_session *sd_engineb_xq_session_open(
    const char *resolvers_csv,
    const char *domain_suffix,
    const uint8_t server_noise_public_key[32],
    const char *qtype_label,
    unsigned int paths_per_resolver,
    unsigned int dns_timeout_ms);

/*
 * Optional application-authenticated variant. client_static_private_key must
 * be the 32-byte Curve25519 private key corresponding to the app-lock public
 * key configured on the server. The function does not log or persist it.
 */
sd_smux_session *sd_engineb_xq_session_open_kk(
    const char *resolvers_csv,
    const char *domain_suffix,
    const uint8_t server_noise_public_key[32],
    const uint8_t client_static_private_key[32],
    const char *qtype_label,
    unsigned int paths_per_resolver,
    unsigned int dns_timeout_ms);

#endif /* SLOWDNS_ENGINEB_XQ_SESSION_H */
