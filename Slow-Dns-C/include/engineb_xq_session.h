#ifndef SLOWDNS_ENGINEB_XQ_SESSION_H
#define SLOWDNS_ENGINEB_XQ_SESSION_H

#include "smux_session.h"

#include <stdint.h>

#define SD_ENGINEB_NOISE_HANDSHAKE_DEFAULT_TIMEOUT_MS 60000u
#define SD_ENGINEB_NOISE_HANDSHAKE_MAX_TIMEOUT_MS 600000u

/*
 * Open the complete client-side Engine B stack:
 * DNS carrier -> XQ reliability -> Noise -> smux v2.
 *
 * The ordinary open API selects Noise_NK and applies the bounded default
 * handshake deadline. The KK variant requires a caller-owned 32-byte
 * Curve25519 client private key from an authorized external source.
 * Never embed or reconstruct the APK's private app-lock identity here.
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

sd_smux_session *sd_engineb_xq_session_open_with_timeout(
    const char *resolvers_csv,
    const char *domain_suffix,
    const uint8_t server_noise_public_key[32],
    const char *qtype_label,
    unsigned int paths_per_resolver,
    unsigned int dns_timeout_ms,
    unsigned int noise_handshake_timeout_ms);

/*
 * Application-authenticated Noise_KK variant. client_static_private_key must
 * be the 32-byte Curve25519 private key corresponding to the app-lock public
 * key configured on the server. The key is used only for the handshake and
 * is not logged or persisted by this module.
 */
sd_smux_session *sd_engineb_xq_session_open_kk(
    const char *resolvers_csv,
    const char *domain_suffix,
    const uint8_t server_noise_public_key[32],
    const uint8_t client_static_private_key[32],
    const char *qtype_label,
    unsigned int paths_per_resolver,
    unsigned int dns_timeout_ms);

sd_smux_session *sd_engineb_xq_session_open_kk_with_timeout(
    const char *resolvers_csv,
    const char *domain_suffix,
    const uint8_t server_noise_public_key[32],
    const uint8_t client_static_private_key[32],
    const char *qtype_label,
    unsigned int paths_per_resolver,
    unsigned int dns_timeout_ms,
    unsigned int noise_handshake_timeout_ms);

#endif /* SLOWDNS_ENGINEB_XQ_SESSION_H */
