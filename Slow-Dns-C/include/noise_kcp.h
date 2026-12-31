#ifndef SLOWDNS_NOISE_KCP_H
#define SLOWDNS_NOISE_KCP_H
#include <stddef.h>
#include <stdint.h>
#include <signal.h>

typedef struct sd_noise_kcp sd_noise_kcp;

#include "kcp_tunnel.h"

typedef struct sd_noise_kcp_probe_metrics {
    sd_kcp_tunnel_metrics tunnel;
    uint64_t elapsed_ms;
    int noise_handshake_succeeded;
} sd_noise_kcp_probe_metrics;

/*
 * Opens DNSTT QTYPE + native KCP, then performs the Noise NK client
 * handshake. The handshake timeout is configurable in milliseconds (0 means
 * no deadline); established transport reads remain blocking.
 */
sd_noise_kcp *sd_noise_kcp_open(const char *resolver, const char *domain,
                                const uint8_t server_pubkey[32],
                                uint32_t kcp_conv);
sd_noise_kcp *sd_noise_kcp_open_cancellable_qtype(
    const char *resolver, const char *domain, const uint8_t server_pubkey[32],
    uint32_t kcp_conv, uint16_t qtype, int kcp_window,
    uint64_t handshake_timeout_ms,
    const volatile sig_atomic_t *stop_flag);
sd_noise_kcp *sd_noise_kcp_open_cancellable_profile(
    const char *resolver, const char *domain, const uint8_t server_pubkey[32],
    uint32_t kcp_conv, uint16_t qtype, uint16_t edns_udp_size,
    uint16_t qname_wire_budget, int kcp_window,
    uint64_t handshake_timeout_ms,
    const volatile sig_atomic_t *stop_flag);
/* Performs one real NK handshake, collects transport counters, and closes it.
 * Returns 0 on authenticated NK success, -1 on failure. Metrics are valid
 * whenever at least one DNS query was transmitted. */
int sd_noise_kcp_probe_cancellable_profile(
    const char *resolver, const char *domain,
    const uint8_t server_pubkey[32], uint32_t kcp_conv,
    uint16_t qtype, uint16_t edns_udp_size, uint16_t qname_wire_budget,
    int kcp_window, uint64_t handshake_timeout_ms,
    const volatile sig_atomic_t *stop_flag,
    sd_noise_kcp_probe_metrics *metrics);
sd_noise_kcp *sd_noise_kcp_open_cancellable(
    const char *resolver, const char *domain, const uint8_t server_pubkey[32],
    uint32_t kcp_conv, const volatile sig_atomic_t *stop_flag);
int sd_noise_kcp_read(sd_noise_kcp *conn, void *buf, size_t capacity,
                      size_t *read_len);
int sd_noise_kcp_write(sd_noise_kcp *conn, const void *buf, size_t len);
uint32_t sd_noise_kcp_conv(const sd_noise_kcp *conn);
void sd_noise_kcp_shutdown(sd_noise_kcp *conn);
void sd_noise_kcp_close(sd_noise_kcp *conn);
#endif
