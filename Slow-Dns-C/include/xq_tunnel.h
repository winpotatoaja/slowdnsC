#ifndef SLOWDNS_XQ_TUNNEL_H
#define SLOWDNS_XQ_TUNNEL_H

#include "noise.h"

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

typedef struct sd_xq_tunnel sd_xq_tunnel;

/*
 * Open the Engine B DNS/XQ transport.
 *
 * resolvers_csv is a comma-separated list of numeric or resolvable DNS
 * resolver addresses. paths_per_resolver defaults to SC_SOCKETS (8) and is
 * bounded so the total number of persistent UDP paths is at most 16.
 * qtype_label is one of the exact Engine B labels (for example "1FT5"),
 * or "AUTO". AUTO runs the native TXT-then-NULL DNS discovery probes,
 * each with its own five-second response window, before opening the tunnel.
 *
 * This runtime remains experimental and is not linked into build/slowdns.
 */
sd_xq_tunnel *sd_xq_tunnel_open(const char *resolvers_csv,
                                const char *domain_suffix,
                                const char *qtype_label,
                                unsigned int paths_per_resolver,
                                unsigned int dns_timeout_ms);

/* Build sd_io callbacks for sd_noise_client_handshake()/sd_noise_read/write(). */
sd_io sd_xq_tunnel_io(sd_xq_tunnel *tunnel);

/* Stop blocking I/O. Safe to call before close from a different thread. */
void sd_xq_tunnel_shutdown(sd_xq_tunnel *tunnel);
void sd_xq_tunnel_close(sd_xq_tunnel *tunnel);

/* Runtime diagnostics. */
uint16_t sd_xq_tunnel_qtype(const sd_xq_tunnel *tunnel);
size_t sd_xq_tunnel_path_count(const sd_xq_tunnel *tunnel);
size_t sd_xq_tunnel_max_payload(const sd_xq_tunnel *tunnel);
const char *sd_xq_tunnel_last_error(const sd_xq_tunnel *tunnel);

/* Last STATE bit from a valid Engine B XQ packet: 0 or 1; -1 for NULL. */
int sd_xq_tunnel_peer_state(const sd_xq_tunnel *tunnel);

#ifdef SD_XQ_TESTING
#define SD_XQ_TEST_DNS_QUEUE_LIMIT (4u * 1024u * 1024u)
void sd_xq_test_pause_receiver(sd_xq_tunnel *tunnel, int paused);
int sd_xq_test_enqueue_rx(sd_xq_tunnel *tunnel, size_t path_index,
                          const uint8_t *data, size_t length);
size_t sd_xq_test_rx_queue_bytes(sd_xq_tunnel *tunnel);
size_t sd_xq_test_rx_waiters(sd_xq_tunnel *tunnel);
size_t sd_xq_test_paths_seen(sd_xq_tunnel *tunnel);
size_t sd_xq_test_active_requests(sd_xq_tunnel *tunnel);
uint64_t sd_xq_test_expired_requests(sd_xq_tunnel *tunnel);
#endif

#endif /* SLOWDNS_XQ_TUNNEL_H */
