#ifndef SLOWDNS_ENGINEA_CACHE_H
#define SLOWDNS_ENGINEA_CACHE_H

#include <stddef.h>
#include <stdint.h>

#include "enginea_calibration.h"

#define EA_CACHE_PROFILE_VERSION 1u
#define EA_CACHE_DEFAULT_TTL_SECONDS 900u
#define EA_CACHE_MAX_TTL_SECONDS 604800u
#define EA_CACHE_MAX_FILE_BYTES 65536u

typedef struct ea_cache_key {
    const char *resolver;
    const char *domain;
    const uint8_t *server_pubkey;
    uint32_t client_profile_version;
    uint32_t kcp_window;
    uint64_t handshake_timeout_ms;
} ea_cache_key;

/* Load result: 1=fresh exact-key hit, 0=missing/stale/mismatch/corrupt,
 * -1=invalid arguments or local I/O failure. out_count is zero on miss. */
int ea_calibration_cache_load(const char *path, const ea_cache_key *key,
                              uint64_t now_unix_seconds,
                              ea_candidate_stats *out, size_t out_capacity,
                              size_t *out_count, uint64_t *created_at,
                              uint32_t *ttl_seconds);

/* Writes a versioned, checksummed cache using mode 0600 and atomic rename.
 * The caller supplies a fresh timestamp and a TTL bounded to seven days. */
int ea_calibration_cache_save(const char *path, const ea_cache_key *key,
                              uint64_t created_at, uint32_t ttl_seconds,
                              const ea_candidate_stats *stats,
                              size_t stats_count);

#endif
