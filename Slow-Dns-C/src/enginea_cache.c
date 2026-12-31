#define _POSIX_C_SOURCE 200809L
#include "enginea_cache.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <openssl/sha.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#ifndef O_CLOEXEC
#define O_CLOEXEC 0
#endif
#ifndef O_NOFOLLOW
#define O_NOFOLLOW 0
#endif
#ifndef O_DIRECTORY
#define O_DIRECTORY 0
#endif

#define EA_CACHE_VERSION 3u
#define EA_CACHE_MAGIC "EACACHE3"
#define EA_CACHE_MAGIC_LEN 8u
#define EA_CACHE_DIGEST_LEN 32u
#define EA_CACHE_FIXED_HEADER_LEN 78u
#define EA_CACHE_U32_FIELDS 10u
#define EA_CACHE_U64_FIELDS 8u

static uint16_t read_be16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static uint32_t read_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static uint64_t read_be64(const uint8_t *p) {
    return ((uint64_t)read_be32(p) << 32) | read_be32(p + 4u);
}

static void write_be16(uint8_t *p, uint16_t value) {
    p[0] = (uint8_t)(value >> 8);
    p[1] = (uint8_t)value;
}

static void write_be32(uint8_t *p, uint32_t value) {
    p[0] = (uint8_t)(value >> 24);
    p[1] = (uint8_t)(value >> 16);
    p[2] = (uint8_t)(value >> 8);
    p[3] = (uint8_t)value;
}

static void write_be64(uint8_t *p, uint64_t value) {
    write_be32(p, (uint32_t)(value >> 32));
    write_be32(p + 4u, (uint32_t)value);
}

static int key_valid(const ea_cache_key *key,
                     size_t *resolver_len, size_t *domain_len) {
    size_t rlen, dlen;
    if (!key || !key->resolver || !key->domain ||
        !key->server_pubkey || !resolver_len || !domain_len ||
        key->client_profile_version == 0 ||
        key->kcp_window == 0 || key->kcp_window > 4096u ||
        key->handshake_timeout_ms < 100u ||
        key->handshake_timeout_ms > 120000u)
        return 0;
    rlen = strlen(key->resolver);
    dlen = strlen(key->domain);
    if (rlen == 0 || rlen > 255u || dlen == 0 || dlen > 255u)
        return 0;
    *resolver_len = rlen;
    *domain_len = dlen;
    return 1;
}

static int stats_same_spec(const ea_probe_spec *a, const ea_probe_spec *b) {
    return a->qtype == b->qtype &&
           a->edns_udp_size == b->edns_udp_size &&
           a->qname_wire_budget == b->qname_wire_budget;
}

static int stats_list_valid(const ea_candidate_stats *stats, size_t count) {
    size_t i, j;
    if (!stats || count == 0 || count > EA_CAL_MAX_PROBES)
        return 0;
    for (i = 0; i < count; ++i) {
        if (!ea_candidate_stats_valid(&stats[i]) || stats[i].attempts == 0)
            return 0;
        for (j = 0; j < i; ++j)
            if (stats_same_spec(&stats[i].spec, &stats[j].spec))
                return 0;
    }
    return 1;
}

static int append_bytes(uint8_t *buffer, size_t capacity, size_t *offset,
                        const void *source, size_t length) {
    if (!buffer || !offset || (!source && length) ||
        *offset > capacity || length > capacity - *offset)
        return -1;
    if (length) memcpy(buffer + *offset, source, length);
    *offset += length;
    return 0;
}

static int append_u16(uint8_t *buffer, size_t capacity, size_t *offset,
                      uint16_t value) {
    uint8_t bytes[2];
    write_be16(bytes, value);
    return append_bytes(buffer, capacity, offset, bytes, sizeof(bytes));
}

static int append_u32(uint8_t *buffer, size_t capacity, size_t *offset,
                      uint32_t value) {
    uint8_t bytes[4];
    write_be32(bytes, value);
    return append_bytes(buffer, capacity, offset, bytes, sizeof(bytes));
}

static int append_u64(uint8_t *buffer, size_t capacity, size_t *offset,
                      uint64_t value) {
    uint8_t bytes[8];
    write_be64(bytes, value);
    return append_bytes(buffer, capacity, offset, bytes, sizeof(bytes));
}

static int take_bytes(const uint8_t *buffer, size_t length, size_t *offset,
                      void *destination, size_t take) {
    if (!buffer || !offset || (!destination && take) ||
        *offset > length || take > length - *offset)
        return -1;
    if (take) memcpy(destination, buffer + *offset, take);
    *offset += take;
    return 0;
}

static int take_u16(const uint8_t *buffer, size_t length, size_t *offset,
                    uint16_t *value) {
    uint8_t bytes[2];
    if (!value || take_bytes(buffer, length, offset, bytes, sizeof(bytes)))
        return -1;
    *value = read_be16(bytes);
    return 0;
}

static int take_u32(const uint8_t *buffer, size_t length, size_t *offset,
                    uint32_t *value) {
    uint8_t bytes[4];
    if (!value || take_bytes(buffer, length, offset, bytes, sizeof(bytes)))
        return -1;
    *value = read_be32(bytes);
    return 0;
}

static int take_u64(const uint8_t *buffer, size_t length, size_t *offset,
                    uint64_t *value) {
    uint8_t bytes[8];
    if (!value || take_bytes(buffer, length, offset, bytes, sizeof(bytes)))
        return -1;
    *value = read_be64(bytes);
    return 0;
}

static int serialize_candidate(uint8_t *buffer, size_t capacity,
                               size_t *offset,
                               const ea_candidate_stats *stats) {
    size_t i;
#define APPEND_U32_FIELD(field) \
    do { if (append_u32(buffer, capacity, offset, stats->field)) return -1; } while (0)
#define APPEND_U64_FIELD(field) \
    do { if (append_u64(buffer, capacity, offset, stats->field)) return -1; } while (0)

    if (append_u16(buffer, capacity, offset, stats->spec.qtype) ||
        append_u16(buffer, capacity, offset, stats->spec.edns_udp_size) ||
        append_u16(buffer, capacity, offset, stats->spec.qname_wire_budget))
        return -1;

    APPEND_U32_FIELD(attempts);
    APPEND_U32_FIELD(matched_kcp_pushes);
    APPEND_U32_FIELD(kcp_ack_only);
    APPEND_U32_FIELD(empty_responses);
    APPEND_U32_FIELD(timeouts);
    APPEND_U32_FIELD(truncated);
    APPEND_U32_FIELD(malformed);
    APPEND_U32_FIELD(dns_errors);
    APPEND_U32_FIELD(unmatched_payloads);
    APPEND_U32_FIELD(noise_rejected);

    if (stats->latency_count > EA_CAL_MAX_SAMPLES ||
        append_u16(buffer, capacity, offset,
                   (uint16_t)stats->latency_count))
        return -1;
    for (i = 0; i < stats->latency_count; ++i)
        if (append_u64(buffer, capacity, offset, stats->latency_ms[i]))
            return -1;

    APPEND_U64_FIELD(matched_payload_bytes_total);
    APPEND_U64_FIELD(matched_elapsed_ms_total);
    APPEND_U64_FIELD(unmatched_payload_bytes_total);
    APPEND_U64_FIELD(noise_rejected_payload_bytes_total);
    APPEND_U64_FIELD(response_bytes_total);
    APPEND_U64_FIELD(max_response_bytes);
    APPEND_U64_FIELD(queries_sent_total);
    APPEND_U64_FIELD(retransmissions_total);
#undef APPEND_U32_FIELD
#undef APPEND_U64_FIELD
    return 0;
}

static int deserialize_candidate(const uint8_t *buffer, size_t length,
                                 size_t *offset,
                                 ea_candidate_stats *stats) {
    size_t i;
    uint16_t latency_count;
#define TAKE_U32_FIELD(field) \
    do { if (take_u32(buffer, length, offset, &stats->field)) return -1; } while (0)
#define TAKE_U64_FIELD(field) \
    do { if (take_u64(buffer, length, offset, &stats->field)) return -1; } while (0)

    memset(stats, 0, sizeof(*stats));
    if (take_u16(buffer, length, offset, &stats->spec.qtype) ||
        take_u16(buffer, length, offset, &stats->spec.edns_udp_size) ||
        take_u16(buffer, length, offset, &stats->spec.qname_wire_budget))
        return -1;

    TAKE_U32_FIELD(attempts);
    TAKE_U32_FIELD(matched_kcp_pushes);
    TAKE_U32_FIELD(kcp_ack_only);
    TAKE_U32_FIELD(empty_responses);
    TAKE_U32_FIELD(timeouts);
    TAKE_U32_FIELD(truncated);
    TAKE_U32_FIELD(malformed);
    TAKE_U32_FIELD(dns_errors);
    TAKE_U32_FIELD(unmatched_payloads);
    TAKE_U32_FIELD(noise_rejected);

    if (take_u16(buffer, length, offset, &latency_count) ||
        latency_count > EA_CAL_MAX_SAMPLES)
        return -1;
    stats->latency_count = latency_count;
    for (i = 0; i < latency_count; ++i)
        if (take_u64(buffer, length, offset, &stats->latency_ms[i]))
            return -1;

    TAKE_U64_FIELD(matched_payload_bytes_total);
    TAKE_U64_FIELD(matched_elapsed_ms_total);
    TAKE_U64_FIELD(unmatched_payload_bytes_total);
    TAKE_U64_FIELD(noise_rejected_payload_bytes_total);
    TAKE_U64_FIELD(response_bytes_total);
    TAKE_U64_FIELD(max_response_bytes);
    TAKE_U64_FIELD(queries_sent_total);
    TAKE_U64_FIELD(retransmissions_total);
#undef TAKE_U32_FIELD
#undef TAKE_U64_FIELD

    return ea_candidate_stats_valid(stats) && stats->attempts > 0 ? 0 : -1;
}

static int read_file(const char *path, uint8_t **buffer, size_t *length) {
    struct stat st;
    uint8_t *data = NULL;
    size_t done = 0;
    int fd;

    if (!path || !buffer || !length) return -1;
    fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) {
        if (errno == ENOENT) return 0;
        return -1;
    }
    if (fstat(fd, &st) != 0) {
        int saved = errno;
        close(fd);
        errno = saved;
        return -1;
    }
    if (!S_ISREG(st.st_mode) ||
        st.st_size < (off_t)(EA_CACHE_FIXED_HEADER_LEN + EA_CACHE_DIGEST_LEN) ||
        st.st_size > (off_t)EA_CACHE_MAX_FILE_BYTES) {
        close(fd);
        return 0;
    }
    data = malloc((size_t)st.st_size);
    if (!data) {
        close(fd);
        return -1;
    }
    while (done < (size_t)st.st_size) {
        ssize_t n = read(fd, data + done, (size_t)st.st_size - done);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) {
            free(data);
            close(fd);
            return 0;
        }
        done += (size_t)n;
    }
    if (close(fd) != 0) {
        int saved = errno;
        free(data);
        errno = saved;
        return -1;
    }
    *buffer = data;
    *length = done;
    return 1;
}

static int write_all(int fd, const uint8_t *buffer, size_t length) {
    size_t done = 0;
    while (done < length) {
        ssize_t n = write(fd, buffer + done, length - done);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return -1;
        done += (size_t)n;
    }
    return 0;
}

static int sync_parent_directory(const char *path) {
    char directory[PATH_MAX];
    char *slash;
    int fd, rc = 0;

    if (!path) return -1;
    if (strlen(path) >= sizeof(directory)) return -1;
    strcpy(directory, path);
    slash = strrchr(directory, '/');
    if (!slash) {
        strcpy(directory, ".");
    } else if (slash == directory) {
        slash[1] = '\0';
    } else {
        *slash = '\0';
    }
    fd = open(directory, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0) return -1;
    if (fsync(fd) != 0 && errno != EINVAL && errno != EROFS)
        rc = -1;
    if (close(fd) != 0) rc = -1;
    return rc;
}

static int build_header(uint8_t *buffer, size_t capacity, size_t *offset,
                        const ea_cache_key *key, uint64_t created_at,
                        uint32_t ttl_seconds, size_t resolver_len,
                        size_t domain_len, size_t stats_count) {
    uint8_t fingerprint[SHA256_DIGEST_LENGTH];
    uint8_t zero_reserved[2] = {0, 0};

    if (!SHA256(key->server_pubkey, 32u, fingerprint))
        return -1;
    if (append_bytes(buffer, capacity, offset,
                     EA_CACHE_MAGIC, EA_CACHE_MAGIC_LEN) ||
        append_u16(buffer, capacity, offset, EA_CACHE_VERSION) ||
        append_u64(buffer, capacity, offset, created_at) ||
        append_u32(buffer, capacity, offset, ttl_seconds) ||
        append_u32(buffer, capacity, offset, key->client_profile_version) ||
        append_u32(buffer, capacity, offset, key->kcp_window) ||
        append_u64(buffer, capacity, offset, key->handshake_timeout_ms) ||
        append_u16(buffer, capacity, offset, (uint16_t)resolver_len) ||
        append_u16(buffer, capacity, offset, (uint16_t)domain_len) ||
        append_u16(buffer, capacity, offset, (uint16_t)stats_count) ||
        append_bytes(buffer, capacity, offset, zero_reserved,
                     sizeof(zero_reserved)) ||
        append_bytes(buffer, capacity, offset, fingerprint,
                     sizeof(fingerprint)) ||
        append_bytes(buffer, capacity, offset, key->resolver, resolver_len) ||
        append_bytes(buffer, capacity, offset, key->domain, domain_len))
        return -1;
    return 0;
}

int ea_calibration_cache_load(const char *path, const ea_cache_key *key,
                              uint64_t now_unix_seconds,
                              ea_candidate_stats *out, size_t out_capacity,
                              size_t *out_count, uint64_t *created_at,
                              uint32_t *ttl_seconds) {
    uint8_t *buffer = NULL;
    uint8_t expected_fingerprint[SHA256_DIGEST_LENGTH];
    uint8_t actual_digest[SHA256_DIGEST_LENGTH];
    uint8_t stored_fingerprint[SHA256_DIGEST_LENGTH];
    char resolver[256], domain[256];
    ea_candidate_stats parsed[EA_CAL_MAX_PROBES];
    size_t resolver_len, domain_len, length = 0, offset = 0, payload_end;
    uint16_t version, stored_resolver_len, stored_domain_len;
    uint16_t entry_count, reserved;
    uint32_t stored_ttl, stored_profile_version, stored_window;
    uint64_t stored_timeout, stored_created;
    size_t i;
    int read_rc, result = 0;

    if (out_count) *out_count = 0;
    if (created_at) *created_at = 0;
    if (ttl_seconds) *ttl_seconds = 0;
    if (!path || !key_valid(key, &resolver_len, &domain_len) ||
        !now_unix_seconds || !out || !out_count ||
        out_capacity == 0)
        return -1;

    read_rc = read_file(path, &buffer, &length);
    if (read_rc <= 0) return read_rc;
    if (length < EA_CACHE_FIXED_HEADER_LEN + EA_CACHE_DIGEST_LEN)
        goto done;

    payload_end = length - EA_CACHE_DIGEST_LEN;
    if (!SHA256(buffer, payload_end, actual_digest) ||
        memcmp(actual_digest, buffer + payload_end,
               EA_CACHE_DIGEST_LEN) != 0)
        goto done;

    if (offset + EA_CACHE_MAGIC_LEN > payload_end ||
        memcmp(buffer + offset, EA_CACHE_MAGIC, EA_CACHE_MAGIC_LEN) != 0)
        goto done;
    offset += EA_CACHE_MAGIC_LEN;

    if (take_u16(buffer, payload_end, &offset, &version) ||
        take_u64(buffer, payload_end, &offset, &stored_created) ||
        take_u32(buffer, payload_end, &offset, &stored_ttl) ||
        take_u32(buffer, payload_end, &offset, &stored_profile_version) ||
        take_u32(buffer, payload_end, &offset, &stored_window) ||
        take_u64(buffer, payload_end, &offset, &stored_timeout) ||
        take_u16(buffer, payload_end, &offset, &stored_resolver_len) ||
        take_u16(buffer, payload_end, &offset, &stored_domain_len) ||
        take_u16(buffer, payload_end, &offset, &entry_count) ||
        take_u16(buffer, payload_end, &offset, &reserved) ||
        take_bytes(buffer, payload_end, &offset, stored_fingerprint,
                   sizeof(stored_fingerprint)))
        goto done;

    if (version != EA_CACHE_VERSION || reserved != 0 ||
        stored_ttl == 0 || stored_ttl > EA_CACHE_MAX_TTL_SECONDS ||
        stored_resolver_len == 0 || stored_resolver_len > 255u ||
        stored_domain_len == 0 || stored_domain_len > 255u ||
        entry_count == 0 || entry_count > EA_CAL_MAX_PROBES ||
        entry_count > out_capacity ||
        stored_resolver_len != resolver_len ||
        stored_domain_len != domain_len ||
        stored_profile_version != key->client_profile_version ||
        stored_window != key->kcp_window ||
        stored_timeout != key->handshake_timeout_ms ||
        stored_created > now_unix_seconds ||
        now_unix_seconds - stored_created > stored_ttl)
        goto done;

    if (!SHA256(key->server_pubkey, 32u, expected_fingerprint) ||
        memcmp(expected_fingerprint, stored_fingerprint,
               sizeof(expected_fingerprint)) != 0)
        goto done;

    if (take_bytes(buffer, payload_end, &offset, resolver,
                   stored_resolver_len) ||
        take_bytes(buffer, payload_end, &offset, domain,
                   stored_domain_len))
        goto done;
    if (memchr(resolver, '\0', stored_resolver_len) ||
        memchr(domain, '\0', stored_domain_len))
        goto done;
    resolver[stored_resolver_len] = '\0';
    domain[stored_domain_len] = '\0';
    if (strcmp(resolver, key->resolver) != 0 ||
        strcmp(domain, key->domain) != 0)
        goto done;

    for (i = 0; i < entry_count; ++i) {
        size_t j;
        if (deserialize_candidate(buffer, payload_end, &offset,
                                  &parsed[i]) != 0)
            goto done;
        for (j = 0; j < i; ++j)
            if (stats_same_spec(&parsed[i].spec, &parsed[j].spec))
                goto done;
    }
    if (offset != payload_end ||
        !stats_list_valid(parsed, entry_count))
        goto done;

    memcpy(out, parsed, entry_count * sizeof(parsed[0]));
    *out_count = entry_count;
    if (created_at) *created_at = stored_created;
    if (ttl_seconds) *ttl_seconds = stored_ttl;
    result = 1;

done:
    free(buffer);
    return result;
}

int ea_calibration_cache_save(const char *path, const ea_cache_key *key,
                              uint64_t created_at, uint32_t ttl_seconds,
                              const ea_candidate_stats *stats,
                              size_t stats_count) {
    uint8_t *buffer;
    uint8_t digest[SHA256_DIGEST_LENGTH];
    size_t resolver_len, domain_len, offset = 0, i, total;
    char temporary[PATH_MAX] = {0};
    int fd = -1, saved_errno, rc = -1, temporary_created = 0;
    int temporary_length;

    if (!path || !key_valid(key, &resolver_len, &domain_len) ||
        !created_at || ttl_seconds == 0 ||
        ttl_seconds > EA_CACHE_MAX_TTL_SECONDS ||
        !stats_list_valid(stats, stats_count))
        return -1;

    buffer = calloc(1u, EA_CACHE_MAX_FILE_BYTES);
    if (!buffer) return -1;
    if (build_header(buffer, EA_CACHE_MAX_FILE_BYTES, &offset,
                     key, created_at, ttl_seconds,
                     resolver_len, domain_len, stats_count) != 0)
        goto done;

    for (i = 0; i < stats_count; ++i)
        if (serialize_candidate(buffer, EA_CACHE_MAX_FILE_BYTES,
                                &offset, &stats[i]) != 0)
            goto done;

    if (offset > EA_CACHE_MAX_FILE_BYTES - EA_CACHE_DIGEST_LEN)
        goto done;
    if (!SHA256(buffer, offset, digest) ||
        append_bytes(buffer, EA_CACHE_MAX_FILE_BYTES, &offset,
                     digest, sizeof(digest)) != 0)
        goto done;
    total = offset;

    temporary_length = snprintf(temporary, sizeof(temporary), "%s.tmp.%ld",
                                  path, (long)getpid());
    if (temporary_length <= 0 ||
        (size_t)temporary_length >= sizeof(temporary))
        goto done;
    fd = open(temporary, O_WRONLY | O_CREAT | O_EXCL |
                         O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0) goto done;
    temporary_created = 1;
    if (write_all(fd, buffer, total) != 0 || fsync(fd) != 0)
        goto done;
    if (close(fd) != 0) {
        fd = -1;
        goto done;
    }
    fd = -1;
    if (rename(temporary, path) != 0) goto done;
    temporary_created = 0;
    if (sync_parent_directory(path) != 0) goto done;
    rc = 0;

done:
    saved_errno = errno;
    if (fd >= 0) close(fd);
    if (rc != 0 && temporary_created) unlink(temporary);
    free(buffer);
    errno = saved_errno;
    return rc;
}
