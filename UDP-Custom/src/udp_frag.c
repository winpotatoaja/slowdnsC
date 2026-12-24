#include "udpc_protocol.h"

#include <errno.h>
#include <openssl/rand.h>
#include <stdlib.h>
#include <string.h>

#define UDP_DATAGRAM_FIXED_HEADER_SIZE 14u
#define DEFRAG_TIMEOUT_MS 5000u

int udpc_fragment_udp_datagram(const struct udpc_udp_datagram *in,
                               size_t max_size,
                               struct udpc_udp_datagram *out,
                               size_t out_cap, size_t *out_count)
{
    size_t header_size, payload_limit, count, offset, i;
    uint16_t message_id;
    if (!in || !out || !out_count || max_size == 0 || in->fragments != 1 ||
        in->fragment != 0 || in->data_len > UINT16_MAX ||
        (!in->data && in->data_len) || in->host_len > UINT16_MAX) {
        errno = EINVAL;
        return -1;
    }
    header_size = UDP_DATAGRAM_FIXED_HEADER_SIZE + in->host_len;
    if (header_size > max_size) {
        errno = EMSGSIZE;
        return -1;
    }
    if (header_size + in->data_len <= max_size) {
        if (out_cap < 1) { errno = ENOSPC; return -1; }
        out[0] = *in;
        *out_count = 1;
        return 0;
    }
    payload_limit = max_size - header_size;
    if (payload_limit == 0) { errno = EMSGSIZE; return -1; }
    count = (in->data_len + payload_limit - 1u) / payload_limit;
    if (count < 2 || count > UDPC_MAX_UDP_FRAGMENTS || out_cap < count) {
        errno = count > out_cap ? ENOSPC : EMSGSIZE;
        return -1;
    }
    message_id = in->message_id;
    if (message_id == 0) {
        uint8_t random_id[2];
        if (RAND_bytes(random_id, sizeof(random_id)) != 1) return -1;
        message_id = (uint16_t)(((uint16_t)random_id[0] << 8) | random_id[1]);
        if (message_id == 0) message_id = 1;
    }
    offset = 0;
    for (i = 0; i < count; i++) {
        size_t chunk = in->data_len - offset;
        if (chunk > payload_limit) chunk = payload_limit;
        out[i] = *in;
        out[i].message_id = message_id;
        out[i].fragment = (uint8_t)i;
        out[i].fragments = (uint8_t)count;
        out[i].data = in->data + offset;
        out[i].data_len = chunk;
        offset += chunk;
    }
    *out_count = count;
    return 0;
}

#define UDPC_DEFRAG_MAX_INFLIGHT 4u

struct udpc_defrag_entry {
    uint32_t session_id;
    uint8_t *host;
    size_t host_len;
    uint16_t port;
    uint16_t message_id;
    uint8_t fragment_count;
    uint8_t *parts[UDPC_MAX_UDP_FRAGMENTS];
    size_t part_lens[UDPC_MAX_UDP_FRAGMENTS];
    size_t total_bytes;
    size_t received;
    uint64_t updated_ms;
    int active;
};

struct udpc_defragger {
    struct udpc_defrag_entry entries[UDPC_DEFRAG_MAX_INFLIGHT];
};

static void defrag_entry_clear(struct udpc_defrag_entry *entry)
{
    size_t i;
    if (entry == NULL) return;
    free(entry->host);
    for (i = 0; i < UDPC_MAX_UDP_FRAGMENTS; i++)
        free(entry->parts[i]);
    memset(entry, 0, sizeof(*entry));
}

struct udpc_defragger *udpc_defragger_new(void)
{
    return (struct udpc_defragger *)calloc(1, sizeof(struct udpc_defragger));
}

void udpc_defragger_free(struct udpc_defragger *d)
{
    size_t i;
    if (d == NULL) return;
    for (i = 0; i < UDPC_DEFRAG_MAX_INFLIGHT; i++)
        defrag_entry_clear(&d->entries[i]);
    free(d);
}

void udpc_udp_datagram_free(struct udpc_udp_datagram *p)
{
    if (!p) return;
    free((void *)p->host);
    free((void *)p->data);
    memset(p, 0, sizeof(*p));
}

static int defrag_entry_matches(const struct udpc_defrag_entry *entry,
                                const struct udpc_udp_datagram *fragment)
{
    return entry->active &&
        entry->session_id == fragment->session_id &&
        entry->message_id == fragment->message_id;
}

int udpc_defragger_feed(struct udpc_defragger *d,
                        const struct udpc_udp_datagram *f,
                        uint64_t now_ms,
                        struct udpc_udp_datagram *complete,
                        int *ready)
{
    struct udpc_defrag_entry *entry = NULL;
    size_t i, offset;
    if (!d || !f || !complete || !ready || f->fragments == 0 ||
        f->fragment >= f->fragments || (f->fragments > 1 && f->message_id == 0) ||
        f->data_len > UINT16_MAX || f->host_len > UINT16_MAX ||
        (!f->host && f->host_len) || (!f->data && f->data_len)) {
        errno = EINVAL;
        return -1;
    }

    memset(complete, 0, sizeof(*complete));
    *ready = 0;

    if (f->fragments == 1) {
        complete->host = (uint8_t *)malloc(f->host_len ? f->host_len : 1u);
        complete->data = (uint8_t *)malloc(f->data_len ? f->data_len : 1u);
        if (!complete->host || !complete->data) {
            udpc_udp_datagram_free(complete);
            return -1;
        }
        if (f->host_len) memcpy((void *)complete->host, f->host, f->host_len);
        if (f->data_len) memcpy((void *)complete->data, f->data, f->data_len);
        *complete = (struct udpc_udp_datagram){
            f->session_id, complete->host, f->host_len, f->port,
            f->message_id, 0, 1, complete->data, f->data_len
        };
        *ready = 1;
        return 0;
    }

    /* Expire stale assemblies independently; do not discard other messages. */
    for (i = 0; i < UDPC_DEFRAG_MAX_INFLIGHT; i++) {
        struct udpc_defrag_entry *candidate = &d->entries[i];
        if (candidate->active && now_ms >= candidate->updated_ms &&
            now_ms - candidate->updated_ms > DEFRAG_TIMEOUT_MS)
            defrag_entry_clear(candidate);
        if (defrag_entry_matches(candidate, f))
            entry = candidate;
    }

    if (entry != NULL) {
        if (entry->port != f->port || entry->host_len != f->host_len ||
            entry->fragment_count != f->fragments ||
            (f->host_len && memcmp(entry->host, f->host, f->host_len) != 0)) {
            defrag_entry_clear(entry);
            errno = EPROTO;
            return -1;
        }
    } else {
        for (i = 0; i < UDPC_DEFRAG_MAX_INFLIGHT; i++) {
            if (!d->entries[i].active) {
                entry = &d->entries[i];
                break;
            }
        }
        if (entry == NULL) {
            errno = ENOBUFS;
            return -1;
        }
        entry->host = (uint8_t *)malloc(f->host_len ? f->host_len : 1u);
        if (entry->host == NULL) return -1;
        if (f->host_len) memcpy(entry->host, f->host, f->host_len);
        entry->session_id = f->session_id;
        entry->host_len = f->host_len;
        entry->port = f->port;
        entry->message_id = f->message_id;
        entry->fragment_count = f->fragments;
        entry->active = 1;
    }

    entry->updated_ms = now_ms;
    i = f->fragment;
    if (entry->parts[i] != NULL) {
        if (entry->part_lens[i] == f->data_len &&
            (f->data_len == 0 ||
             memcmp(entry->parts[i], f->data, f->data_len) == 0))
            return 0;
        defrag_entry_clear(entry);
        errno = EPROTO;
        return -1;
    }
    if (f->data_len > UDPC_MAX_UDP_PAYLOAD - entry->total_bytes) {
        defrag_entry_clear(entry);
        errno = EMSGSIZE;
        return -1;
    }
    entry->parts[i] = (uint8_t *)malloc(f->data_len ? f->data_len : 1u);
    if (entry->parts[i] == NULL) {
        defrag_entry_clear(entry);
        return -1;
    }
    if (f->data_len) memcpy(entry->parts[i], f->data, f->data_len);
    entry->part_lens[i] = f->data_len;
    entry->total_bytes += f->data_len;
    entry->received++;
    if (entry->received != entry->fragment_count) return 0;

    complete->host = (uint8_t *)malloc(entry->host_len ? entry->host_len : 1u);
    complete->data = (uint8_t *)malloc(entry->total_bytes ? entry->total_bytes : 1u);
    if (!complete->host || !complete->data) {
        udpc_udp_datagram_free(complete);
        defrag_entry_clear(entry);
        return -1;
    }
    if (entry->host_len)
        memcpy((void *)complete->host, entry->host, entry->host_len);
    offset = 0;
    for (i = 0; i < entry->fragment_count; i++) {
        if (entry->parts[i] == NULL) {
            udpc_udp_datagram_free(complete);
            defrag_entry_clear(entry);
            errno = EPROTO;
            return -1;
        }
        if (entry->part_lens[i])
            memcpy((uint8_t *)complete->data + offset,
                   entry->parts[i], entry->part_lens[i]);
        offset += entry->part_lens[i];
    }
    complete->session_id = entry->session_id;
    complete->host_len = entry->host_len;
    complete->port = entry->port;
    complete->message_id = entry->message_id;
    complete->fragment = 0;
    complete->fragments = 1;
    complete->data_len = entry->total_bytes;
    *ready = 1;
    defrag_entry_clear(entry);
    return 0;
}
