#define _POSIX_C_SOURCE 200809L
#include "httpcustom_udp.h"
#include "httpcustom.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netdb.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define HC_DNS_WIRE_MAX 4096u
#define HC_DNS_QUEUE_LIMIT 512u
#define HC_DNS_HANDSHAKE_REPLAY_LIMIT 4u
#define HC_DNS_DEFAULT_PORT "53"
#define HC_AUTO_PROBE_INTERVAL_MS 2000u

struct sd_hc_dns {
    int fd;
    char *domain;
    uint8_t client_id[HC_CLIENT_ID_LEN];

    uint16_t requested_qtype;
    uint16_t current_qtype;
    uint16_t edns_udp_size;
    uint16_t qname_wire_budget;
    uint32_t kcp_conv;
    int auto_mode;
    int auto_locked;

    uint8_t *handshake_packets[HC_DNS_HANDSHAKE_REPLAY_LIMIT];
    size_t handshake_lengths[HC_DNS_HANDSHAKE_REPLAY_LIMIT];
    size_t handshake_count;

    hc_packet_queue incoming;
    pthread_mutex_t send_lock;
    pthread_mutex_t recv_lock;
    pthread_mutex_t queue_lock;
    int send_lock_ready;
    int recv_lock_ready;
    int queue_lock_ready;

    pthread_t probe_thread;
    int probe_started;
    atomic_int stopping;
    uint64_t transient_send_errors;
    uint64_t transient_recv_errors;
    atomic_uint_fast64_t queries_sent;
    atomic_uint_fast64_t query_bytes_sent;
    atomic_uint_fast64_t dns_responses;
    atomic_uint_fast64_t dns_response_bytes;
    atomic_uint_fast64_t decoded_payload_bytes;
    atomic_uint_fast64_t matching_kcp_pushes;
    atomic_uint_fast64_t matching_kcp_ack_only;
    atomic_uint_fast64_t unmatched_payloads;
    atomic_uint_fast64_t empty_responses;
    atomic_uint_fast64_t truncated_responses;
    atomic_uint_fast64_t malformed_responses;
    atomic_uint_fast64_t dns_errors;
    atomic_uint_fast64_t queue_drops;
};

static uint32_t read_le32_local(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static int is_matching_kcp_ack_only(const uint8_t *packet, size_t packet_len,
                                    uint32_t expected_conv) {
    size_t offset = 0;
    int found = 0;
    if (!packet || !packet_len || !expected_conv) return 0;
    while (offset < packet_len) {
        uint32_t conv, data_len;
        if (packet_len - offset < 24u) return 0;
        conv = read_le32_local(packet + offset);
        data_len = read_le32_local(packet + offset + 20u);
        if (conv != expected_conv || packet[offset + 4u] != 82u ||
            data_len != 0u)
            return 0;
        offset += 24u;
        found = 1;
    }
    return found;
}

static uint64_t monotonic_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

static int is_transient_udp_error(int error) {
    return error == EAGAIN || error == EWOULDBLOCK ||
           error == ENOBUFS || error == ENOMEM ||
           error == ECONNREFUSED || error == ECONNRESET ||
           error == EHOSTUNREACH || error == ENETUNREACH ||
           error == ETIMEDOUT;
}

static int random_bytes(uint8_t *out, size_t len) {
    size_t done = 0;
    FILE *file;
    if (!out && len) return -1;
    file = fopen("/dev/urandom", "rb");
    if (!file) return -1;
    while (done < len) {
        size_t n = fread(out + done, 1, len - done, file);
        if (!n) {
            if (ferror(file) && errno == EINTR) {
                clearerr(file);
                continue;
            }
            fclose(file);
            return -1;
        }
        done += n;
    }
    fclose(file);
    return 0;
}

static int split_resolver(const char *resolver, char *host, size_t host_cap,
                          char *port, size_t port_cap, int *family) {
    const char *endpoint;
    const char *service = NULL;
    const char *close_bracket;
    const char *colon;
    size_t host_len;
    unsigned long port_number;
    char *port_end = NULL;
    struct in_addr ipv4;
    struct in6_addr ipv6;
    int selected_family = AF_UNSPEC;

    if (!resolver || !*resolver || !host || !port || !family) return -1;

    endpoint = resolver;
    if (strncmp(endpoint, "udp://", 6u) == 0) {
        endpoint += 6u;
    } else if (strstr(endpoint, "://") != NULL) {
        /* The Engine A first slice intentionally supports UDP only. */
        return -1;
    }
    if (!*endpoint) return -1;

    if (endpoint[0] == '[') {
        close_bracket = strchr(endpoint, ']');
        if (!close_bracket || close_bracket == endpoint + 1u) return -1;
        host_len = (size_t)(close_bracket - endpoint - 1u);
        if (close_bracket[1] == '\0') {
            service = HC_DNS_DEFAULT_PORT;
        } else if (close_bracket[1] == ':' && close_bracket[2] != '\0') {
            service = close_bracket + 2u;
        } else {
            return -1;
        }
    } else {
        colon = strchr(endpoint, ':');
        if (colon && colon != strrchr(endpoint, ':')) {
            /* Multiple colons mean a bare IPv6 literal; its port is 53. */
            host_len = strlen(endpoint);
            service = HC_DNS_DEFAULT_PORT;
        } else if (colon) {
            host_len = (size_t)(colon - endpoint);
            service = colon + 1u;
            if (!*service) return -1;
        } else {
            host_len = strlen(endpoint);
            service = HC_DNS_DEFAULT_PORT;
        }
    }

    if (!host_len || host_len + 1u > host_cap ||
        !service || strlen(service) + 1u > port_cap)
        return -1;
    memcpy(host, endpoint + (endpoint[0] == '[' ? 1u : 0u), host_len);
    host[host_len] = '\0';

    if (inet_pton(AF_INET, host, &ipv4) == 1) {
        selected_family = AF_INET;
    } else if (inet_pton(AF_INET6, host, &ipv6) == 1) {
        selected_family = AF_INET6;
    } else if (endpoint[0] == '[' || strchr(host, ':') != NULL) {
        /* Bracketed and unbracketed IPv6 forms must be valid literals. */
        return -1;
    } else {
        /* APK uses LookupIPAddr(ctx, "ip", host): allow both IP families. */
        selected_family = AF_UNSPEC;
    }

    errno = 0;
    port_number = strtoul(service, &port_end, 10);
    if (errno || port_end == service || *port_end != '\0' ||
        port_number > 65535u)
        return -1;
    if (snprintf(port, port_cap, "%lu", port_number) < 0)
        return -1;

    *family = selected_family;
    return 0;
}

static int send_query_locked(sd_hc_dns *dns, const uint8_t *packet,
                             size_t packet_len, uint16_t qtype) {
    uint8_t wire[HC_DNS_WIRE_MAX];
    size_t wire_len = 0;
    ssize_t sent;

    if (hc_build_query_profile(dns->client_id, packet, packet_len,
                               dns->domain, qtype, dns->edns_udp_size,
                               dns->qname_wire_budget,
                               wire, sizeof(wire), &wire_len))
        return -1;
    do {
        sent = send(dns->fd, wire, wire_len, 0);
    } while (sent < 0 && errno == EINTR);
    if (sent < 0 && is_transient_udp_error(errno)) {
        uint64_t count = ++dns->transient_send_errors;
        if (count <= 3 || count % 100u == 0)
            fprintf(stderr,
                    "DNSTT UDP transient send error: %s (dropped=%llu)\n",
                    strerror(errno), (unsigned long long)count);
        /* KCP will retransmit unacknowledged data; polling will be retried. */
        return 0;
    }
    if (sent == (ssize_t)wire_len) {
        atomic_fetch_add(&dns->queries_sent, 1u);
        atomic_fetch_add(&dns->query_bytes_sent, wire_len);
        return 0;
    }
    return -1;
}

static void remember_handshake_packet_locked(sd_hc_dns *dns,
                                             const uint8_t *packet,
                                             size_t packet_len) {
    size_t i;
    uint8_t *copy;

    if (!dns->auto_mode || dns->auto_locked || !dns->kcp_conv ||
        !hc_has_matching_kcp_push(packet, packet_len, dns->kcp_conv))
        return;
    for (i = 0; i < dns->handshake_count; ++i) {
        if (hc_same_kcp_push_identity(
                dns->handshake_packets[i], dns->handshake_lengths[i],
                packet, packet_len, dns->kcp_conv))
            return;
    }
    if (dns->handshake_count >= HC_DNS_HANDSHAKE_REPLAY_LIMIT) return;
    copy = malloc(packet_len ? packet_len : 1u);
    if (!copy) return;
    if (packet_len) memcpy(copy, packet, packet_len);
    dns->handshake_packets[dns->handshake_count] = copy;
    dns->handshake_lengths[dns->handshake_count] = packet_len;
    dns->handshake_count++;
}

static void *auto_probe_worker(void *opaque) {
    sd_hc_dns *dns = (sd_hc_dns *)opaque;

    while (!atomic_load(&dns->stopping)) {
        struct timespec request, remaining;
        request.tv_sec = (time_t)(HC_AUTO_PROBE_INTERVAL_MS / 1000u);
        request.tv_nsec = (long)(HC_AUTO_PROBE_INTERVAL_MS % 1000u) * 1000000L;
        while (!atomic_load(&dns->stopping) &&
               nanosleep(&request, &remaining) != 0 && errno == EINTR)
            request = remaining;
        if (atomic_load(&dns->stopping)) break;

        pthread_mutex_lock(&dns->send_lock);
        if (!dns->auto_locked && !atomic_load(&dns->stopping)) {
            size_t i;
            dns->current_qtype = hc_next_auto_qtype(dns->current_qtype);
            if (dns->handshake_count) {
                for (i = 0; i < dns->handshake_count; ++i) {
                    if (send_query_locked(dns, dns->handshake_packets[i],
                                          dns->handshake_lengths[i],
                                          dns->current_qtype) != 0)
                        fprintf(stderr,
                                "DNSTT AUTO replay failed for QTYPE=%s\n",
                                hc_qtype_name(dns->current_qtype));
                }
            } else if (send_query_locked(dns, NULL, 0,
                                         dns->current_qtype) != 0) {
                fprintf(stderr,
                        "DNSTT AUTO probe failed for QTYPE=%s\n",
                        hc_qtype_name(dns->current_qtype));
            }
            fprintf(stderr, "DNSTT AUTO probing QTYPE=%s\n",
                    hc_qtype_name(dns->current_qtype));
        }
        pthread_mutex_unlock(&dns->send_lock);
    }
    return NULL;
}

sd_hc_dns *sd_hc_dns_open_profile(const char *resolver, const char *domain,
                                  uint16_t qtype, uint32_t kcp_conv,
                                  uint16_t edns_udp_size,
                                  uint16_t qname_wire_budget) {
    struct addrinfo hints, *result = NULL;
    char host[256], port[16];
    sd_hc_dns *dns = NULL;
    int fd = -1;
    int resolver_family = AF_INET;
    int rc;

    if (!domain || !*domain || !hc_edns_udp_size_is_valid(edns_udp_size) ||
        qname_wire_budget < HC_QNAME_MIN_WIRE_BUDGET ||
        qname_wire_budget > HC_QNAME_MAX_WIRE_BUDGET ||
        (qtype != HC_QTYPE_AUTO && !hc_is_supported_qtype(qtype)) ||
        !hc_transport_mtu_ex(domain, qtype, qname_wire_budget) ||
        split_resolver(resolver, host, sizeof(host), port, sizeof(port),
                       &resolver_family))
        return NULL;

    memset(&hints, 0, sizeof(hints));
    hints.ai_family = resolver_family;
    hints.ai_socktype = SOCK_DGRAM;
    hints.ai_protocol = IPPROTO_UDP;
    if (getaddrinfo(host, port, &hints, &result) != 0 || !result)
        return NULL;
    fd = socket(result->ai_family, result->ai_socktype, result->ai_protocol);
    if (fd < 0) goto fail;
    if (connect(fd, result->ai_addr, result->ai_addrlen) != 0) goto fail;

    dns = calloc(1, sizeof(*dns));
    if (!dns) goto fail;
    dns->fd = fd;
    dns->domain = strdup(domain);
    dns->requested_qtype = qtype;
    dns->edns_udp_size = edns_udp_size;
    dns->qname_wire_budget = qname_wire_budget;
#ifdef SD_AUTOSC_PROBE
    dns->auto_mode = 0; /* QTYPE 0 is tested literally, not as AUTO. */
#else
    dns->auto_mode = qtype == HC_QTYPE_AUTO;
#endif
    dns->current_qtype = dns->auto_mode ? HC_QTYPE_TXT : qtype;
    dns->kcp_conv = kcp_conv;
    atomic_init(&dns->stopping, 0);
    atomic_init(&dns->queries_sent, 0);
    atomic_init(&dns->query_bytes_sent, 0);
    atomic_init(&dns->dns_responses, 0);
    atomic_init(&dns->dns_response_bytes, 0);
    atomic_init(&dns->decoded_payload_bytes, 0);
    atomic_init(&dns->matching_kcp_pushes, 0);
    atomic_init(&dns->matching_kcp_ack_only, 0);
    atomic_init(&dns->unmatched_payloads, 0);
    atomic_init(&dns->empty_responses, 0);
    atomic_init(&dns->truncated_responses, 0);
    atomic_init(&dns->malformed_responses, 0);
    atomic_init(&dns->dns_errors, 0);
    atomic_init(&dns->queue_drops, 0);
    if (!dns->domain ||
        random_bytes(dns->client_id, sizeof(dns->client_id)))
        goto fail_dns;

    hc_packet_queue_init(&dns->incoming, HC_DNS_QUEUE_LIMIT);
    rc = pthread_mutex_init(&dns->send_lock, NULL);
    if (rc != 0) goto fail_dns;
    dns->send_lock_ready = 1;
    rc = pthread_mutex_init(&dns->recv_lock, NULL);
    if (rc != 0) goto fail_dns;
    dns->recv_lock_ready = 1;
    rc = pthread_mutex_init(&dns->queue_lock, NULL);
    if (rc != 0) goto fail_dns;
    dns->queue_lock_ready = 1;

    freeaddrinfo(result);
    result = NULL;
    if (dns->auto_mode) {
        rc = pthread_create(&dns->probe_thread, NULL, auto_probe_worker, dns);
        if (rc != 0) goto fail_dns;
        dns->probe_started = 1;
        fprintf(stderr,
                "DNSTT AUTO enabled; probing TXT, NS, CNAME, SRV, MX, NULL every 2s\n");
    }
    return dns;

fail_dns:
    if (result) freeaddrinfo(result);
    if (dns) {
        atomic_store(&dns->stopping, 1);
        if (dns->probe_started) pthread_join(dns->probe_thread, NULL);
        if (dns->fd >= 0) close(dns->fd);
        hc_packet_queue_destroy(&dns->incoming);
        if (dns->queue_lock_ready) pthread_mutex_destroy(&dns->queue_lock);
        if (dns->recv_lock_ready) pthread_mutex_destroy(&dns->recv_lock);
        if (dns->send_lock_ready) pthread_mutex_destroy(&dns->send_lock);
        for (size_t i = 0; i < dns->handshake_count; ++i)
            free(dns->handshake_packets[i]);
        free(dns->domain);
        free(dns);
    } else if (fd >= 0) {
        close(fd);
        if (result) freeaddrinfo(result);
    }
    return NULL;

fail:
    if (result) freeaddrinfo(result);
    if (fd >= 0) close(fd);
    return NULL;
}

sd_hc_dns *sd_hc_dns_open_qtype_ex(const char *resolver, const char *domain,
                                   uint16_t qtype, uint32_t kcp_conv,
                                   uint16_t edns_udp_size) {
    return sd_hc_dns_open_profile(resolver, domain, qtype, kcp_conv,
                                  edns_udp_size,
                                  HC_QNAME_DEFAULT_WIRE_BUDGET);
}

sd_hc_dns *sd_hc_dns_open_qtype(const char *resolver, const char *domain,
                                uint16_t qtype, uint32_t kcp_conv) {
    return sd_hc_dns_open_qtype_ex(resolver, domain, qtype, kcp_conv,
                                   HC_EDNS_DEFAULT_UDP_SIZE);
}

int sd_hc_dns_set_edns_udp_size(sd_hc_dns *dns, uint16_t edns_udp_size) {
    if (!dns || !hc_edns_udp_size_is_valid(edns_udp_size) ||
        atomic_load(&dns->stopping))
        return -1;
    pthread_mutex_lock(&dns->send_lock);
    dns->edns_udp_size = edns_udp_size;
    pthread_mutex_unlock(&dns->send_lock);
    return 0;
}

sd_hc_dns *sd_hc_dns_open(const char *resolver, const char *domain) {
    return sd_hc_dns_open_qtype(resolver, domain, HC_QTYPE_NS, 0);
}

int sd_hc_dns_send(sd_hc_dns *dns, const uint8_t *packet, size_t packet_len) {
    int rc;
    if (!dns || atomic_load(&dns->stopping) || (!packet && packet_len))
        return -1;
    pthread_mutex_lock(&dns->send_lock);
    if (packet_len)
        remember_handshake_packet_locked(dns, packet, packet_len);
    rc = send_query_locked(dns, packet, packet_len, dns->current_qtype);
    pthread_mutex_unlock(&dns->send_lock);
    return rc;
}

typedef struct hc_dispatch_context {
    sd_hc_dns *dns;
    uint16_t response_qtype;
} hc_dispatch_context;

static int queue_packet_cb(const uint8_t *packet, size_t packet_len,
                           void *opaque) {
    hc_dispatch_context *ctx = (hc_dispatch_context *)opaque;
    sd_hc_dns *dns = ctx->dns;
    int rc;

    if (dns->kcp_conv &&
        hc_has_matching_kcp_push(packet, packet_len, dns->kcp_conv)) {
        atomic_fetch_add(&dns->matching_kcp_pushes, 1u);
    } else if (dns->kcp_conv &&
               is_matching_kcp_ack_only(packet, packet_len, dns->kcp_conv)) {
        atomic_fetch_add(&dns->matching_kcp_ack_only, 1u);
    } else {
        atomic_fetch_add(&dns->unmatched_payloads, 1u);
    }

    if (dns->auto_mode && dns->kcp_conv &&
        hc_has_matching_kcp_push(packet, packet_len, dns->kcp_conv)) {
        pthread_mutex_lock(&dns->send_lock);
        if (!dns->auto_locked) {
            size_t i;
            dns->auto_locked = 1;
            dns->current_qtype = ctx->response_qtype;
            for (i = 0; i < dns->handshake_count; ++i) {
                free(dns->handshake_packets[i]);
                dns->handshake_packets[i] = NULL;
                dns->handshake_lengths[i] = 0;
            }
            dns->handshake_count = 0;
            fprintf(stderr,
                    "DNSTT AUTO selected QTYPE=%s after matching KCP PUSH\n",
                    hc_qtype_name(ctx->response_qtype));
        }
        pthread_mutex_unlock(&dns->send_lock);
    }

    pthread_mutex_lock(&dns->queue_lock);
    if (dns->incoming.count >= dns->incoming.limit) {
        uint64_t count = atomic_fetch_add(&dns->queue_drops, 1u) + 1u;
        pthread_mutex_unlock(&dns->queue_lock);
        if (count <= 3 || count % 100u == 0)
            fprintf(stderr,
                    "DNSTT UDP RX queue full: dropped KCP datagram "
                    "(dropped=%llu capacity=%zu); KCP will retransmit\n",
                    (unsigned long long)count, (size_t)HC_DNS_QUEUE_LIMIT);
        /* Match the Go QueuePacketConn: queue pressure is packet loss, not
         * a fatal transport error. KCP retransmission recovers the datagram. */
        return 0;
    }
    rc = hc_packet_queue_push(&dns->incoming, packet, packet_len);
    pthread_mutex_unlock(&dns->queue_lock);
    return rc;
}

static int pop_packet(sd_hc_dns *dns, uint8_t **packet, size_t *packet_len) {
    int rc;
    pthread_mutex_lock(&dns->queue_lock);
    rc = hc_packet_queue_pop(&dns->incoming, packet, packet_len);
    pthread_mutex_unlock(&dns->queue_lock);
    return rc;
}

int sd_hc_dns_recv(sd_hc_dns *dns, uint8_t *packet, size_t packet_cap,
                   size_t *packet_len, int timeout_ms) {
    uint64_t deadline = 0;
    int rc = -1;

    if (!dns || !packet || packet_cap == 0 || !packet_len || timeout_ms < -1)
        return -1;
    if (atomic_load(&dns->stopping)) return -1;

    pthread_mutex_lock(&dns->recv_lock);
    if (timeout_ms >= 0) deadline = monotonic_ms() + (uint64_t)timeout_ms;

    for (;;) {
        uint8_t *queued = NULL;
        size_t queued_len = 0;
        int popped = pop_packet(dns, &queued, &queued_len);

        if (popped > 0) {
            if (queued_len > packet_cap) {
                free(queued);
                rc = -1;
                break;
            }
            memcpy(packet, queued, queued_len);
            *packet_len = queued_len;
            free(queued);
            rc = 1;
            break;
        }
        if (popped < 0) {
            rc = -1;
            break;
        }
        if (atomic_load(&dns->stopping)) {
            rc = -1;
            break;
        }

        {
            struct pollfd pfd;
            int wait_ms = -1;
            int poll_rc;
            uint8_t wire[HC_DNS_WIRE_MAX];
            ssize_t wire_len;
            uint8_t *payload = NULL;
            size_t payload_len = 0;
            uint16_t fallback_qtype, response_qtype;
            hc_dispatch_context dispatch_ctx;

            if (timeout_ms >= 0) {
                uint64_t now = monotonic_ms();
                if (now >= deadline) {
                    rc = 0;
                    break;
                }
                wait_ms = (int)(deadline - now);
                if (wait_ms > 2147483647) wait_ms = 2147483647;
            }
            pfd.fd = dns->fd;
            pfd.events = POLLIN;
            pfd.revents = 0;
            do {
                poll_rc = poll(&pfd, 1, wait_ms);
            } while (poll_rc < 0 && errno == EINTR);
            if (poll_rc == 0) {
                rc = 0;
                break;
            }
            if (poll_rc < 0) {
                fprintf(stderr, "DNSTT UDP poll failed: %s\n",
                        strerror(errno));
                rc = -1;
                break;
            }
            if (!(pfd.revents & POLLIN)) {
                if (pfd.revents & POLLERR) {
                    int socket_error = 0;
                    socklen_t error_len = sizeof(socket_error);
                    if (getsockopt(dns->fd, SOL_SOCKET, SO_ERROR,
                                   &socket_error, &error_len) != 0)
                        socket_error = errno;
                    if (socket_error == 0 ||
                        is_transient_udp_error(socket_error)) {
                        uint64_t count = ++dns->transient_recv_errors;
                        if (count <= 3 || count % 100u == 0)
                            fprintf(stderr,
                                    "DNSTT UDP transient socket error: %s "
                                    "(count=%llu)\n",
                                    socket_error ? strerror(socket_error) :
                                                   "POLLERR without SO_ERROR",
                                    (unsigned long long)count);
                        /* SO_ERROR is consumed. Keep waiting until the original
                         * receive deadline; returning immediately would make KCP
                         * hammer a closed UDP port with E8 polls. */
                        continue;
                    }
                    fprintf(stderr, "DNSTT UDP socket error: %s\n",
                            strerror(socket_error));
                } else {
                    fprintf(stderr,
                            "DNSTT UDP poll returned unexpected events: 0x%x\n",
                            (unsigned)pfd.revents);
                }
                rc = -1;
                break;
            }
            do {
                wire_len = recv(dns->fd, wire, sizeof(wire), 0);
            } while (wire_len < 0 && errno == EINTR);
            if (wire_len < 0) {
                if (errno == EAGAIN || errno == EWOULDBLOCK) continue;
                if (is_transient_udp_error(errno)) {
                    uint64_t count = ++dns->transient_recv_errors;
                    if (count <= 3 || count % 100u == 0)
                        fprintf(stderr,
                                "DNSTT UDP transient receive error: %s "
                                "(count=%llu)\n",
                                strerror(errno), (unsigned long long)count);
                    /* Consume transient ICMP/socket errors and wait
                     * for another response or the original receive deadline. */
                    continue;
                }
                fprintf(stderr, "DNSTT UDP receive failed: %s\n",
                        strerror(errno));
                rc = -1;
                break;
            }

            atomic_fetch_add(&dns->dns_responses, 1u);
            atomic_fetch_add(&dns->dns_response_bytes, (uint64_t)wire_len);
            if (wire_len < 12) {
                atomic_fetch_add(&dns->malformed_responses, 1u);
                continue;
            }
            if (!(wire[2] & 0x80u)) {
                atomic_fetch_add(&dns->malformed_responses, 1u);
                continue;
            }
            if (wire[2] & 0x02u) {
                atomic_fetch_add(&dns->truncated_responses, 1u);
                continue;
            }
            if (wire[3] & 0x0fu) {
                atomic_fetch_add(&dns->dns_errors, 1u);
                continue;
            }

            pthread_mutex_lock(&dns->send_lock);
            fallback_qtype = dns->current_qtype;
            pthread_mutex_unlock(&dns->send_lock);
            response_qtype = hc_response_qtype(
                wire, (size_t)wire_len, fallback_qtype);
            if (!hc_is_supported_qtype(response_qtype) ||
                (!dns->auto_mode && response_qtype != dns->requested_qtype)) {
                atomic_fetch_add(&dns->malformed_responses, 1u);
                continue;
            }

            if (hc_decode_response(wire, (size_t)wire_len, dns->domain,
                                   response_qtype, &payload, &payload_len)) {
                fprintf(stderr,
                        "DNSTT DNS response decoder rejected %zd-byte response (QTYPE=%s)\n",
                        wire_len, hc_qtype_name(response_qtype));
                free(payload);
                atomic_fetch_add(&dns->malformed_responses, 1u);
                continue;
            }
            if (payload_len > 0) {
                atomic_fetch_add(&dns->decoded_payload_bytes, payload_len);
                dispatch_ctx.dns = dns;
                dispatch_ctx.response_qtype = response_qtype;
                if (hc_dispatch_packets(payload, payload_len,
                                        queue_packet_cb, &dispatch_ctx)) {
                    fprintf(stderr,
                            "DNSTT DNS response contained invalid packet framing "
                            "or could not allocate RX queue storage (%zu bytes)\n",
                            payload_len);
                    free(payload);
                    rc = -1;
                    break;
                }
                free(payload);
                if (sd_hc_dns_send(dns, NULL, 0)) {
                    fprintf(stderr,
                            "DNSTT RX-driven E8 poll send failed\n");
                    rc = -1;
                    break;
                }
            } else {
                atomic_fetch_add(&dns->empty_responses, 1u);
                free(payload);
            }
        }
    }

    pthread_mutex_unlock(&dns->recv_lock);
    return rc;
}

int sd_hc_dns_get_metrics(const sd_hc_dns *dns,
                          sd_hc_dns_metrics *metrics) {
    if (!dns || !metrics) return -1;
    metrics->queries_sent = atomic_load(&dns->queries_sent);
    metrics->query_bytes_sent = atomic_load(&dns->query_bytes_sent);
    metrics->dns_responses = atomic_load(&dns->dns_responses);
    metrics->dns_response_bytes = atomic_load(&dns->dns_response_bytes);
    metrics->decoded_payload_bytes = atomic_load(&dns->decoded_payload_bytes);
    metrics->matching_kcp_pushes = atomic_load(&dns->matching_kcp_pushes);
    metrics->matching_kcp_ack_only = atomic_load(&dns->matching_kcp_ack_only);
    metrics->unmatched_payloads = atomic_load(&dns->unmatched_payloads);
    metrics->empty_responses = atomic_load(&dns->empty_responses);
    metrics->truncated_responses = atomic_load(&dns->truncated_responses);
    metrics->malformed_responses = atomic_load(&dns->malformed_responses);
    metrics->dns_errors = atomic_load(&dns->dns_errors);
    metrics->queue_drops = atomic_load(&dns->queue_drops);
    return 0;
}

int sd_hc_dns_client_id(const sd_hc_dns *dns, uint8_t out[HC_CLIENT_ID_LEN]) {
    if (!dns || !out) return -1;
    memcpy(out, dns->client_id, HC_CLIENT_ID_LEN);
    return 0;
}

uint16_t sd_hc_dns_selected_qtype(sd_hc_dns *dns) {
    uint16_t qtype;
    if (!dns) return HC_QTYPE_AUTO;
    pthread_mutex_lock(&dns->send_lock);
    qtype = dns->current_qtype;
    pthread_mutex_unlock(&dns->send_lock);
    return qtype;
}

void sd_hc_dns_close(sd_hc_dns *dns) {
    size_t i;
    if (!dns) return;
    atomic_store(&dns->stopping, 1);
    if (dns->probe_started) pthread_join(dns->probe_thread, NULL);
    if (dns->fd >= 0) close(dns->fd);
    hc_packet_queue_destroy(&dns->incoming);
    for (i = 0; i < dns->handshake_count; ++i)
        free(dns->handshake_packets[i]);
    if (dns->queue_lock_ready) pthread_mutex_destroy(&dns->queue_lock);
    if (dns->recv_lock_ready) pthread_mutex_destroy(&dns->recv_lock);
    if (dns->send_lock_ready) pthread_mutex_destroy(&dns->send_lock);
    free(dns->domain);
    free(dns);
}
