#define _POSIX_C_SOURCE 200809L
#include "xq_tunnel.h"

#include "xq_carrier.h"
#include "xq_dns_query.h"
#include "xq_dns_response.h"
#include "xq_packet.h"
#include "xq_paths.h"
#include "xq_receiver.h"
#include "xq_record_type.h"
#include "xq_sender.h"
#include "xq_upload_window.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netdb.h>
#include <openssl/rand.h>
#include <openssl/sha.h>
#include <pthread.h>
#include <poll.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define SD_XQ_RUNTIME_MAX_PATHS 16u
#define SD_XQ_RUNTIME_DNS_MAX 65535u
#define SD_XQ_RUNTIME_QUERY_MAX 512u
#define SD_XQ_RUNTIME_PACKET_MAX 4096u
#define SD_XQ_RUNTIME_CARRIER_MAX 2048u
#define SD_XQ_RUNTIME_SACK_BYTES 8u
#define SD_XQ_RUNTIME_DEFAULT_TIMEOUT_MS 2500u
#define SD_XQ_RUNTIME_RX_LIMIT (4u * 1024u * 1024u)
#define SD_XQ_RUNTIME_DNS_QUEUE_LIMIT (4u * 1024u * 1024u)
#define SD_XQ_RUNTIME_READER_POLL_MS 100

#define SD_XQ_READ_BACKOFF_INITIAL_NS UINT64_C(100000000)
#define SD_XQ_READ_BACKOFF_MAX_NS UINT64_C(2000000000)

typedef struct sd_xq_udp_path {
    int fd;
    sd_xq_path_state state;
    uint64_t read_backoff_ns;
    uint64_t read_retry_at_ns;
    int read_closed;
    struct sd_xq_tunnel *owner;
    size_t index;
    pthread_t reader_thread;
    int reader_thread_started;
} sd_xq_udp_path;

typedef struct sd_xq_runtime_request {
    int active;
    uint16_t dns_id;
    uint16_t sequence;
    int has_data;
    uint64_t sent_at_ns;
    uint64_t deadline_ns;
    uint64_t next_fallback_ns;
    unsigned int fallback_step_ms;
    uint8_t send_order[SD_XQ_RUNTIME_MAX_PATHS];
    uint8_t send_count;
    uint8_t next_send;
    uint8_t sent_mask[SD_XQ_RUNTIME_MAX_PATHS];
    size_t query_len;
    uint8_t *query;
} sd_xq_runtime_request;

typedef struct sd_xq_runtime_tx {
    int active;
    uint16_t sequence;
    size_t payload_len;
    uint8_t *payload;
    uint64_t last_sent_at_ns;
} sd_xq_runtime_tx;

typedef struct sd_xq_runtime_chunk {
    struct sd_xq_runtime_chunk *next;
    size_t length;
    size_t offset;
    uint8_t data[];
} sd_xq_runtime_chunk;

typedef struct sd_xq_udp_rx_event {
    struct sd_xq_udp_rx_event *next;
    uint64_t received_at_ns;
    size_t path_index;
    size_t length;
    int error_number;
    uint8_t data[];
} sd_xq_udp_rx_event;

struct sd_xq_tunnel {
    pthread_mutex_t io_lock;
    int io_lock_ready;
    pthread_cond_t work_cond;
    int work_cond_ready;
    pthread_cond_t rx_cond;
    int rx_cond_ready;
    pthread_mutex_t udp_rx_lock;
    int udp_rx_lock_ready;
    pthread_cond_t udp_rx_cond;
    int udp_rx_cond_ready;
    pthread_cond_t udp_rx_space_cond;
    int udp_rx_space_cond_ready;
    sd_xq_udp_rx_event *udp_rx_head;
    sd_xq_udp_rx_event *udp_rx_tail;
    size_t udp_rx_queued_bytes;
    pthread_t pump_thread;
    int pump_thread_started;
    pthread_t recv_thread;
    int recv_thread_started;
    pthread_t timer_thread;
    int timer_thread_started;
    atomic_int timer_stop;
    atomic_int stopped;
    atomic_int peer_state;
    sd_xq_udp_path paths[SD_XQ_RUNTIME_MAX_PATHS];
    size_t path_count;
    uint8_t client_id[SD_XQ_CARRIER_CLIENT_ID_LEN];
    uint8_t domain_wire[255];
    size_t domain_wire_len;
    uint8_t expected_suffix_wire[255];
    size_t expected_suffix_wire_len;
    uint16_t qtype;
    uint16_t dns_id;
    uint16_t packet_counter;
    uint64_t write_count;
    uint64_t opened_at_ns;
    uint64_t last_answer_at_ns;
    uint64_t dns_srtt_ns;
    int dns_rtt_initialized;
    uint64_t next_sender_pump_ns;
    uint64_t pending_send_work;
    int sender_pump_wakeup;
    int startup_control_sent;
    int gate_open;
    int diagnostic_single_flight;
    int diagnostic_trace;
    unsigned int nxdomain_count;
    uint64_t diag_dns_rcode[16];
    uint64_t diag_dns_truncated;
    uint64_t diag_dns_decode_reject;
    uint64_t diag_empty_carrier;
    uint64_t diag_invalid_xq_packet;
    uint64_t diag_xq_reject;
    unsigned int timeout_ms;
    size_t max_payload;
    size_t max_qname_wire;
    size_t maxout_bytes;
    sd_xq_sender sender;
    sd_xq_receiver receiver;
    sd_xq_upload_window upload_window;
    sd_xq_runtime_tx *tx_items;
    size_t tx_item_capacity;
    sd_xq_runtime_request *requests;
    size_t request_capacity;
    sd_xq_runtime_chunk *outbound_head;
    sd_xq_runtime_chunk *outbound_tail;
    size_t outbound_queued_bytes;
    uint64_t outbound_write_request_id;
    uint64_t outbound_write_completed_id;
    int sender_ready;
    int receiver_ready;
    char last_error[192];
#ifdef SD_XQ_TESTING
    size_t test_udp_rx_waiters;
    int test_rx_paused;
    uint64_t test_expired_dns_requests;
#endif
};

static void *sd_xq_tunnel_timer_main(void *context);
static void *sd_xq_tunnel_pump_main(void *context);
static void *sd_xq_tunnel_recv_main(void *context);
static void *sd_xq_udp_path_reader_main(void *context);
static int sd_xq_pipeline_send_control(sd_xq_tunnel *t,
                                       unsigned int timeout_ms);
static void sd_xq_tunnel_shutdown_locked(sd_xq_tunnel *tunnel);

static uint64_t sd_xq_tunnel_sender_interval_ns(const sd_xq_tunnel *t) {
    uint64_t srtt = (t != NULL && t->dns_rtt_initialized)
                        ? t->dns_srtt_ns : UINT64_C(1000000000);
    uint64_t interval = srtt > UINT64_MAX / 3u
                           ? UINT64_MAX : srtt * 3u;
    if (interval < UINT64_C(500000000))
        interval = UINT64_C(500000000);
    if (interval > UINT64_C(3000000000))
        interval = UINT64_C(3000000000);
    return interval;
}

static uint64_t sd_xq_now_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        return 0u;
    return (uint64_t)ts.tv_sec * UINT64_C(1000000000) +
           (uint64_t)ts.tv_nsec;
}

static void sd_xq_sleep_ns(uint64_t duration_ns) {
    struct timespec pause_time;
    pause_time.tv_sec = (time_t)(duration_ns / UINT64_C(1000000000));
    pause_time.tv_nsec = (long)(duration_ns % UINT64_C(1000000000));
    while (nanosleep(&pause_time, &pause_time) != 0 && errno == EINTR) {
    }
}

static int sd_xq_path_read_ready(const sd_xq_udp_path *path,
                                 uint64_t now_ns) {
    return path != NULL && path->fd >= 0 && !path->read_closed &&
           (path->read_retry_at_ns == 0u ||
            now_ns >= path->read_retry_at_ns);
}

static void sd_xq_path_note_read_success(sd_xq_udp_path *path,
                                         uint64_t now_ns) {
    if (path == NULL || path->read_closed)
        return;
    path->state.last_response_at_ns = now_ns;
    path->read_backoff_ns = SD_XQ_READ_BACKOFF_INITIAL_NS;
    path->read_retry_at_ns = 0u;
}

/*
 * Native multiUDPConn.readLoop compares errors with net.ErrClosed. Closed
 * descriptors terminate that path's reader. Other read errors clear the
 * last-response timestamp and retry after exponential backoff, starting at
 * 100 ms and capped at 2 s. A successful datagram resets the delay.
 */
static void sd_xq_path_note_read_error(sd_xq_udp_path *path,
                                       int error_number,
                                       uint64_t now_ns) {
    uint64_t delay_ns;
    if (path == NULL)
        return;
    if (error_number == EINTR || error_number == EAGAIN ||
        error_number == EWOULDBLOCK)
        return;

    path->state.last_response_at_ns = 0u;
    if (error_number == EBADF || error_number == ENOTSOCK) {
        path->read_closed = 1;
        path->read_retry_at_ns = UINT64_MAX;
        return;
    }

    delay_ns = path->read_backoff_ns;
    if (delay_ns < SD_XQ_READ_BACKOFF_INITIAL_NS)
        delay_ns = SD_XQ_READ_BACKOFF_INITIAL_NS;
    path->read_retry_at_ns =
        now_ns > UINT64_MAX - delay_ns ? UINT64_MAX : now_ns + delay_ns;
    if (delay_ns >= SD_XQ_READ_BACKOFF_MAX_NS / 2u)
        path->read_backoff_ns = SD_XQ_READ_BACKOFF_MAX_NS;
    else
        path->read_backoff_ns = delay_ns * 2u;
}

/*
 * Each persistent resolver socket has its own reader worker, matching the
 * native multiUDPConn.readLoop. Workers enqueue raw datagrams/errors only;
 * the pump remains the sole owner of XQ, DNS correlation, and stream state.
 */
static int sd_xq_udp_rx_enqueue(sd_xq_tunnel *t, size_t path_index,
                                const uint8_t *data, size_t length,
                                int error_number, uint64_t received_at_ns) {
    sd_xq_udp_rx_event *event;
    size_t allocation_size;

    if (t == NULL || path_index >= t->path_count ||
        (data == NULL && length != 0u) ||
        length > SIZE_MAX - sizeof(*event) ||
        !t->udp_rx_lock_ready || !t->udp_rx_space_cond_ready)
        return -1;
    allocation_size = sizeof(*event) + length;
    if (allocation_size > SD_XQ_RUNTIME_DNS_QUEUE_LIMIT)
        return -1;

    /*
     * Apply backpressure before allocating/copying another datagram. The
     * queued-byte counter includes detached events currently being handled,
     * so at most the configured 4 MiB is resident in this receive pipeline.
     * The caller's stack buffer remains valid while its reader waits here.
     */
    pthread_mutex_lock(&t->udp_rx_lock);
    while (!atomic_load(&t->stopped) &&
           t->udp_rx_queued_bytes >
               SD_XQ_RUNTIME_DNS_QUEUE_LIMIT - allocation_size) {
#ifdef SD_XQ_TESTING
        ++t->test_udp_rx_waiters;
#endif
        pthread_cond_wait(&t->udp_rx_space_cond, &t->udp_rx_lock);
#ifdef SD_XQ_TESTING
        --t->test_udp_rx_waiters;
#endif
    }
    if (atomic_load(&t->stopped)) {
        pthread_mutex_unlock(&t->udp_rx_lock);
        return 0;
    }

    event = (sd_xq_udp_rx_event *)malloc(allocation_size);
    if (event == NULL) {
        pthread_mutex_unlock(&t->udp_rx_lock);
        return -1;
    }
    event->next = NULL;
    event->received_at_ns = received_at_ns;
    event->path_index = path_index;
    event->length = length;
    event->error_number = error_number;
    if (length != 0u)
        memcpy(event->data, data, length);

    if (t->udp_rx_tail != NULL)
        t->udp_rx_tail->next = event;
    else
        t->udp_rx_head = event;
    t->udp_rx_tail = event;
    t->udp_rx_queued_bytes += allocation_size;
    pthread_cond_signal(&t->udp_rx_cond);
    pthread_mutex_unlock(&t->udp_rx_lock);
    return 1;
}

static void sd_xq_udp_rx_account_release(sd_xq_tunnel *t,
                                         const sd_xq_udp_rx_event *event) {
    size_t allocation_size;
    if (t == NULL || event == NULL || !t->udp_rx_lock_ready)
        return;
    allocation_size = sizeof(*event) + event->length;
    pthread_mutex_lock(&t->udp_rx_lock);
    if (allocation_size <= t->udp_rx_queued_bytes)
        t->udp_rx_queued_bytes -= allocation_size;
    else
        t->udp_rx_queued_bytes = 0u;
    if (t->udp_rx_space_cond_ready)
        pthread_cond_broadcast(&t->udp_rx_space_cond);
    pthread_mutex_unlock(&t->udp_rx_lock);
}

static uint64_t sd_xq_reader_next_backoff(uint64_t delay_ns) {
    if (delay_ns >= SD_XQ_READ_BACKOFF_MAX_NS / 2u)
        return SD_XQ_READ_BACKOFF_MAX_NS;
    return delay_ns * 2u;
}

static void sd_xq_reader_pause(sd_xq_tunnel *t, uint64_t delay_ns) {
    const uint64_t slice_ns = UINT64_C(50000000);
    while (t != NULL && !atomic_load(&t->stopped) && delay_ns != 0u) {
        uint64_t pause_ns = delay_ns < slice_ns ? delay_ns : slice_ns;
        sd_xq_sleep_ns(pause_ns);
        delay_ns -= pause_ns;
    }
}

static void *sd_xq_udp_path_reader_main(void *context) {
    sd_xq_udp_path *path = (sd_xq_udp_path *)context;
    sd_xq_tunnel *t;
    uint64_t backoff_ns = SD_XQ_READ_BACKOFF_INITIAL_NS;

    if (path == NULL || path->owner == NULL)
        return NULL;
    t = path->owner;

    while (!atomic_load(&t->stopped)) {
        struct pollfd descriptor;
        int ready;

        descriptor.fd = path->fd;
        descriptor.events = POLLIN;
        descriptor.revents = 0;
        ready = poll(&descriptor, 1u, SD_XQ_RUNTIME_READER_POLL_MS);
        if (atomic_load(&t->stopped))
            break;
        if (ready == 0)
            continue;
        if (ready < 0) {
            int error_number = errno;
            if (error_number == EINTR)
                continue;
            (void)sd_xq_udp_rx_enqueue(t, path->index, NULL, 0u,
                                       error_number, sd_xq_now_ns());
            if (error_number == EBADF || error_number == ENOTSOCK)
                break;
            sd_xq_reader_pause(t, backoff_ns);
            backoff_ns = sd_xq_reader_next_backoff(backoff_ns);
            continue;
        }

        if ((descriptor.revents & POLLIN) != 0) {
            uint8_t response[SD_XQ_RUNTIME_DNS_MAX];
            ssize_t received = recv(path->fd, response, sizeof(response), 0);
            if (received < 0) {
                int error_number = errno;
                if (error_number == EINTR || error_number == EAGAIN ||
                    error_number == EWOULDBLOCK)
                    continue;
                (void)sd_xq_udp_rx_enqueue(t, path->index, NULL, 0u,
                                           error_number, sd_xq_now_ns());
                if (error_number == EBADF || error_number == ENOTSOCK)
                    break;
                sd_xq_reader_pause(t, backoff_ns);
                backoff_ns = sd_xq_reader_next_backoff(backoff_ns);
                continue;
            }
            {
                uint64_t received_at_ns = sd_xq_now_ns();
                int enqueue_result = sd_xq_udp_rx_enqueue(
                    t, path->index, response, (size_t)received, 0,
                    received_at_ns);
                /*
                 * Keep a raw-socket trace before DNS correlation. This
                 * distinguishes "no datagram reached this UDP path" from
                 * "datagram arrived but was not queued/matched/decoded".
                 * DNS IDs and header metadata are safe to log; carrier
                 * QNAMEs and ClientID material are deliberately omitted.
                 */
                if (t->diagnostic_trace) {
                    unsigned int response_id = received >= 2
                        ? (unsigned int)(((unsigned int)response[0] << 8) |
                                         (unsigned int)response[1])
                        : 0u;
                    unsigned int dns_flags = received >= 4
                        ? (unsigned int)(((unsigned int)response[2] << 8) |
                                         (unsigned int)response[3])
                        : 0u;
                    unsigned int answer_count = received >= 8
                        ? (unsigned int)(((unsigned int)response[6] << 8) |
                                         (unsigned int)response[7])
                        : 0u;
                    fprintf(stderr,
                            "XQTRACE RX_UDP mono_ns=%llu path=%zu dns_id=%u dns_len=%zd dns_flags=0x%04x rcode=%u an=%u enqueue=%d\n",
                            (unsigned long long)received_at_ns, path->index,
                            response_id, received, dns_flags,
                            dns_flags & 0x0fu, answer_count, enqueue_result);
                }
            }
            backoff_ns = SD_XQ_READ_BACKOFF_INITIAL_NS;
            continue;
        }

        if ((descriptor.revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) {
            int error_number = 0;
            socklen_t error_length = sizeof(error_number);
            if (getsockopt(path->fd, SOL_SOCKET, SO_ERROR,
                           &error_number, &error_length) != 0 ||
                error_number == 0)
                error_number = (descriptor.revents & POLLNVAL) != 0
                                   ? EBADF : EIO;
            (void)sd_xq_udp_rx_enqueue(t, path->index, NULL, 0u,
                                       error_number, sd_xq_now_ns());
            if (error_number == EBADF || error_number == ENOTSOCK)
                break;
            sd_xq_reader_pause(t, backoff_ns);
            backoff_ns = sd_xq_reader_next_backoff(backoff_ns);
        }
    }
    return NULL;
}

static void sd_xq_set_error(sd_xq_tunnel *t, const char *message) {
    if (t == NULL)
        return;
    snprintf(t->last_error, sizeof(t->last_error), "%s", message ? message : "unknown XQ error");
}

/* Native tick adds one work credit for each DATA bit, STATE bit, and expired
 * DNS transaction. Keep this separate from queued bytes and DNS map size. */
static void sd_xq_tunnel_add_pending_send_work(sd_xq_tunnel *t,
                                                uint64_t amount) {
    if (t == NULL || amount == 0u)
        return;
    if (UINT64_MAX - t->pending_send_work < amount)
        t->pending_send_work = UINT64_MAX;
    else
        t->pending_send_work += amount;
    t->sender_pump_wakeup = 1;
}

/* The first successful send in native pumpLocked is the baseline send;
 * each later successful send consumes one pending-work credit. */
static void sd_xq_tunnel_note_pump_send(uint64_t *work_credits,
                                        int *baseline_send_available) {
    if (baseline_send_available != NULL && *baseline_send_available) {
        *baseline_send_available = 0;
        return;
    }
    if (work_credits != NULL && *work_credits != 0u)
        --*work_credits;
}

static unsigned int sd_xq_env_unsigned(const char *name,
                                       unsigned int fallback,
                                       unsigned int minimum,
                                       unsigned int maximum) {
    const char *value = getenv(name);
    char *end = NULL;
    unsigned long parsed;

    if (value == NULL || *value == '\0')
        return fallback;
    errno = 0;
    parsed = strtoul(value, &end, 10);
    if (errno != 0 || end == value || *end != '\0' ||
        parsed < minimum || parsed > maximum)
        return fallback;
    return (unsigned int)parsed;
}

/* Return the connected UDP peer for packet-capture/log correlation. */
static void sd_xq_peer_text(int fd, char *output, size_t output_capacity) {
    struct sockaddr_storage peer;
    socklen_t peer_length = (socklen_t)sizeof(peer);
    char address[INET6_ADDRSTRLEN];
    unsigned int port = 0u;

    if (output == NULL || output_capacity == 0u)
        return;
    output[0] = '\0';
    memset(&peer, 0, sizeof(peer));
    if (getpeername(fd, (struct sockaddr *)&peer, &peer_length) != 0) {
        (void)snprintf(output, output_capacity, "peer-unavailable");
        return;
    }
    if (peer.ss_family == AF_INET) {
        const struct sockaddr_in *ipv4 = (const struct sockaddr_in *)&peer;
        if (inet_ntop(AF_INET, &ipv4->sin_addr, address, sizeof(address)) == NULL) {
            (void)snprintf(output, output_capacity, "peer-unavailable");
            return;
        }
        port = (unsigned int)ntohs(ipv4->sin_port);
        (void)snprintf(output, output_capacity, "%s:%u", address, port);
    } else if (peer.ss_family == AF_INET6) {
        const struct sockaddr_in6 *ipv6 = (const struct sockaddr_in6 *)&peer;
        if (inet_ntop(AF_INET6, &ipv6->sin6_addr, address, sizeof(address)) == NULL) {
            (void)snprintf(output, output_capacity, "peer-unavailable");
            return;
        }
        port = (unsigned int)ntohs(ipv6->sin6_port);
        (void)snprintf(output, output_capacity, "[%s]:%u", address, port);
    } else {
        (void)snprintf(output, output_capacity, "peer-family-%d",
                       (int)peer.ss_family);
    }
}

static int sd_xq_parse_domain(const char *domain, uint8_t *wire,
                              size_t capacity, size_t *wire_len) {
    const char *cursor;
    size_t used = 0u;

    if (domain == NULL || wire == NULL || wire_len == NULL)
        return -1;
    cursor = domain;
    while (*cursor != '\0') {
        const char *dot = strchr(cursor, '.');
        size_t label_len = dot != NULL ? (size_t)(dot - cursor) : strlen(cursor);
        size_t i;

        if (label_len == 0u || label_len > 63u ||
            used > capacity || capacity - used < label_len + 1u)
            return -1;
        wire[used++] = (uint8_t)label_len;
        for (i = 0u; i < label_len; ++i) {
            unsigned char c = (unsigned char)cursor[i];
            if (c <= 0x20u || c >= 0x7fu)
                return -1;
            wire[used++] = (uint8_t)c;
        }
        if (dot == NULL)
            break;
        cursor = dot + 1;
        if (*cursor == '\0')
            break;
    }
    if (used >= capacity)
        return -1;
    wire[used++] = 0u;
    if (used > 255u)
        return -1;
    *wire_len = used;
    return 0;
}

static int sd_xq_stamp_device_tag(uint8_t client_id[8]) {
    const char *value = getenv("SC_DEVICE_TAG");
    uint8_t tag[3];
    uint8_t input[23];
    uint8_t digest[SHA256_DIGEST_LENGTH];
    size_t i;

    if (value == NULL || *value == '\0')
        return 0;

    if (strlen(value) == 6u) {
        for (i = 0u; i < 3u; ++i) {
            unsigned int byte_value;
            char pair[3] = {value[i * 2u], value[i * 2u + 1u], '\0'};
            char *end = NULL;
            byte_value = (unsigned int)strtoul(pair, &end, 16);
            if (end == pair || *end != '\0' || byte_value > 255u)
                return -1;
            tag[i] = (uint8_t)byte_value;
        }
    } else if (strlen(value) == 3u) {
        memcpy(tag, value, sizeof(tag));
    } else {
        return -1;
    }

    memcpy(input, "sc-slowdns-device-v1", 20u);
    memcpy(input + 20u, tag, sizeof(tag));
    if (SHA256(input, sizeof(input), digest) == NULL)
        return -1;
    memcpy(client_id, tag, sizeof(tag));
    memcpy(client_id + 3u, digest, 2u);
    return 0;
}

static int sd_xq_open_one_path(const char *resolver, sd_xq_udp_path *path) {
    struct addrinfo hints;
    struct addrinfo *results = NULL;
    struct addrinfo *it;
    const char *service = "53";
#ifdef SD_XQ_TESTING
    char test_service[6];
    const char *test_port = getenv("SD_XQ_TEST_DNS_PORT");
    if (test_port != NULL && *test_port != '\0') {
        char *end = NULL;
        unsigned long parsed = strtoul(test_port, &end, 10);
        if (end != test_port && *end == '\0' &&
            parsed >= 1u && parsed <= 65535u) {
            (void)snprintf(test_service, sizeof(test_service), "%lu", parsed);
            service = test_service;
        }
    }
#endif
    int rc = -1;

    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_DGRAM;
    hints.ai_protocol = IPPROTO_UDP;

    if (getaddrinfo(resolver, service, &hints, &results) != 0)
        return -1;

    for (it = results; it != NULL; it = it->ai_next) {
        int fd = socket(it->ai_family, it->ai_socktype, it->ai_protocol);
        if (fd < 0)
            continue;
        if (connect(fd, it->ai_addr, it->ai_addrlen) == 0) {
            path->fd = fd;
            path->state.last_response_at_ns = 0u;
            path->read_backoff_ns = SD_XQ_READ_BACKOFF_INITIAL_NS;
            path->read_retry_at_ns = 0u;
            path->read_closed = 0;
            rc = 0;
            break;
        }
        close(fd);
    }
    freeaddrinfo(results);
    return rc;
}

static int sd_xq_parse_resolvers(sd_xq_tunnel *t, const char *csv,
                                 unsigned int paths_per_resolver) {
    char *copy;
    char *save = NULL;
    char *token;
    size_t resolver_count = 0u;

    if (csv == NULL || *csv == '\0')
        return -1;
    copy = (char *)malloc(strlen(csv) + 1u);
    if (copy == NULL)
        return -1;
    strcpy(copy, csv);

    for (token = strtok_r(copy, ",", &save); token != NULL;
         token = strtok_r(NULL, ",", &save)) {
        char *begin = token;
        char *end = token + strlen(token);
        size_t i;

        while (begin < end && (*begin == ' ' || *begin == '\t'))
            ++begin;
        while (end > begin && (end[-1] == ' ' || end[-1] == '\t'))
            --end;
        *end = '\0';
        if (*begin == '\0')
            continue;
        ++resolver_count;
        for (i = 0u; i < paths_per_resolver; ++i) {
            if (t->path_count >= SD_XQ_RUNTIME_MAX_PATHS ||
                sd_xq_open_one_path(begin, &t->paths[t->path_count]) != 0) {
                free(copy);
                return -1;
            }
            ++t->path_count;
        }
    }
    free(copy);
    return resolver_count != 0u && t->path_count != 0u ? 0 : -1;
}


typedef struct sd_xq_auto_probe_stats {
    unsigned int send_attempts;
    unsigned int send_successes;
    unsigned int send_failures;
    int last_send_errno;
    uint64_t rx_datagrams;
    uint64_t rx_short;
    uint64_t rx_unsent_path;
    uint64_t rx_id_other;
    uint64_t rx_id_match;
    uint64_t rx_decode_reject;
    uint64_t rx_truncated;
    uint64_t rcode_counts[16];
    uint16_t tx_path_mask;
    uint16_t rx_path_mask;
    uint16_t last_flags;
    uint16_t last_qdcount;
    uint16_t last_ancount;
    uint16_t last_nscount;
    uint16_t last_arcount;
    int have_matching_header;
} sd_xq_auto_probe_stats;

static int sd_xq_auto_send_probe(sd_xq_tunnel *t, size_t path_index,
                                 const uint8_t *query, size_t query_len,
                                 uint8_t *sent_mask,
                                 sd_xq_auto_probe_stats *stats) {
    ssize_t sent;

    ++stats->send_attempts;
    sent = send(t->paths[path_index].fd, query, query_len, 0);
    if (sent == (ssize_t)query_len) {
        ++stats->send_successes;
        sent_mask[path_index] = 1u;
        stats->tx_path_mask |= (uint16_t)(1u << path_index);
        return 0;
    }

    ++stats->send_failures;
    stats->last_send_errno = sent < 0 ? errno : EIO;
    return -1;
}

static void sd_xq_log_auto_probe_summary(
    uint16_t qtype, const sd_xq_auto_probe_stats *stats,
    int accepted, size_t decoded_len) {
    const char *label = qtype == 16u ? "TXT" : "NULL";
    unsigned int rcode;

    fprintf(stderr,
            "Engine B AUTO %s: accepted=%s payload=%zuB "
            "udp_send=%u/%u send_fail=%u send_errno=%d tx_paths=0x%04x "
            "rx=%llu rx_paths=0x%04x rx_short=%llu rx_unsent_path=%llu "
            "id_match=%llu id_other=%llu decode_reject=%llu truncated=%llu",
            label, accepted ? "yes" : "no", decoded_len,
            stats->send_successes, stats->send_attempts,
            stats->send_failures, stats->last_send_errno,
            (unsigned int)stats->tx_path_mask,
            (unsigned long long)stats->rx_datagrams,
            (unsigned int)stats->rx_path_mask,
            (unsigned long long)stats->rx_short,
            (unsigned long long)stats->rx_unsent_path,
            (unsigned long long)stats->rx_id_match,
            (unsigned long long)stats->rx_id_other,
            (unsigned long long)stats->rx_decode_reject,
            (unsigned long long)stats->rx_truncated);
    for (rcode = 0u; rcode < 16u; ++rcode) {
        if (stats->rcode_counts[rcode] != 0u) {
            fprintf(stderr, " rcode%u=%llu", rcode,
                    (unsigned long long)stats->rcode_counts[rcode]);
        }
    }
    if (stats->have_matching_header) {
        fprintf(stderr,
                " last_flags=0x%04x qd=%u an=%u ns=%u ar=%u",
                (unsigned int)stats->last_flags,
                (unsigned int)stats->last_qdcount,
                (unsigned int)stats->last_ancount,
                (unsigned int)stats->last_nscount,
                (unsigned int)stats->last_arcount);
    }
    fputc('\n', stderr);
}

/*
 * Reproduce main.chooseRecordType("AUTO") from the bundled Android client.
 *
 * The chooser makes two sequential probes: TXT (16), then NULL (10). Each
 * probe has a fresh 17-byte CSPRNG value, used both as the DNS ID (first two
 * bytes, big-endian) and as one 28-character lowercase unpadded Base32 label. The
 * chooser waits up to five seconds for a decodable response; malformed or
 * unrelated answers are ignored without restarting that candidate's timer.
 */
static int sd_xq_select_auto_qtype(sd_xq_tunnel *t) {
    uint16_t candidates[2];
    size_t candidate_index;

    if (t == NULL ||
        sd_xq_record_type_auto_candidates(candidates) != 0) {
        return -1;
    }

    for (candidate_index = 0u; candidate_index < 2u; ++candidate_index) {
        uint8_t random_bytes[17];
        uint8_t query[SD_XQ_RUNTIME_QUERY_MAX];
        size_t query_len = 0u;
        uint8_t expected_qname[255];
        size_t expected_qname_len = 0u;
        uint8_t sent_mask[SD_XQ_RUNTIME_MAX_PATHS] = {0};
        size_t active_indices[SD_XQ_RUNTIME_MAX_PATHS];
        size_t active_count = 0u;
        size_t send_order[SD_XQ_RUNTIME_MAX_PATHS];
        size_t send_count = 0u;
        size_t next_send = 0u;
        sd_xq_path_plan plan;
        uint16_t qtype = candidates[candidate_index];
        sd_xq_auto_probe_stats stats = {0};
        uint16_t dns_id;
        uint64_t started_ns;
        uint64_t deadline_ns;
        uint64_t next_fallback_ns;
        unsigned int fallback_step_ms;
        size_t i;

        if (RAND_bytes(random_bytes, sizeof(random_bytes)) != 1 ||
            sd_xq_dns_auto_query_build(
                random_bytes, qtype,
                t->domain_wire, t->domain_wire_len,
                query, sizeof(query), &query_len,
                expected_qname, sizeof(expected_qname),
                &expected_qname_len) != 0) {
            sd_xq_set_error(t, "could not construct Engine B AUTO DNS probe");
            return -1;
        }
        dns_id = (uint16_t)(((uint16_t)random_bytes[0] << 8) |
                            (uint16_t)random_bytes[1]);
        started_ns = sd_xq_now_ns();
        deadline_ns = started_ns + UINT64_C(5000000000);

        /*
         * Use the same 1-based multiUDPConn.WriteTo planner as normal XQ
         * exchanges. The first write fans out while no path is known healthy;
         * later writes can use a recently responsive path and its fallback
         * order. AUTO probe reads update path health for every datagram,
         * including DNS answers that the decoder subsequently rejects.
         */
        ++t->write_count;
        {
            sd_xq_path_state states[SD_XQ_RUNTIME_MAX_PATHS];
            for (i = 0u; i < t->path_count; ++i)
                states[i] = t->paths[i].state;
            if (sd_xq_paths_plan(states, t->path_count, t->write_count,
                                 started_ns, active_indices,
                                 SD_XQ_RUNTIME_MAX_PATHS, &active_count,
                                 &plan) != 0) {
                sd_xq_set_error(t, "could not build AUTO resolver path plan");
                return -1;
            }
        }

        if (plan.mode == SD_XQ_PATH_SEND_FANOUT) {
            for (i = 0u; i < t->path_count; ++i)
                send_order[send_count++] = i;
        } else {
            for (i = 0u; i < active_count; ++i) {
                size_t index = 0u;
                if (sd_xq_paths_attempt_index(active_indices, active_count,
                                              plan.start_offset, i,
                                              &index) == 0)
                    send_order[send_count++] = index;
            }
        }
        if (send_count == 0u) {
            for (i = 0u; i < t->path_count; ++i)
                send_order[send_count++] = i;
        }

        if (plan.mode == SD_XQ_PATH_SEND_FANOUT) {
            for (i = 0u; i < send_count; ++i) {
                size_t path_index = send_order[i];
                (void)sd_xq_auto_send_probe(t, path_index, query, query_len,
                                            sent_mask, &stats);
            }
            next_send = send_count;
        } else {
            /* writeOne: try active paths in order until one send succeeds. */
            for (i = 0u; i < send_count; ++i) {
                size_t path_index = send_order[i];
                if (sd_xq_auto_send_probe(t, path_index, query, query_len,
                                          sent_mask, &stats) == 0) {
                    next_send = i + 1u;
                    break;
                }
            }
        }

        if (next_send == 0u && plan.mode == SD_XQ_PATH_SEND_ONE) {
            sd_xq_log_auto_probe_summary(qtype, &stats, 0, 0u);
            sd_xq_set_error(t, "all active resolver paths failed to send AUTO probe");
            return -1;
        }
        for (i = 0u; i < t->path_count; ++i) {
            if (sent_mask[i] != 0u)
                break;
        }
        if (i == t->path_count) {
            sd_xq_log_auto_probe_summary(qtype, &stats, 0, 0u);
            sd_xq_set_error(t, "all resolver paths failed to send AUTO DNS probe");
            return -1;
        }

        fallback_step_ms = send_count > 1u
                           ? 5000u / (unsigned int)send_count : 5000u;
        if (fallback_step_ms < 100u)
            fallback_step_ms = 100u;
        next_fallback_ns = started_ns +
            (uint64_t)fallback_step_ms * UINT64_C(1000000);

        while (!atomic_load(&t->stopped)) {
            fd_set read_fds;
            struct timeval wait_time;
            uint64_t now_ns = sd_xq_now_ns();
            uint64_t wait_ns;
            int max_fd = -1;
            int ready;

            if (now_ns >= deadline_ns)
                break;

            if (plan.mode == SD_XQ_PATH_SEND_ONE &&
                next_send < send_count && now_ns >= next_fallback_ns) {
                size_t path_index = send_order[next_send++];
                (void)sd_xq_auto_send_probe(t, path_index, query, query_len,
                                            sent_mask, &stats);
                next_fallback_ns +=
                    (uint64_t)fallback_step_ms * UINT64_C(1000000);
            }

            FD_ZERO(&read_fds);
            now_ns = sd_xq_now_ns();
            for (i = 0u; i < t->path_count; ++i) {
                int fd = t->paths[i].fd;
                if (!sd_xq_path_read_ready(&t->paths[i], now_ns))
                    continue;
                if (fd >= FD_SETSIZE) {
                    sd_xq_set_error(t, "resolver socket exceeds select() descriptor limit");
                    return -1;
                }
                FD_SET(fd, &read_fds);
                if (fd > max_fd)
                    max_fd = fd;
            }
            if (max_fd < 0) {
                sd_xq_sleep_ns(UINT64_C(25000000));
                continue;
            }

            now_ns = sd_xq_now_ns();
            if (now_ns >= deadline_ns)
                break;
            wait_ns = deadline_ns - now_ns;
            if (plan.mode == SD_XQ_PATH_SEND_ONE &&
                next_send < send_count && next_fallback_ns < deadline_ns) {
                uint64_t until_fallback = next_fallback_ns > now_ns
                                          ? next_fallback_ns - now_ns : 0u;
                if (until_fallback < wait_ns)
                    wait_ns = until_fallback;
            }
            wait_time.tv_sec =
                (time_t)(wait_ns / UINT64_C(1000000000));
            wait_time.tv_usec =
                (suseconds_t)((wait_ns % UINT64_C(1000000000)) / 1000u);

            ready = select(max_fd + 1, &read_fds, NULL, NULL, &wait_time);
            if (ready < 0) {
                if (errno == EINTR)
                    continue;
                if (atomic_load(&t->stopped))
                    return -1;
                sd_xq_log_auto_probe_summary(qtype, &stats, 0, 0u);
                sd_xq_set_error(t, "select() failed during Engine B AUTO discovery");
                return -1;
            }
            if (ready == 0)
                continue;

            for (i = 0u; i < t->path_count; ++i) {
                uint8_t dns_response[SD_XQ_RUNTIME_DNS_MAX];
                uint8_t decoded[SD_XQ_RUNTIME_PACKET_MAX];
                size_t decoded_len = 0u;
                ssize_t received;
                uint16_t response_id;

                if (t->paths[i].fd < 0 ||
                    !FD_ISSET(t->paths[i].fd, &read_fds))
                    continue;
                received = recv(t->paths[i].fd, dns_response,
                                sizeof(dns_response), 0);
                if (received < 0) {
                    sd_xq_path_note_read_error(&t->paths[i], errno,
                                               sd_xq_now_ns());
                    continue;
                }

                /* Any successful datagram refreshes native path health. */
                sd_xq_path_note_read_success(&t->paths[i],
                                             sd_xq_now_ns());
                ++stats.rx_datagrams;
                stats.rx_path_mask |= (uint16_t)(1u << i);
                if (sent_mask[i] == 0u) {
                    ++stats.rx_unsent_path;
                    continue;
                }
                if (received < 12) {
                    ++stats.rx_short;
                    continue;
                }
                response_id = (uint16_t)(((uint16_t)dns_response[0] << 8) |
                                         (uint16_t)dns_response[1]);
                if (response_id != dns_id) {
                    ++stats.rx_id_other;
                    continue;
                }

                ++stats.rx_id_match;
                stats.last_flags = (uint16_t)(
                    ((uint16_t)dns_response[2] << 8) |
                    (uint16_t)dns_response[3]);
                stats.last_qdcount = (uint16_t)(
                    ((uint16_t)dns_response[4] << 8) |
                    (uint16_t)dns_response[5]);
                stats.last_ancount = (uint16_t)(
                    ((uint16_t)dns_response[6] << 8) |
                    (uint16_t)dns_response[7]);
                stats.last_nscount = (uint16_t)(
                    ((uint16_t)dns_response[8] << 8) |
                    (uint16_t)dns_response[9]);
                stats.last_arcount = (uint16_t)(
                    ((uint16_t)dns_response[10] << 8) |
                    (uint16_t)dns_response[11]);
                stats.have_matching_header = 1;
                ++stats.rcode_counts[stats.last_flags & 0x000fu];
                if ((stats.last_flags & 0x0200u) != 0u)
                    ++stats.rx_truncated;

                /*
                 * AUTO discovery ends at successful DNS decoding. The
                 * returned TXT/NULL RDATA is not an XQ packet.
                 */
                if (sd_xq_dns_response_decode_exact(
                        dns_response, (size_t)received,
                        expected_qname, expected_qname_len,
                        qtype, decoded, sizeof(decoded),
                        &decoded_len) != 0) {
                    ++stats.rx_decode_reject;
                    continue;
                }

                sd_xq_log_auto_probe_summary(qtype, &stats, 1, decoded_len);
                t->qtype = qtype;
                return 0;
            }
        }
        /* Five seconds elapsed without a fully decodable answer: try next. */
        sd_xq_log_auto_probe_summary(qtype, &stats, 0, 0u);
    }

    sd_xq_set_error(t, "Engine B AUTO discovery timed out for TXT and NULL");
    return -1;
}

static size_t sd_xq_measure_max_payload(sd_xq_tunnel *t) {
    uint8_t dummy[1024];
    uint8_t packet_wire[SD_XQ_RUNTIME_PACKET_MAX];
    uint8_t query[SD_XQ_RUNTIME_QUERY_MAX];
    char carrier[SD_XQ_RUNTIME_CARRIER_MAX];
    size_t low = 0u;
    size_t high = sizeof(dummy);
    size_t carrier_len;
    size_t packet_len;
    size_t query_len;
    sd_xq_packet packet;

    memset(dummy, 0, sizeof(dummy));
    while (low < high) {
        size_t mid = low + (high - low + 1u) / 2u;
        memset(&packet, 0, sizeof(packet));
        packet.flags = SD_XQ_FLAG_COUNTER | SD_XQ_FLAG_DATA;
        packet.counter = 1u;
        packet.cumulative_ack = 0u;
        packet.data_sequence = 0u;
        packet.data = dummy;
        packet.data_len = mid;
        if (sd_xq_packet_build(&packet, packet_wire, sizeof(packet_wire),
                               &packet_len) == 0 &&
            sd_xq_carrier_encode(t->client_id, 1u, packet_wire, packet_len,
                                 carrier, sizeof(carrier), &carrier_len) == 0 &&
            sd_xq_dns_query_build(1u, t->qtype, carrier, carrier_len,
                                  t->domain_wire, t->domain_wire_len,
                                  query, sizeof(query), &query_len) == 0 &&
            query_len >= 27u &&
            query_len - 27u <= t->max_qname_wire) {
            low = mid;
        } else {
            high = mid - 1u;
        }
    }
    return low;
}

static void sd_xq_fill_sack(sd_xq_tunnel *t, sd_xq_packet *packet,
                            uint8_t bitmap[SD_XQ_RUNTIME_SACK_BYTES]) {
    size_t bitmap_len = 0u;
    uint16_t sack_base = 0u;
    int result;

    result = sd_xq_receiver_append_sack(&t->receiver,
                                        SD_XQ_RUNTIME_SACK_BYTES,
                                        &sack_base, bitmap,
                                        SD_XQ_RUNTIME_SACK_BYTES,
                                        &bitmap_len);
    if (result == 1 && bitmap_len != 0u) {
        packet->flags |= SD_XQ_FLAG_SACK;
        packet->sack_base = sack_base;
        packet->sack_bitmap = bitmap;
        packet->sack_len = bitmap_len;
    }
}

/*
 * Native pendingDNS is a tunnel-wide map keyed by DNS transaction ID.
 * Request correlation lifetime is independent of DATA payload/slot lifetime:
 * a SACK-delivered item may be retired while unanswered DNS IDs remain live
 * until their own answer or expiry.
 */
static size_t sd_xq_pipeline_request_count(const sd_xq_tunnel *t) {
    size_t count = 0u;
    size_t i;
    if (t == NULL || t->requests == NULL)
        return 0u;
    for (i = 0u; i < t->request_capacity; ++i) {
        if (t->requests[i].active)
            ++count;
    }
    return count;
}

static size_t sd_xq_pipeline_request_high_water(const sd_xq_tunnel *t) {
    if (t == NULL)
        return 0u;
    if (t->upload_window.window > SIZE_MAX - t->maxout_bytes)
        return SIZE_MAX;
    return t->maxout_bytes + t->upload_window.window;
}

static int sd_xq_pipeline_can_transmit(const sd_xq_tunnel *t) {
    return t != NULL &&
           sd_xq_pipeline_request_count(t) <
               sd_xq_pipeline_request_high_water(t);
}

/*
 * Native sendLocked(false) is the credit-limited lower-watermark pass that
 * may append SACK while still carrying DATA.
 */
static void sd_xq_pipeline_fill_sack(
    sd_xq_tunnel *t, sd_xq_packet *packet,
    uint8_t bitmap[SD_XQ_RUNTIME_SACK_BYTES]) {
    if (t != NULL &&
        sd_xq_pipeline_request_count(t) < t->maxout_bytes)
        sd_xq_fill_sack(t, packet, bitmap);
}

static int sd_xq_process_answer(sd_xq_tunnel *t,
                                const uint8_t *wire, size_t wire_len,
                                uint64_t sent_at_ns, int has_data,
                                uint16_t data_sequence, uint16_t dns_id,
                                size_t path_index) {
    uint8_t decoded[SD_XQ_RUNTIME_PACKET_MAX];
    size_t decoded_len = 0u;
    sd_xq_packet response;
    uint64_t now_ns = sd_xq_now_ns();
    uint64_t sample_ns;
    uint64_t cumulatively_acked_before;
    uint64_t selectively_acked_before;
    uint64_t loss_candidates_before;
    unsigned int rcode;

    if (wire == NULL || wire_len < 12u) {
        if (t != NULL && t->diagnostic_trace) {
            fprintf(stderr,
                    "XQTRACE RX_SHORT mono_ns=%llu path=%zu dns_len=%zu\n",
                    (unsigned long long)now_ns, path_index, wire_len);
        }
        return 0;
    }

    rcode = (unsigned int)(wire[3] & 0x0fu);
    if (t->diagnostic_trace) {
        char peer[160];
        sd_xq_peer_text(t->paths[path_index].fd, peer, sizeof(peer));
        fprintf(stderr,
                "XQTRACE RX_DNS mono_ns=%llu path=%zu peer=%s dns_id=%u dns_len=%zu dns_flags=0x%04x rcode=%u qd=%u an=%u ns=%u ar=%u request_has_data=%d request_seq=%u\n",
                (unsigned long long)now_ns, path_index, peer,
                (unsigned int)dns_id, wire_len,
                (unsigned int)(((unsigned int)wire[2] << 8) | wire[3]),
                rcode,
                (unsigned int)(((unsigned int)wire[4] << 8) | wire[5]),
                (unsigned int)(((unsigned int)wire[6] << 8) | wire[7]),
                (unsigned int)(((unsigned int)wire[8] << 8) | wire[9]),
                (unsigned int)(((unsigned int)wire[10] << 8) | wire[11]),
                has_data, (unsigned int)data_sequence);
    }
    if (rcode != 0u) {
        if (rcode < 16u)
            ++t->diag_dns_rcode[rcode];

        /* Native unsupported detection counts pre-gate DNS NXDOMAIN answers. */
        if (!t->gate_open && rcode == 3u) {
            if (t->nxdomain_count < 3u)
                ++t->nxdomain_count;
            if (t->nxdomain_count >= 3u) {
                sd_xq_set_error(t,
                    "Engine B XQ tunnel unsupported after three NXDOMAIN answers");
                atomic_store(&t->stopped, 1);
                return -2;
            }
        }
        return 0;
    }

    /* TC responses are not decoded as XQ payload; retain the request for retry. */
    if ((wire[2] & 0x02u) != 0u) {
        ++t->diag_dns_truncated;
        return 0;
    }

    if (sd_xq_dns_response_decode(
            wire, wire_len, t->expected_suffix_wire,
            t->expected_suffix_wire_len, t->qtype,
            decoded, sizeof(decoded), &decoded_len) != 0) {
        ++t->diag_dns_decode_reject;
        return 0;
    }
    if (decoded_len == 0u) {
        ++t->diag_empty_carrier;
        return 0;
    }
    if (sd_xq_packet_parse(decoded, decoded_len, &response) != 0) {
        ++t->diag_invalid_xq_packet;
        return 0;
    }
    if (t->diagnostic_trace) {
        char peer[160];
        sd_xq_peer_text(t->paths[path_index].fd, peer, sizeof(peer));
        fprintf(stderr,
                "XQTRACE RX_XQ mono_ns=%llu path=%zu peer=%s dns_id=%u request_has_data=%d request_seq=%u flags=0x%02x counter=%u ack=%u response_seq=%u response_data_len=%zu\n",
                (unsigned long long)now_ns, path_index, peer,
                (unsigned int)dns_id, has_data,
                (unsigned int)data_sequence,
                (unsigned int)response.flags,
                (unsigned int)response.counter,
                (unsigned int)response.cumulative_ack,
                (unsigned int)response.data_sequence,
                response.data_len);
    }
    if ((response.flags & SD_XQ_FLAG_REJECT) != 0u) {
        ++t->diag_xq_reject;
        {
            char peer[160];
            sd_xq_peer_text(t->paths[path_index].fd, peer, sizeof(peer));
            fprintf(stderr,
                    "Engine B XQ RX REJECT: dns_id=%u path=%zu peer=%s request_has_data=%d request_seq=%u qtype=%u flags=0x%02x counter=%u ack=%u data=%u data_len=%zu\n",
                    (unsigned int)dns_id, path_index, peer, has_data,
                    (unsigned int)data_sequence, (unsigned int)t->qtype,
                    (unsigned int)response.flags,
                    (unsigned int)response.counter,
                    (unsigned int)response.cumulative_ack,
                    (unsigned int)response.data_sequence, response.data_len);
        }
        sd_xq_set_error(t, "Engine B returned XQ REJECT");
        atomic_store(&t->stopped, 1);
        return -2;
    }

    sample_ns = now_ns >= sent_at_ns ? now_ns - sent_at_ns : 0u;
    if (!t->dns_rtt_initialized) {
        t->dns_srtt_ns = sample_ns != 0u ? sample_ns : UINT64_C(1000000);
        t->dns_rtt_initialized = 1;
    } else {
        t->dns_srtt_ns = (t->dns_srtt_ns * 7u + sample_ns) / 8u;
    }

    if (has_data &&
        (int16_t)(response.cumulative_ack -
                  (uint16_t)(data_sequence + 1u)) >= 0) {
        (void)sd_xq_sender_rtt_sample_for_ack(&t->sender, data_sequence,
                                              now_ns);
    }

    cumulatively_acked_before = t->sender.cumulatively_acked;
    selectively_acked_before = t->sender.selectively_acked;
    loss_candidates_before = t->sender.loss_candidates;
    if (sd_xq_sender_on_ack(&t->sender, response.cumulative_ack,
                            response.sack_base, response.sack_bitmap,
                            response.sack_len) != 0) {
        sd_xq_set_error(t, "invalid XQ ACK/SACK state from DNS response");
        return -1;
    }
    if (t->sender.cumulatively_acked != cumulatively_acked_before ||
        t->sender.selectively_acked != selectively_acked_before ||
        t->sender.loss_candidates != loss_candidates_before)
        t->sender_pump_wakeup = 1;

    if ((response.flags & SD_XQ_FLAG_DATA) != 0u) {
        sd_xq_rx_result rx_result =
            sd_xq_receiver_on_chunk(&t->receiver, response.data_sequence,
                                    response.data, response.data_len);
        if (rx_result == SD_XQ_RX_DROPPED_BUFFER_LIMIT ||
            rx_result == SD_XQ_RX_DROPPED_OUT_OF_WINDOW) {
            sd_xq_set_error(t, "Engine B DATA exceeded the XQ receive window");
            return -1;
        }
        if (t->rx_cond_ready)
            pthread_cond_broadcast(&t->rx_cond);
        sd_xq_tunnel_add_pending_send_work(t, 1u);
    }

    /*
     * newXqTunnel calls xq.NewEndpoint with its state/counter option enabled.
     * Native Endpoint.HandlePacket updates this stored bit for every accepted
     * packet, after ACK/DATA handling; it does not use the received COUNTER
     * value for deduplication or replay rejection.
     */
    atomic_store(&t->peer_state,
                 (response.flags & SD_XQ_FLAG_STATE) != 0u ? 1 : 0);
    if ((response.flags & SD_XQ_FLAG_STATE) != 0u)
        sd_xq_tunnel_add_pending_send_work(t, 1u);

    if (!t->gate_open) {
        t->sender_pump_wakeup = 1;
        if (t->diagnostic_trace) {
            fprintf(stderr,
                    "XQTRACE GATE_OPEN mono_ns=%llu dns_id=%u request_has_data=%d request_seq=%u\n",
                    (unsigned long long)now_ns, (unsigned int)dns_id,
                    has_data, (unsigned int)data_sequence);
        }
    }
    t->gate_open = 1;
    t->last_answer_at_ns = now_ns;
    if (t->dns_srtt_ns != 0u)
        (void)sd_xq_upload_window_reply(&t->upload_window, now_ns,
                                        t->dns_srtt_ns);
    return 1;
}

static int sd_xq_build_control_packet(sd_xq_tunnel *t,
                                      uint8_t *wire, size_t capacity,
                                      size_t *wire_len) {
    sd_xq_packet packet;
    uint8_t sack[SD_XQ_RUNTIME_SACK_BYTES];

    memset(&packet, 0, sizeof(packet));
    packet.flags = SD_XQ_FLAG_COUNTER;
    packet.counter = (uint16_t)(t->packet_counter + 1u);
    t->packet_counter = packet.counter;
    packet.cumulative_ack = t->receiver.next_expected;
    sd_xq_pipeline_fill_sack(t, &packet, sack);
    return sd_xq_packet_build(&packet, wire, capacity, wire_len);
}

/*
 * Windowed Engine B DATA pump.
 *
 * A stream write may own several XQ sender slots at once. Every initial send,
 * retransmission, and tail probe owns a DNS-ID correlation in a global map;
 * multiple unanswered requests may reference one sequence. ACK/SACK and resolver
 * reply processing remain serialized under io_lock.
 * are therefore serialized without blocking after every individual segment.
 */

static int sd_xq_pipeline_dns_id_in_use(
    const sd_xq_tunnel *t, uint16_t dns_id) {
    size_t i;
    if (t == NULL || t->requests == NULL)
        return 0;
    for (i = 0u; i < t->request_capacity; ++i) {
        const sd_xq_runtime_request *request = &t->requests[i];
        if (request->active && request->dns_id == dns_id)
            return 1;
    }
    return 0;
}

static sd_xq_runtime_request *sd_xq_pipeline_find_free_request(
    sd_xq_tunnel *t) {
    size_t i;
    if (t == NULL || t->requests == NULL)
        return NULL;
    for (i = 0u; i < t->request_capacity; ++i) {
        if (!t->requests[i].active)
            return &t->requests[i];
    }
    return NULL;
}

static void sd_xq_pipeline_request_release(
    sd_xq_runtime_request *request) {
    if (request == NULL)
        return;
    free(request->query);
    memset(request, 0, sizeof(*request));
}

static int sd_xq_pipeline_allocate_dns_id(
    sd_xq_tunnel *t, uint16_t *dns_id) {
    unsigned int attempt;
    if (t == NULL || dns_id == NULL)
        return -1;
    for (attempt = 0u; attempt <= UINT16_MAX; ++attempt) {
        uint16_t candidate = (uint16_t)(t->dns_id + 1u);
        t->dns_id = candidate;
        if (!sd_xq_pipeline_dns_id_in_use(t, candidate)) {
            *dns_id = candidate;
            return 0;
        }
    }
    sd_xq_set_error(t, "all DNS transaction IDs are currently in use");
    return -1;
}

static sd_xq_runtime_tx *sd_xq_pipeline_find_sequence(
    sd_xq_runtime_tx *items, size_t item_count, uint16_t sequence) {
    size_t i;
    for (i = 0u; i < item_count; ++i) {
        if (items[i].active && items[i].sequence == sequence)
            return &items[i];
    }
    return NULL;
}

static sd_xq_runtime_tx *sd_xq_pipeline_find_free(
    sd_xq_runtime_tx *items, size_t item_count) {
    size_t i;
    for (i = 0u; i < item_count; ++i) {
        if (!items[i].active)
            return &items[i];
    }
    return NULL;
}

static int sd_xq_pipeline_is_delivered(
    const sd_xq_tunnel *t, const sd_xq_runtime_tx *item) {
    size_t slot_index;
    const sd_xq_tx_slot *slot;
    if (t == NULL || item == NULL || !item->active)
        return 0;
    if ((int16_t)(t->sender.base -
                  (uint16_t)(item->sequence + 1u)) >= 0)
        return 1;
    slot_index = (size_t)item->sequence & t->sender.window_mask;
    slot = &t->sender.slots[slot_index];
    return slot->occupied && slot->sequence == item->sequence &&
           (slot->flags & SD_XQ_TX_FLAG_SACKED) != 0u;
}

static size_t sd_xq_pipeline_refresh(
    sd_xq_tunnel *t, uint64_t now_ns, size_t *active_requests) {
    size_t i;
    size_t active_items = 0u;
    if (t == NULL)
        return 0u;

    /* Expire DNS correlations independently of DATA slot retirement. */
    for (i = 0u; i < t->request_capacity; ++i) {
        sd_xq_runtime_request *request = &t->requests[i];
        if (request->active && now_ns >= request->deadline_ns) {
#ifdef SD_XQ_TESTING
            ++t->test_expired_dns_requests;
#endif
            if (t->diagnostic_trace) {
                uint64_t age_ns = now_ns >= request->sent_at_ns
                                      ? now_ns - request->sent_at_ns : 0u;
                fprintf(stderr,
                        "XQTRACE DNS_EXPIRE mono_ns=%llu dns_id=%u has_data=%d seq=%u age_ms=%llu\n",
                        (unsigned long long)now_ns,
                        (unsigned int)request->dns_id, request->has_data,
                        (unsigned int)request->sequence,
                        (unsigned long long)(age_ns / UINT64_C(1000000)));
            }
            sd_xq_tunnel_add_pending_send_work(t, 1u);
            sd_xq_pipeline_request_release(request);
        }
    }

    for (i = 0u; i < t->tx_item_capacity; ++i) {
        sd_xq_runtime_tx *item = &t->tx_items[i];
        if (!item->active)
            continue;
        if (sd_xq_pipeline_is_delivered(t, item)) {
            item->active = 0;
            free(item->payload);
            item->payload = NULL;
            item->payload_len = 0u;
            /* Keep unanswered DNS-ID correlations in their independent map. */
            if (t->work_cond_ready)
                pthread_cond_broadcast(&t->work_cond);
            continue;
        }
        ++active_items;
    }

    if (active_requests != NULL)
        *active_requests = sd_xq_pipeline_request_count(t);
    return active_items;
}

static int sd_xq_pipeline_send_data(
    sd_xq_tunnel *t, sd_xq_runtime_tx *item,
    int retransmission, int tail_probe, int include_sack) {
    sd_xq_packet packet;
    uint8_t sack[SD_XQ_RUNTIME_SACK_BYTES];
    uint8_t xq_wire[SD_XQ_RUNTIME_PACKET_MAX];
    uint8_t query[SD_XQ_RUNTIME_QUERY_MAX];
    char carrier[SD_XQ_RUNTIME_CARRIER_MAX];
    size_t xq_wire_len = 0u;
    size_t query_len = 0u;
    size_t carrier_len = 0u;
    uint16_t dns_id;
    uint64_t now_ns;
    sd_xq_path_plan plan;
    size_t active_indices[SD_XQ_RUNTIME_MAX_PATHS];
    size_t active_count = 0u;
    size_t send_order[SD_XQ_RUNTIME_MAX_PATHS];
    size_t send_count = 0u;
    size_t next_send = 0u;
    sd_xq_runtime_request request;
    sd_xq_runtime_request *request_slot;
    size_t i;

    if (t == NULL || item == NULL || !item->active ||
        item->payload == NULL || item->payload_len == 0u)
        return -1;
    request_slot = sd_xq_pipeline_find_free_request(t);
    if (request_slot == NULL)
        return 1;

    now_ns = sd_xq_now_ns();
    memset(&packet, 0, sizeof(packet));
    packet.flags = SD_XQ_FLAG_COUNTER | SD_XQ_FLAG_DATA;
    packet.counter = (uint16_t)(t->packet_counter + 1u);
    packet.cumulative_ack = t->receiver.next_expected;
    packet.data_sequence = item->sequence;
    packet.data = item->payload;
    packet.data_len = item->payload_len;
    /*
     * Native Endpoint.Build(true) emits DATA without a SACK page.
     * Endpoint.Build(false) may emit the same DATA together with SACK.
     */
    if (include_sack)
        sd_xq_pipeline_fill_sack(t, &packet, sack);

    if (sd_xq_packet_build(&packet, xq_wire, sizeof(xq_wire),
                           &xq_wire_len) != 0 ||
        sd_xq_pipeline_allocate_dns_id(t, &dns_id) != 0 ||
        sd_xq_carrier_encode(t->client_id, dns_id, xq_wire, xq_wire_len,
                             carrier, sizeof(carrier), &carrier_len) != 0 ||
        sd_xq_dns_query_build(dns_id, t->qtype, carrier, carrier_len,
                              t->domain_wire, t->domain_wire_len,
                              query, sizeof(query), &query_len) != 0 ||
        query_len < 27u || query_len - 27u > t->max_qname_wire) {
        sd_xq_set_error(t, "could not construct windowed Engine B DATA query");
        return -1;
    }

    if (tail_probe) {
        if (!retransmission ||
            sd_xq_sender_note_tail_probe_sent(
                &t->sender, item->sequence, now_ns) != 0) {
            sd_xq_set_error(t, "XQ sender rejected native tail probe");
            return -1;
        }
    } else if (retransmission) {
        if (sd_xq_sender_mark_retransmitted_at(
                &t->sender, item->sequence, now_ns) != 0) {
            sd_xq_set_error(t, "XQ sender rejected scheduled retransmission");
            return -1;
        }
    } else if (sd_xq_sender_mark_sent_at(
                   &t->sender, item->sequence, item->payload_len,
                   now_ns) != 0) {
        sd_xq_set_error(t, "XQ sender rejected new pipelined DATA sequence");
        return -1;
    }
    t->packet_counter = packet.counter;

    {
        sd_xq_path_state states[SD_XQ_RUNTIME_MAX_PATHS];
        for (i = 0u; i < t->path_count; ++i)
            states[i] = t->paths[i].state;
        ++t->write_count;
        if (sd_xq_paths_plan(states, t->path_count, t->write_count,
                             now_ns, active_indices,
                             SD_XQ_RUNTIME_MAX_PATHS, &active_count,
                             &plan) != 0) {
            sd_xq_set_error(t, "could not build pipelined XQ resolver plan");
            return -1;
        }
        for (i = 0u; i < t->path_count; ++i)
            t->paths[i].state = states[i];
    }

    if (plan.mode == SD_XQ_PATH_SEND_FANOUT) {
        for (i = 0u; i < t->path_count; ++i)
            send_order[send_count++] = i;
    } else {
        for (i = 0u; i < active_count; ++i) {
            size_t index = 0u;
            if (sd_xq_paths_attempt_index(active_indices, active_count,
                                          plan.start_offset, i, &index) == 0)
                send_order[send_count++] = index;
        }
        if (send_count == 0u) {
            for (i = 0u; i < t->path_count; ++i)
                send_order[send_count++] = i;
        }
    }

    memset(&request, 0, sizeof(request));
    for (i = 0u; i < send_count; ++i)
        request.send_order[i] = (uint8_t)send_order[i];
    request.send_count = (uint8_t)send_count;

    if (plan.mode == SD_XQ_PATH_SEND_FANOUT) {
        for (i = 0u; i < send_count; ++i) {
            size_t path_index = send_order[i];
            ssize_t sent = send(t->paths[path_index].fd,
                                query, query_len, 0);
            if (sent == (ssize_t)query_len)
                request.sent_mask[path_index] = 1u;
        }
        next_send = send_count;
    } else {
        /* writeOne: one successful initial send, then paced fallback paths. */
        for (i = 0u; i < send_count; ++i) {
            size_t path_index = send_order[i];
            ssize_t sent = send(t->paths[path_index].fd,
                                query, query_len, 0);
            if (sent == (ssize_t)query_len) {
                request.sent_mask[path_index] = 1u;
                next_send = i + 1u;
                break;
            }
        }
    }

    for (i = 0u; i < t->path_count; ++i) {
        if (request.sent_mask[i] != 0u)
            break;
    }
    if (i == t->path_count) {
        sd_xq_set_error(t, "all resolver paths failed to send pipelined DATA");
        return -1;
    }

    if (t->diagnostic_trace) {
        size_t path_index;
        char payload_prefix[17];
        size_t prefix_len = item->payload_len < 8u ? item->payload_len : 8u;
        size_t byte_index;
        memset(payload_prefix, 0, sizeof(payload_prefix));
        for (byte_index = 0u; byte_index < prefix_len; ++byte_index) {
            (void)snprintf(payload_prefix + byte_index * 2u,
                           sizeof(payload_prefix) - byte_index * 2u,
                           "%02x", (unsigned int)item->payload[byte_index]);
        }
        for (path_index = 0u; path_index < t->path_count; ++path_index) {
            if (request.sent_mask[path_index] != 0u) {
                char peer[160];
                sd_xq_peer_text(t->paths[path_index].fd, peer, sizeof(peer));
                fprintf(stderr,
                        "XQTRACE TX_DATA mono_ns=%llu dns_id=%u path=%zu peer=%s qtype=%u flags=0x%02x counter=%u ack=%u seq=%u payload_len=%zu payload_prefix=%s retransmission=%d tail_probe=%d\n",
                        (unsigned long long)now_ns, (unsigned int)dns_id,
                        path_index, peer, (unsigned int)t->qtype,
                        (unsigned int)packet.flags,
                        (unsigned int)packet.counter,
                        (unsigned int)packet.cumulative_ack,
                        (unsigned int)packet.data_sequence,
                        item->payload_len, payload_prefix,
                        retransmission, tail_probe);
            }
        }
    }

    request.dns_id = dns_id;
    request.sequence = item->sequence;
    request.has_data = 1;
    request.sent_at_ns = now_ns;
    request.deadline_ns = now_ns +
        (uint64_t)t->timeout_ms * UINT64_C(1000000);
    request.fallback_step_ms =
        send_count > 1u ? t->timeout_ms / (unsigned int)send_count
                        : t->timeout_ms;
    if (request.fallback_step_ms < 100u)
        request.fallback_step_ms = 100u;
    request.next_fallback_ns = now_ns +
        (uint64_t)request.fallback_step_ms * UINT64_C(1000000);
    request.next_send = (uint8_t)next_send;
    request.query_len = query_len;
    request.query = (uint8_t *)malloc(query_len);
    if (request.query == NULL) {
        sd_xq_set_error(t, "could not allocate pending Engine B DNS query");
        return -1;
    }
    memcpy(request.query, query, query_len);
    request.active = 1;
    item->last_sent_at_ns = now_ns;
    *request_slot = request;
    return 0;
}

/*
 * Control/SACK-only packets also use the global pending-DNS table. Runtime
 * sockets are read exclusively by the per-path workers; the recvLoop handles
 * their replies just like DATA-bearing DNS transactions.
 */
static int sd_xq_pipeline_send_control(sd_xq_tunnel *t,
                                       unsigned int timeout_ms) {
    uint8_t wire[SD_XQ_RUNTIME_PACKET_MAX];
    uint8_t query[SD_XQ_RUNTIME_QUERY_MAX];
    char carrier[SD_XQ_RUNTIME_CARRIER_MAX];
    size_t wire_len = 0u;
    size_t query_len = 0u;
    size_t carrier_len = 0u;
    uint16_t dns_id;
    uint64_t now_ns;
    sd_xq_path_plan plan;
    size_t active_indices[SD_XQ_RUNTIME_MAX_PATHS];
    size_t active_count = 0u;
    size_t send_order[SD_XQ_RUNTIME_MAX_PATHS];
    size_t send_count = 0u;
    size_t next_send = 0u;
    size_t i;
    sd_xq_runtime_request request;
    sd_xq_runtime_request *request_slot;

    if (t == NULL || atomic_load(&t->stopped))
        return -1;
    request_slot = sd_xq_pipeline_find_free_request(t);
    if (request_slot == NULL)
        return 1;

    now_ns = sd_xq_now_ns();
    if (sd_xq_build_control_packet(t, wire, sizeof(wire), &wire_len) != 0 ||
        sd_xq_pipeline_allocate_dns_id(t, &dns_id) != 0 ||
        sd_xq_carrier_encode(t->client_id, dns_id, wire, wire_len,
                             carrier, sizeof(carrier), &carrier_len) != 0 ||
        sd_xq_dns_query_build(dns_id, t->qtype, carrier, carrier_len,
                              t->domain_wire, t->domain_wire_len,
                              query, sizeof(query), &query_len) != 0 ||
        query_len < 27u || query_len - 27u > t->max_qname_wire) {
        sd_xq_set_error(t, "could not construct Engine B control DNS query");
        return -1;
    }

    {
        sd_xq_path_state states[SD_XQ_RUNTIME_MAX_PATHS];
        for (i = 0u; i < t->path_count; ++i)
            states[i] = t->paths[i].state;
        ++t->write_count;
        if (sd_xq_paths_plan(states, t->path_count, t->write_count,
                             now_ns, active_indices,
                             SD_XQ_RUNTIME_MAX_PATHS, &active_count,
                             &plan) != 0) {
            sd_xq_set_error(t, "could not build Engine B control resolver plan");
            return -1;
        }
        for (i = 0u; i < t->path_count; ++i)
            t->paths[i].state = states[i];
    }

    if (plan.mode == SD_XQ_PATH_SEND_FANOUT) {
        for (i = 0u; i < t->path_count; ++i)
            send_order[send_count++] = i;
    } else {
        for (i = 0u; i < active_count; ++i) {
            size_t index = 0u;
            if (sd_xq_paths_attempt_index(active_indices, active_count,
                                          plan.start_offset, i, &index) == 0)
                send_order[send_count++] = index;
        }
        if (send_count == 0u) {
            for (i = 0u; i < t->path_count; ++i)
                send_order[send_count++] = i;
        }
    }

    memset(&request, 0, sizeof(request));
    for (i = 0u; i < send_count; ++i)
        request.send_order[i] = (uint8_t)send_order[i];
    request.send_count = (uint8_t)send_count;

    if (plan.mode == SD_XQ_PATH_SEND_FANOUT) {
        for (i = 0u; i < send_count; ++i) {
            size_t path_index = send_order[i];
            ssize_t sent = send(t->paths[path_index].fd,
                                query, query_len, 0);
            if (sent == (ssize_t)query_len)
                request.sent_mask[path_index] = 1u;
        }
        next_send = send_count;
    } else {
        for (i = 0u; i < send_count; ++i) {
            size_t path_index = send_order[i];
            ssize_t sent = send(t->paths[path_index].fd,
                                query, query_len, 0);
            if (sent == (ssize_t)query_len) {
                request.sent_mask[path_index] = 1u;
                next_send = i + 1u;
                break;
            }
        }
    }

    for (i = 0u; i < t->path_count; ++i) {
        if (request.sent_mask[i] != 0u)
            break;
    }
    if (i == t->path_count) {
        sd_xq_set_error(t, "all Engine B resolver paths failed to send control DNS query");
        return -1;
    }

    if (t->diagnostic_trace) {
        for (i = 0u; i < t->path_count; ++i) {
            if (request.sent_mask[i] != 0u) {
                char peer[160];
                sd_xq_peer_text(t->paths[i].fd, peer, sizeof(peer));
                fprintf(stderr,
                        "XQTRACE TX_CONTROL mono_ns=%llu dns_id=%u path=%zu peer=%s qtype=%u flags=0x%02x counter=%u ack=%u xq_len=%zu query_len=%zu\n",
                        (unsigned long long)now_ns, (unsigned int)dns_id,
                        i, peer, (unsigned int)t->qtype,
                        (unsigned int)wire[0],
                        (unsigned int)t->packet_counter,
                        (unsigned int)t->receiver.next_expected,
                        wire_len, query_len);
            }
        }
    }

    request.dns_id = dns_id;
    request.has_data = 0;
    request.sent_at_ns = now_ns;
    request.deadline_ns = now_ns +
        (uint64_t)timeout_ms * UINT64_C(1000000);
    request.fallback_step_ms =
        send_count > 1u ? timeout_ms / (unsigned int)send_count : timeout_ms;
    if (request.fallback_step_ms < 100u)
        request.fallback_step_ms = 100u;
    request.next_fallback_ns = now_ns +
        (uint64_t)request.fallback_step_ms * UINT64_C(1000000);
    request.next_send = (uint8_t)next_send;
    request.query_len = query_len;
    request.query = (uint8_t *)malloc(query_len);
    if (request.query == NULL) {
        sd_xq_set_error(t, "could not allocate pending Engine B control DNS query");
        return -1;
    }
    memcpy(request.query, query, query_len);
    request.active = 1;
    *request_slot = request;
    return 0;
}

static void sd_xq_pipeline_send_fallbacks(sd_xq_tunnel *t,
                                          uint64_t now_ns) {
    size_t i;
    if (t == NULL || t->requests == NULL)
        return;
    for (i = 0u; i < t->request_capacity; ++i) {
        sd_xq_runtime_request *request = &t->requests[i];
        if (!request->active || now_ns >= request->deadline_ns)
            continue;
        while (request->next_send < request->send_count &&
               now_ns >= request->next_fallback_ns) {
            size_t path_index = request->send_order[request->next_send++];
            ssize_t sent = send(t->paths[path_index].fd,
                                request->query, request->query_len, 0);
            if (sent == (ssize_t)request->query_len)
                request->sent_mask[path_index] = 1u;
            request->next_fallback_ns +=
                (uint64_t)request->fallback_step_ms * UINT64_C(1000000);
        }
    }
}

static int sd_xq_pipeline_has_oldest_timeout(
    sd_xq_tunnel *t, uint64_t now_ns) {
    size_t index;
    const sd_xq_tx_slot *oldest;
    if (t->sender.outstanding_count == 0u ||
        t->sender.base == t->sender.next_sequence)
        return 0;
    index = (size_t)t->sender.base & t->sender.window_mask;
    oldest = &t->sender.slots[index];
    if (oldest->occupied && now_ns >= oldest->last_sent_at_ns &&
        now_ns - oldest->last_sent_at_ns > UINT64_C(60000000000)) {
        sd_xq_set_error(t, "oldest outstanding XQ DATA exceeded 60 seconds");
        atomic_store(&t->stopped, 1);
        return 1;
    }
    return 0;
}

/* Caller holds io_lock. These are native tunnel-lifecycle guards, not XQ RTOs. */
static int sd_xq_tunnel_tick_locked(sd_xq_tunnel *t, uint64_t now_ns) {
    if (t == NULL || atomic_load(&t->stopped))
        return 1;
    if (!t->gate_open && t->opened_at_ns != 0u &&
        now_ns >= t->opened_at_ns &&
        now_ns - t->opened_at_ns >= UINT64_C(125000000000)) {
        sd_xq_set_error(t, "Engine B XQ gate did not open within 125 seconds");
        atomic_store(&t->stopped, 1);
        return 1;
    }
    return sd_xq_pipeline_has_oldest_timeout(t, now_ns);
}

/*
 * Native timerLoop ticks every 25 ms and owns tunnel lifecycle guards. DNS
 * datagrams are delivered by the independent recvLoop and sender pump.
 */
static void *sd_xq_tunnel_timer_main(void *context) {
    sd_xq_tunnel *t = (sd_xq_tunnel *)context;
    while (t != NULL && !atomic_load(&t->timer_stop) &&
           !atomic_load(&t->stopped)) {
        sd_xq_sleep_ns(UINT64_C(25000000));
        if (atomic_load(&t->timer_stop) || atomic_load(&t->stopped))
            break;
        pthread_mutex_lock(&t->io_lock);
        if (sd_xq_tunnel_tick_locked(t, sd_xq_now_ns()))
            sd_xq_tunnel_shutdown_locked(t);
        pthread_mutex_unlock(&t->io_lock);
    }
    return NULL;
}

static uint64_t sd_xq_pipeline_wait_ns(const sd_xq_tunnel *t,
                                       uint64_t now_ns) {
    const uint64_t poll_cap_ns = UINT64_C(25000000);
    uint64_t next_ns = now_ns + poll_cap_ns;
    size_t i;
    if (t == NULL || t->requests == NULL)
        return poll_cap_ns;
    for (i = 0u; i < t->request_capacity; ++i) {
        const sd_xq_runtime_request *request = &t->requests[i];
        if (!request->active)
            continue;
        if (request->deadline_ns < next_ns)
            next_ns = request->deadline_ns;
        if (request->next_send < request->send_count &&
            request->next_fallback_ns < next_ns)
            next_ns = request->next_fallback_ns;
    }
    return next_ns > now_ns ? next_ns - now_ns : 0u;
}

/*
 * Process one queued DNS datagram under io_lock. The receive dispatcher owns
 * DNS correlation; the sender pump observes the resulting state/wakeup.
 */
static int sd_xq_pipeline_handle_rx_locked(
    sd_xq_tunnel *t, const sd_xq_udp_rx_event *event) {
    size_t path_index;
    sd_xq_udp_path *path;

    if (t == NULL || event == NULL)
        return -1;
    path_index = event->path_index;
    if (path_index >= t->path_count)
        return 0;
    path = &t->paths[path_index];

    if (event->error_number != 0) {
        sd_xq_path_note_read_error(path, event->error_number,
                                   event->received_at_ns);
        if (t->work_cond_ready)
            pthread_cond_signal(&t->work_cond);
        return 0;
    }

    sd_xq_path_note_read_success(path, event->received_at_ns);
    if (event->length >= 12u) {
        uint16_t response_id = (uint16_t)(
            ((uint16_t)event->data[0] << 8) | (uint16_t)event->data[1]);
        size_t k;
        int matched = 0;
        for (k = 0u; k < t->request_capacity; ++k) {
            sd_xq_runtime_request *request = &t->requests[k];
            int result;
            if (!request->active || request->dns_id != response_id ||
                request->sent_mask[path_index] == 0u)
                continue;
            matched = 1;
            result = sd_xq_process_answer(
                t, event->data, event->length,
                request->sent_at_ns, request->has_data, request->sequence,
                response_id, path_index);
            if (result < 0)
                return result;
            if (result == 1) {
                sd_xq_pipeline_request_release(request);
                if (t->rx_cond_ready)
                    pthread_cond_broadcast(&t->rx_cond);
                if (t->work_cond_ready)
                    pthread_cond_signal(&t->work_cond);
            }
            break;
        }
        if (!matched && t->diagnostic_trace) {
            char peer[160];
            sd_xq_peer_text(path->fd, peer, sizeof(peer));
            fprintf(stderr,
                    "XQTRACE RX_UNMATCHED mono_ns=%llu path=%zu peer=%s dns_id=%u dns_len=%zu dns_flags=0x%04x\n",
                    (unsigned long long)event->received_at_ns,
                    path_index, peer, (unsigned int)response_id,
                    event->length,
                    (unsigned int)(((unsigned int)event->data[2] << 8) |
                                   event->data[3]));
        }
    } else if (t->diagnostic_trace) {
        char peer[160];
        sd_xq_peer_text(path->fd, peer, sizeof(peer));
        fprintf(stderr,
                "XQTRACE RX_SHORT mono_ns=%llu path=%zu peer=%s dns_len=%zu\n",
                (unsigned long long)event->received_at_ns,
                path_index, peer, event->length);
    }
    return 0;
}

/*
 * Native xqTunnel.recvLoop is independent of pumpLocked. Socket workers
 * enqueue raw events; this dispatcher resolves DNS IDs and updates protocol
 * state under io_lock, then wakes the sender scheduler.
 */
static void *sd_xq_tunnel_recv_main(void *context) {
    sd_xq_tunnel *t = (sd_xq_tunnel *)context;

    while (t != NULL) {
        sd_xq_udp_rx_event *events;
        sd_xq_udp_rx_event *event;

        pthread_mutex_lock(&t->udp_rx_lock);
#ifdef SD_XQ_TESTING
        while ((t->test_rx_paused || t->udp_rx_head == NULL) &&
               !atomic_load(&t->stopped))
            pthread_cond_wait(&t->udp_rx_cond, &t->udp_rx_lock);
#else
        while (t->udp_rx_head == NULL && !atomic_load(&t->stopped))
            pthread_cond_wait(&t->udp_rx_cond, &t->udp_rx_lock);
#endif
        events = t->udp_rx_head;
        t->udp_rx_head = NULL;
        t->udp_rx_tail = NULL;
        /* Keep detached/in-flight event bytes charged until each is released. */
        pthread_mutex_unlock(&t->udp_rx_lock);

        if (events == NULL && atomic_load(&t->stopped))
            break;

        for (event = events; event != NULL;) {
            sd_xq_udp_rx_event *next = event->next;
            int result = 0;

            pthread_mutex_lock(&t->io_lock);
            if (!atomic_load(&t->stopped)) {
                result = sd_xq_pipeline_handle_rx_locked(t, event);
                if (result < 0) {
                    if (t->last_error[0] == '\0')
                        sd_xq_set_error(t, "Engine B DNS receive dispatcher failed");
                    sd_xq_tunnel_shutdown_locked(t);
                }
            }
            pthread_mutex_unlock(&t->io_lock);
            sd_xq_udp_rx_account_release(t, event);
            free(event);
            event = next;

            if (result < 0 || atomic_load(&t->stopped)) {
                while (event != NULL) {
                    sd_xq_udp_rx_event *discard = event;
                    event = event->next;
                    sd_xq_udp_rx_account_release(t, discard);
                    free(discard);
                }
                break;
            }
        }
        if (atomic_load(&t->stopped))
            break;
    }
    return NULL;
}

/* Wait for sender work without consuming the independent DNS receive queue. */
static int sd_xq_tunnel_wait_locked(sd_xq_tunnel *t, uint64_t wait_ns) {
    struct timespec deadline;
    uint64_t deadline_ns;
    int result;

    if (t == NULL || wait_ns == 0u)
        return 0;
    if (clock_gettime(CLOCK_REALTIME, &deadline) != 0)
        return -1;
    deadline_ns = (uint64_t)deadline.tv_sec * UINT64_C(1000000000) +
                  (uint64_t)deadline.tv_nsec;
    if (UINT64_MAX - deadline_ns < wait_ns)
        deadline_ns = UINT64_MAX;
    else
        deadline_ns += wait_ns;
    deadline.tv_sec = (time_t)(deadline_ns / UINT64_C(1000000000));
    deadline.tv_nsec = (long)(deadline_ns % UINT64_C(1000000000));
    result = pthread_cond_timedwait(&t->work_cond, &t->io_lock, &deadline);
    return result == 0 || result == ETIMEDOUT || result == EINTR ? 0 : -1;
}

static int sd_xq_pipeline_fill_outbound(sd_xq_tunnel *t,
                                         int include_sack,
                                         uint64_t *send_budget,
                                         uint64_t *work_credits,
                                         int *baseline_send_available) {
    if (t == NULL || send_budget == NULL || work_credits == NULL ||
        baseline_send_available == NULL)
        return -1;

    while (*send_budget != 0u && t->outbound_head != NULL &&
           (!t->diagnostic_single_flight ||
            t->sender.outstanding_count == 0u) &&
           t->sender.outstanding_count < t->sender.window_size &&
           (!include_sack ||
            sd_xq_pipeline_request_count(t) < t->maxout_bytes) &&
           sd_xq_pipeline_can_transmit(t)) {
        sd_xq_runtime_chunk *chunk = t->outbound_head;
        size_t remaining = chunk->length - chunk->offset;
        /*
         * MAXOUT limits concurrent DNS transactions; the actual XQ sender
         * sequence-slot window remains the independent in-flight bound.
         */
        size_t allowed = sd_xq_sender_send_limit(
            &t->sender, t->outbound_queued_bytes, t->max_payload, SIZE_MAX);
        size_t chunk_len;
        sd_xq_runtime_tx *item;
        int send_result;

        if (allowed == 0u)
            break;
        chunk_len = remaining < allowed ? remaining : allowed;
        if (chunk_len > t->max_payload)
            chunk_len = t->max_payload;
        if (chunk_len == 0u)
            break;

        item = sd_xq_pipeline_find_free(t->tx_items, t->tx_item_capacity);
        if (item == NULL)
            break;
        memset(item, 0, sizeof(*item));
        item->payload = (uint8_t *)malloc(chunk_len);
        if (item->payload == NULL) {
            sd_xq_set_error(t, "could not allocate queued Engine B DATA payload");
            return -1;
        }
        memcpy(item->payload, chunk->data + chunk->offset, chunk_len);
        item->active = 1;
        item->sequence = t->sender.next_sequence;
        item->payload_len = chunk_len;

        send_result = sd_xq_pipeline_send_data(
            t, item, 0, 0, include_sack);
        if (send_result != 0) {
            free(item->payload);
            memset(item, 0, sizeof(*item));
            if (send_result > 0)
                sd_xq_set_error(t, "fresh XQ DATA slot has no free DNS correlation record");
            return -1;
        }

        --*send_budget;
        sd_xq_tunnel_note_pump_send(work_credits,
                                    baseline_send_available);
        chunk->offset += chunk_len;
        t->outbound_queued_bytes -= chunk_len;
        if (chunk->offset == chunk->length) {
            t->outbound_head = chunk->next;
            if (t->outbound_head == NULL)
                t->outbound_tail = NULL;
            free(chunk);
        }

        /*
         * The independent recvLoop drains DNS answers and releases correlation
         * slots after this serialized sender-pump critical section completes.
         */
    }
    return 0;
}

static void sd_xq_tunnel_complete_write_locked(sd_xq_tunnel *tunnel,
                                                uint64_t request_id) {
    if (tunnel == NULL ||
        request_id <= tunnel->outbound_write_completed_id)
        return;

    tunnel->outbound_write_completed_id = request_id;
    if (tunnel->work_cond_ready)
        pthread_cond_broadcast(&tunnel->work_cond);
}

static void *sd_xq_tunnel_pump_main(void *context) {
    sd_xq_tunnel *t = (sd_xq_tunnel *)context;

    while (t != NULL && !atomic_load(&t->stopped)) {
        size_t active_requests = 0u;
        size_t active_items;
        size_t i;
        uint64_t now_ns;
        uint64_t write_request_target = 0u;
        uint16_t sequence;
        int result;
        int failed = 0;
        int request_capacity_blocked = 0;
        int run_sender = 0;
        uint64_t work_credits = 0u;
        uint64_t first_pass_budget = 0u;
        int baseline_send_available = 1;

        pthread_mutex_lock(&t->io_lock);
        if (atomic_load(&t->stopped)) {
            pthread_mutex_unlock(&t->io_lock);
            break;
        }

        write_request_target = t->outbound_write_request_id;
        now_ns = sd_xq_now_ns();
        if (sd_xq_tunnel_tick_locked(t, now_ns)) {
            sd_xq_tunnel_shutdown_locked(t);
            pthread_mutex_unlock(&t->io_lock);
            break;
        }

        active_items = sd_xq_pipeline_refresh(t, now_ns, &active_requests);
        sd_xq_pipeline_send_fallbacks(t, now_ns);

        /*
         * Native tick uses 3*DNS-SRTT (500 ms..3 s, 1 s before samples),
         * independently from the 25 ms lifecycle timer and fast DNS polling.
         * A fresh write or an accepted answer wakes this scheduler early.
         */
        run_sender = t->sender_pump_wakeup ||
                     write_request_target > t->outbound_write_completed_id ||
                     t->next_sender_pump_ns == 0u ||
                     now_ns >= t->next_sender_pump_ns;
        if (run_sender) {
            uint64_t interval = sd_xq_tunnel_sender_interval_ns(t);
            t->sender_pump_wakeup = 0;
            t->next_sender_pump_ns =
                now_ns > UINT64_MAX - interval ? UINT64_MAX : now_ns + interval;
            /* Snapshot before packet polling: credits produced by replies
             * received during this pump belong to the next pump invocation. */
            work_credits = t->pending_send_work;
            t->pending_send_work = 0u;
            first_pass_budget = work_credits == UINT64_MAX
                                   ? UINT64_MAX : work_credits + 1u;
            baseline_send_available = 1;
        }

        /*
         * Run #90's official Android PCAP shows CONTROL first, but then
         * DATA seq=0 (Noise length prefix) and seq=1 (48-byte M1) are both
         * transmitted before the CONTROL response arrives. This gate still
         * waits for that response before releasing stream DATA, so it is a
         * known startup-scheduling mismatch under investigation.
         */
        if (run_sender && first_pass_budget != 0u &&
            !t->startup_control_sent && t->outbound_head != NULL &&
            active_requests == 0u && sd_xq_pipeline_can_transmit(t)) {
            int control_result =
                sd_xq_pipeline_send_control(t, t->timeout_ms);
            if (control_result != 0) {
                sd_xq_tunnel_shutdown_locked(t);
                pthread_mutex_unlock(&t->io_lock);
                break;
            }
            t->startup_control_sent = 1;
            --first_pass_budget;
            sd_xq_tunnel_note_pump_send(&work_credits,
                                        &baseline_send_available);
            if (work_credits != 0u)
                sd_xq_tunnel_add_pending_send_work(t, work_credits);
            /*
             * Do not complete the waiting stream write here: its first DATA
             * chunk is still queued. Keeping the request outstanding makes
             * the next pump pass send seq=0 immediately after CONTROL.
             */
            pthread_mutex_unlock(&t->io_lock);
            continue;
        }

        if (run_sender && first_pass_budget != 0u &&
            t->startup_control_sent && sd_xq_pipeline_can_transmit(t)) {
        /* Native nextWithLimit services FIFO SACK-loss candidates first. */
        for (i = 0u; i < t->tx_item_capacity &&
                    first_pass_budget != 0u; ++i) {
            sd_xq_runtime_tx *item;
            result = sd_xq_sender_next_retransmission(
                &t->sender, now_ns, t->max_payload, &sequence);
            if (result < 0) {
                sd_xq_set_error(t, "XQ loss scheduler rejected sender state");
                failed = 1;
                break;
            }
            if (result == 0)
                break;
            item = sd_xq_pipeline_find_sequence(t->tx_items,
                                                t->tx_item_capacity,
                                                sequence);
            if (item == NULL) {
                sd_xq_set_error(t, "XQ loss queue references an unavailable stream segment");
                failed = 1;
                break;
            }
            result = sd_xq_pipeline_send_data(
                t, item, 1, 0, 0);
            if (result < 0) {
                failed = 1;
                break;
            }
            if (result > 0) {
                request_capacity_blocked = 1;
                break;
            }
            --first_pass_budget;
            sd_xq_tunnel_note_pump_send(&work_credits,
                                        &baseline_send_available);
        }

        if (!failed && !request_capacity_blocked &&
            first_pass_budget != 0u && t->outbound_head == NULL) {
            int probe_result = sd_xq_sender_tail_probe_candidate(
                &t->sender, now_ns, t->max_payload, &sequence);
            if (probe_result < 0) {
                sd_xq_set_error(t, "XQ sender rejected native tail-probe state");
                failed = 1;
            } else if (probe_result > 0) {
                sd_xq_runtime_tx *item = sd_xq_pipeline_find_sequence(
                    t->tx_items, t->tx_item_capacity, sequence);
                if (item == NULL) {
                    sd_xq_set_error(t, "native tail probe references an unavailable stream segment");
                    failed = 1;
                } else {
                    result = sd_xq_pipeline_send_data(
                        t, item, 1, 1, 0);
                    if (result < 0)
                        failed = 1;
                    else if (result > 0)
                        request_capacity_blocked = 1;
                    else {
                        --first_pass_budget;
                        sd_xq_tunnel_note_pump_send(
                            &work_credits, &baseline_send_available);
                    }
                }
            }
        }

        if (!failed && !request_capacity_blocked &&
            first_pass_budget != 0u &&
            sd_xq_pipeline_fill_outbound(
                t, 0, &first_pass_budget, &work_credits,
                &baseline_send_available) != 0)
            failed = 1;
        }

        /*
         * Native's second sendLocked(false) pass can still carry DATA; its
         * difference is that Endpoint.Build may append a pending SACK page.
         * Only reach this lower-watermark pass if there is genuinely queued
         * sender DATA left and a sequence slot is available.
         */
        if (!failed && run_sender && t->gate_open &&
            !request_capacity_blocked && work_credits != 0u &&
            t->outbound_head != NULL &&
            t->sender.outstanding_count < t->sender.window_size &&
            sd_xq_pipeline_request_count(t) < t->maxout_bytes) {
            uint64_t second_pass_budget = work_credits;
            /* Native sendLocked(false) has no uncredited baseline send. */
            baseline_send_available = 0;
            if (sd_xq_pipeline_fill_outbound(
                    t, 1, &second_pass_budget, &work_credits,
                    &baseline_send_available) != 0)
                failed = 1;
        }

        /* Recompute the remaining allowance after the optional lower-watermark
         * pass. The baseline is available only if no packet was sent yet. */
        first_pass_budget = work_credits;
        if (baseline_send_available && first_pass_budget != UINT64_MAX)
            ++first_pass_budget;

        if (failed) {
            if (t->last_error[0] == '\0')
                sd_xq_set_error(t, "Engine B XQ background pump stopped");
            sd_xq_tunnel_shutdown_locked(t);
            pthread_mutex_unlock(&t->io_lock);
            break;
        }

        active_items = sd_xq_pipeline_refresh(t, sd_xq_now_ns(),
                                               &active_requests);
        sd_xq_tunnel_complete_write_locked(t, write_request_target);

        if (run_sender && first_pass_budget != 0u && t->gate_open &&
            sd_xq_pipeline_can_transmit(t) && active_requests == 0u &&
            (!t->diagnostic_single_flight ||
             t->sender.outstanding_count == 0u) &&
            (active_items != 0u || t->sender.outstanding_count != 0u)) {
            int control_result = sd_xq_pipeline_send_control(t, t->timeout_ms);
            if (control_result != 0) {
                sd_xq_tunnel_shutdown_locked(t);
                pthread_mutex_unlock(&t->io_lock);
                break;
            }
            /* The control DNS transaction is now pending in the global map.
             * Charge the successful UDP send like every other pump packet. */
            --first_pass_budget;
            sd_xq_tunnel_note_pump_send(&work_credits,
                                        &baseline_send_available);
            if (work_credits != 0u)
                sd_xq_tunnel_add_pending_send_work(t, work_credits);
            sd_xq_tunnel_complete_write_locked(t, write_request_target);
            pthread_mutex_unlock(&t->io_lock);
            continue;
        }

        /*
         * SACK can retire the local DATA correlation before cumulative ACK
         * retires the sender sequence slot. Never sleep while outstanding
         * sequence state remains; the next sender tick must solicit an ACK.
         */
        if (active_items == 0u && t->outbound_head == NULL &&
            t->sender.outstanding_count == 0u && active_requests == 0u) {
            while (!atomic_load(&t->stopped) &&
                   t->outbound_head == NULL &&
                   t->sender.outstanding_count == 0u)
                pthread_cond_wait(&t->work_cond, &t->io_lock);
            pthread_mutex_unlock(&t->io_lock);
            continue;
        }

        now_ns = sd_xq_now_ns();
        {
            uint64_t wait_ns = sd_xq_pipeline_wait_ns(t, now_ns);
            if (sd_xq_tunnel_wait_locked(t, wait_ns) != 0) {
                sd_xq_set_error(t, "could not wait for Engine B sender work");
                sd_xq_tunnel_shutdown_locked(t);
                pthread_mutex_unlock(&t->io_lock);
                break;
            }
        }
        pthread_mutex_unlock(&t->io_lock);
    }

    if (t != NULL && t->io_lock_ready) {
        pthread_mutex_lock(&t->io_lock);
        if (t->rx_cond_ready)
            pthread_cond_broadcast(&t->rx_cond);
        if (t->work_cond_ready)
            pthread_cond_broadcast(&t->work_cond);
        pthread_mutex_unlock(&t->io_lock);
    }
    return NULL;
}

/*
 * The Noise/smux stream writer transfers ownership by copying into the tunnel's
 * outbound FIFO. The persistent sender pump, not this callback, owns DATA
 * segmentation, DNS transaction creation, retransmissions, and UDP sends;
 * per-path workers and the receive dispatcher own the response path.
 */
static ssize_t sd_xq_tunnel_write_bytes(sd_xq_tunnel *t,
                                        const uint8_t *input, size_t length) {
    sd_xq_runtime_chunk *chunk;
    uint64_t request_id;
    int wait_failed = 0;
    int write_completed;

    if (t == NULL || (input == NULL && length != 0u))
        return -1;
    if (length == 0u)
        return 0;
    if (length > (size_t)SSIZE_MAX ||
        length > SIZE_MAX - sizeof(*chunk))
        return -1;

    chunk = (sd_xq_runtime_chunk *)malloc(sizeof(*chunk) + length);
    if (chunk == NULL)
        return -1;
    chunk->next = NULL;
    chunk->length = length;
    chunk->offset = 0u;
    memcpy(chunk->data, input, length);

    pthread_mutex_lock(&t->io_lock);
    if (atomic_load(&t->stopped) || !t->work_cond_ready ||
        length > SIZE_MAX - t->outbound_queued_bytes ||
        t->outbound_write_request_id == UINT64_MAX) {
        pthread_mutex_unlock(&t->io_lock);
        free(chunk);
        return -1;
    }

    request_id = ++t->outbound_write_request_id;
    if (t->outbound_tail != NULL)
        t->outbound_tail->next = chunk;
    else
        t->outbound_head = chunk;
    t->outbound_tail = chunk;
    t->outbound_queued_bytes += length;
    t->sender_pump_wakeup = 1;

    /*
     * Native xqTunnel.Write invokes pumpLocked before returning. Wait for the
     * sender thread to complete one pump pass for this callback so adjacent
     * Noise prefix/body Write calls cannot be coalesced before that pass.
     * Completion is a scheduling boundary, not a wait for the DNS ACK.
     */
    pthread_cond_broadcast(&t->work_cond);
    while (!atomic_load(&t->stopped) &&
           t->outbound_write_completed_id < request_id) {
        int cond_result = pthread_cond_wait(&t->work_cond, &t->io_lock);
        if (cond_result != 0) {
            sd_xq_set_error(t, "could not wait for Engine B XQ write pump");
            sd_xq_tunnel_shutdown_locked(t);
            wait_failed = 1;
            break;
        }
    }

    write_completed = !wait_failed && !atomic_load(&t->stopped) &&
                      t->outbound_write_completed_id >= request_id;
    pthread_mutex_unlock(&t->io_lock);
    return write_completed ? (ssize_t)length : -1;
}

static ssize_t sd_xq_tunnel_read_bytes(sd_xq_tunnel *t,
                                       uint8_t *output, size_t capacity) {
    size_t available;

    if (t == NULL || output == NULL || capacity == 0u)
        return -1;

    pthread_mutex_lock(&t->io_lock);
    for (;;) {
        available = sd_xq_receiver_read(&t->receiver, output, capacity);
        if (available != 0u) {
            pthread_mutex_unlock(&t->io_lock);
            return (ssize_t)available;
        }
        if (atomic_load(&t->stopped)) {
            pthread_mutex_unlock(&t->io_lock);
            return -1;
        }
        if (!t->rx_cond_ready) {
            pthread_mutex_unlock(&t->io_lock);
            return -1;
        }
        pthread_cond_wait(&t->rx_cond, &t->io_lock);
    }
}
static ssize_t sd_xq_io_read(void *ctx, void *buffer, size_t length) {
    return sd_xq_tunnel_read_bytes((sd_xq_tunnel *)ctx,
                                   (uint8_t *)buffer, length);
}

static ssize_t sd_xq_io_write(void *ctx, const void *buffer, size_t length) {
    return sd_xq_tunnel_write_bytes((sd_xq_tunnel *)ctx,
                                    (const uint8_t *)buffer, length);
}

sd_xq_tunnel *sd_xq_tunnel_open(const char *resolvers_csv,
                                const char *domain_suffix,
                                const char *qtype_label,
                                unsigned int paths_per_resolver,
                                unsigned int dns_timeout_ms) {
    sd_xq_tunnel *t;
    sd_xq_record_selection selection;
    size_t suffix_len = 0u;
    size_t i;
    unsigned int sockets_per_resolver;
    unsigned int window_size;

    if (resolvers_csv == NULL || domain_suffix == NULL ||
        qtype_label == NULL || *resolvers_csv == '\0' ||
        *domain_suffix == '\0' || *qtype_label == '\0')
        return NULL;
    if (sd_xq_record_type_parse(qtype_label, strlen(qtype_label),
                                &selection) != 0)
        return NULL;

    t = (sd_xq_tunnel *)calloc(1, sizeof(*t));
    if (t == NULL)
        return NULL;
    atomic_init(&t->stopped, 0);
    atomic_init(&t->timer_stop, 0);
    atomic_init(&t->peer_state, 0);
    for (i = 0u; i < SD_XQ_RUNTIME_MAX_PATHS; ++i)
        t->paths[i].fd = -1;

    if (pthread_mutex_init(&t->io_lock, NULL) != 0) {
        free(t);
        return NULL;
    }
    t->io_lock_ready = 1;
    if (pthread_cond_init(&t->work_cond, NULL) != 0) {
        sd_xq_set_error(t, "could not initialize Engine B pump condition");
        goto fail;
    }
    t->work_cond_ready = 1;
    if (pthread_cond_init(&t->rx_cond, NULL) != 0) {
        sd_xq_set_error(t, "could not initialize Engine B receive condition");
        goto fail;
    }
    t->rx_cond_ready = 1;
    if (pthread_mutex_init(&t->udp_rx_lock, NULL) != 0) {
        sd_xq_set_error(t, "could not initialize Engine B UDP receive queue lock");
        goto fail;
    }
    t->udp_rx_lock_ready = 1;
    if (pthread_cond_init(&t->udp_rx_cond, NULL) != 0) {
        sd_xq_set_error(t, "could not initialize Engine B UDP receive queue condition");
        goto fail;
    }
    t->udp_rx_cond_ready = 1;
    if (pthread_cond_init(&t->udp_rx_space_cond, NULL) != 0) {
        sd_xq_set_error(t, "could not initialize Engine B UDP receive capacity condition");
        goto fail;
    }
    t->udp_rx_space_cond_ready = 1;
    t->qtype = selection.is_auto ? 0u : selection.qtype;
    t->timeout_ms = dns_timeout_ms != 0u ? dns_timeout_ms :
                    SD_XQ_RUNTIME_DEFAULT_TIMEOUT_MS;
    if (t->timeout_ms < 250u || t->timeout_ms > 10000u)
        t->timeout_ms = SD_XQ_RUNTIME_DEFAULT_TIMEOUT_MS;
    t->maxout_bytes = sd_xq_env_unsigned("SC_XQ_MAXOUT", 512u, 1u, 4096u);
    t->diagnostic_single_flight =
        sd_xq_env_unsigned("SC_XQ_SINGLE_FLIGHT", 0u, 0u, 1u) != 0u;
    t->diagnostic_trace =
        sd_xq_env_unsigned("SC_XQ_TRACE", 0u, 0u, 1u) != 0u;
    window_size = sd_xq_env_unsigned("SC_XQ_WINDOW", 2048u, 16u, 8192u);
    sockets_per_resolver = paths_per_resolver != 0u
                           ? paths_per_resolver
                           : sd_xq_env_unsigned("SC_SOCKETS", 8u, 1u, 16u);
    if (sockets_per_resolver == 0u || sockets_per_resolver > 16u)
        sockets_per_resolver = 8u;

    if (sd_xq_parse_domain(domain_suffix, t->domain_wire,
                           sizeof(t->domain_wire), &suffix_len) != 0) {
        sd_xq_set_error(t, "invalid Engine B domain suffix");
        goto fail;
    }
    t->domain_wire_len = suffix_len;
    t->expected_suffix_wire[0] = 1u;
    t->expected_suffix_wire[1] = (uint8_t)'0';
    memcpy(t->expected_suffix_wire + 2u, t->domain_wire, suffix_len);
    t->expected_suffix_wire_len = suffix_len + 2u;

    if (RAND_bytes(t->client_id, sizeof(t->client_id)) != 1 ||
        sd_xq_stamp_device_tag(t->client_id) != 0) {
        sd_xq_set_error(t, "could not create or stamp Engine B ClientID");
        goto fail;
    }
    if (t->diagnostic_trace) {
        const char *device_tag = getenv("SC_DEVICE_TAG");
        fprintf(stderr,
                "XQTRACE SESSION mono_ns=%llu client_id=redacted device_tag_present=%s qtype=%u single_flight=%s maxout=%zu\n",
                (unsigned long long)sd_xq_now_ns(),
                device_tag != NULL && *device_tag != '\0' ? "yes" : "no",
                (unsigned int)t->qtype,
                t->diagnostic_single_flight ? "yes" : "no",
                t->maxout_bytes);
    }
    if (t->diagnostic_single_flight) {
        fprintf(stderr,
                "XQ diagnostic single-flight enabled: next DATA waits for cumulative ACK of current DATA.\n");
    }

    if (sd_xq_sender_init(&t->sender, 0u, window_size) != 0) {
        sd_xq_set_error(t, "could not initialize Engine B XQ sender");
        goto fail;
    }
    t->sender_ready = 1;
    if (sd_xq_receiver_init(&t->receiver, 0u,
                            SD_XQ_RUNTIME_RX_LIMIT) != 0) {
        sd_xq_set_error(t, "could not initialize Engine B XQ receiver");
        goto fail;
    }
    t->receiver_ready = 1;
    if (sd_xq_upload_window_init(&t->upload_window) != 0) {
        sd_xq_set_error(t, "could not initialize XQ upload window");
        goto fail;
    }

    if (sd_xq_parse_resolvers(t, resolvers_csv, sockets_per_resolver) != 0) {
        sd_xq_set_error(t, "could not open persistent UDP path(s) for each resolver");
        goto fail;
    }
    for (i = 0u; i < t->path_count; ++i) {
        t->paths[i].owner = t;
        t->paths[i].index = i;
    }

    if (selection.is_auto && sd_xq_select_auto_qtype(t) != 0)
        goto fail;

    t->max_qname_wire = 255u;
    if (t->qtype == 1u || t->qtype == 28u) {
        t->max_qname_wire = sd_xq_env_unsigned(
            "SC_XQ_ADDR_NAME_MAX", 240u, 64u, 255u);
    }
    t->max_payload = sd_xq_measure_max_payload(t);
    if (t->max_payload == 0u) {
        sd_xq_set_error(t, "QTYPE/domain combination has no usable XQ DATA payload capacity");
        goto fail;
    }

    t->opened_at_ns = sd_xq_now_ns();
    t->last_answer_at_ns = 0u;
    t->packet_counter = 0u;
    if (RAND_bytes((uint8_t *)&t->dns_id, sizeof(t->dns_id)) != 1) {
        sd_xq_set_error(t, "could not randomize initial Engine B DNS transaction ID");
        goto fail;
    }

    t->tx_item_capacity = t->sender.window_size;
    t->tx_items = (sd_xq_runtime_tx *)calloc(
        t->tx_item_capacity, sizeof(*t->tx_items));
    if (t->tx_items == NULL) {
        sd_xq_set_error(t, "could not allocate tunnel-lifetime Engine B sender slots");
        goto fail;
    }
    if (t->maxout_bytes > SIZE_MAX - SD_XQ_UPLOAD_WINDOW_MAX) {
        sd_xq_set_error(t, "Engine B pending-DNS map capacity overflow");
        goto fail;
    }
    t->request_capacity = t->maxout_bytes + SD_XQ_UPLOAD_WINDOW_MAX;
    t->requests = (sd_xq_runtime_request *)calloc(
        t->request_capacity, sizeof(*t->requests));
    if (t->requests == NULL) {
        sd_xq_set_error(t, "could not allocate Engine B pending-DNS correlation map");
        goto fail;
    }

    /*
     * Start the tunnel-level receive dispatcher and then one reader worker
     * per persistent UDP path. The dispatcher and sender pump serialize XQ
     * state through io_lock but run independently.
     */
    if (pthread_create(&t->recv_thread, NULL,
                       sd_xq_tunnel_recv_main, t) != 0) {
        sd_xq_set_error(t, "could not start Engine B DNS receive dispatcher");
        goto fail;
    }
    t->recv_thread_started = 1;

    for (i = 0u; i < t->path_count; ++i) {
        if (pthread_create(&t->paths[i].reader_thread, NULL,
                           sd_xq_udp_path_reader_main, &t->paths[i]) != 0) {
            sd_xq_set_error(t, "could not start an Engine B resolver read worker");
            goto fail;
        }
        t->paths[i].reader_thread_started = 1;
    }

    if (pthread_create(&t->pump_thread, NULL,
                       sd_xq_tunnel_pump_main, t) != 0) {
        sd_xq_set_error(t, "could not start Engine B sender pump");
        goto fail;
    }
    t->pump_thread_started = 1;

    if (pthread_create(&t->timer_thread, NULL,
                       sd_xq_tunnel_timer_main, t) != 0) {
        sd_xq_set_error(t, "could not start Engine B native-parity timer loop");
        goto fail;
    }
    t->timer_thread_started = 1;
    return t;

fail:
    if (t->last_error[0] != 0)
        fprintf(stderr, "Engine B XQ open: %s\n", t->last_error);
    sd_xq_tunnel_close(t);
    return NULL;
}

sd_io sd_xq_tunnel_io(sd_xq_tunnel *tunnel) {
    sd_io io;
    io.ctx = tunnel;
    io.read = sd_xq_io_read;
    io.write = sd_xq_io_write;
    return io;
}

static void sd_xq_tunnel_shutdown_locked(sd_xq_tunnel *tunnel) {
    if (tunnel == NULL)
        return;
    atomic_store(&tunnel->timer_stop, 1);
    atomic_store(&tunnel->stopped, 1);
    if (tunnel->work_cond_ready)
        pthread_cond_broadcast(&tunnel->work_cond);
    if (tunnel->rx_cond_ready)
        pthread_cond_broadcast(&tunnel->rx_cond);
    /*
     * Wake the receive dispatcher while holding the predicate mutex so it
     * cannot miss shutdown between its empty-queue check and condition wait.
     */
    if (tunnel->udp_rx_lock_ready && tunnel->udp_rx_cond_ready) {
        pthread_mutex_lock(&tunnel->udp_rx_lock);
        pthread_cond_broadcast(&tunnel->udp_rx_cond);
        if (tunnel->udp_rx_space_cond_ready)
            pthread_cond_broadcast(&tunnel->udp_rx_space_cond);
        pthread_mutex_unlock(&tunnel->udp_rx_lock);
    }
    /*
     * Reader workers may still be inside poll()/recv(). Keep descriptor
     * numbers stable until sd_xq_tunnel_close() has joined every worker.
     */
}

void sd_xq_tunnel_shutdown(sd_xq_tunnel *tunnel) {
    if (tunnel == NULL)
        return;
    if (!tunnel->io_lock_ready) {
        sd_xq_tunnel_shutdown_locked(tunnel);
        return;
    }
    pthread_mutex_lock(&tunnel->io_lock);
    sd_xq_tunnel_shutdown_locked(tunnel);
    pthread_mutex_unlock(&tunnel->io_lock);
}

static void sd_xq_log_response_diagnostics(const sd_xq_tunnel *tunnel) {
    unsigned int rcode;
    int have_diagnostics = 0;

    if (tunnel == NULL)
        return;
    for (rcode = 1u; rcode < 16u; ++rcode) {
        if (tunnel->diag_dns_rcode[rcode] != 0u) {
            fprintf(stderr,
                    "Engine B DNS/XQ RX diagnostic: RCODE=%u correlated_responses=%llu\n",
                    rcode,
                    (unsigned long long)tunnel->diag_dns_rcode[rcode]);
            have_diagnostics = 1;
        }
    }
    if (tunnel->diag_dns_truncated != 0u) {
        fprintf(stderr,
                "Engine B DNS/XQ RX diagnostic: truncated=%llu\n",
                (unsigned long long)tunnel->diag_dns_truncated);
        have_diagnostics = 1;
    }
    if (tunnel->diag_dns_decode_reject != 0u) {
        fprintf(stderr,
                "Engine B DNS/XQ RX diagnostic: dns_decode_reject=%llu "
                "(question/name/owner/type/RDATA or malformed envelope)\n",
                (unsigned long long)tunnel->diag_dns_decode_reject);
        have_diagnostics = 1;
    }
    if (tunnel->diag_empty_carrier != 0u) {
        fprintf(stderr,
                "Engine B DNS/XQ RX diagnostic: empty_carrier=%llu\n",
                (unsigned long long)tunnel->diag_empty_carrier);
        have_diagnostics = 1;
    }
    if (tunnel->diag_invalid_xq_packet != 0u) {
        fprintf(stderr,
                "Engine B DNS/XQ RX diagnostic: invalid_xq_packet=%llu\n",
                (unsigned long long)tunnel->diag_invalid_xq_packet);
        have_diagnostics = 1;
    }
    if (tunnel->diag_xq_reject != 0u) {
        fprintf(stderr,
                "Engine B DNS/XQ RX diagnostic: xq_reject=%llu\n",
                (unsigned long long)tunnel->diag_xq_reject);
        have_diagnostics = 1;
    }
    if (have_diagnostics)
        fprintf(stderr,
                "Engine B DNS/XQ RX diagnostic: invalid replies were not "
                "accepted as ACK or DATA; pending requests expired/retried normally.\n");
}

void sd_xq_tunnel_close(sd_xq_tunnel *tunnel) {
    size_t i;
    if (tunnel == NULL)
        return;
    sd_xq_tunnel_shutdown(tunnel);
    if (tunnel->pump_thread_started) {
        (void)pthread_join(tunnel->pump_thread, NULL);
        tunnel->pump_thread_started = 0;
    }
    if (tunnel->timer_thread_started) {
        (void)pthread_join(tunnel->timer_thread, NULL);
        tunnel->timer_thread_started = 0;
    }
    if (tunnel->recv_thread_started) {
        (void)pthread_join(tunnel->recv_thread, NULL);
        tunnel->recv_thread_started = 0;
    }
    for (i = 0u; i < tunnel->path_count; ++i) {
        if (tunnel->paths[i].reader_thread_started) {
            (void)pthread_join(tunnel->paths[i].reader_thread, NULL);
            tunnel->paths[i].reader_thread_started = 0;
        }
    }
    if (tunnel->tx_items != NULL) {
        for (i = 0u; i < tunnel->tx_item_capacity; ++i)
            free(tunnel->tx_items[i].payload);
        free(tunnel->tx_items);
        tunnel->tx_items = NULL;
    }
    if (tunnel->requests != NULL) {
        for (i = 0u; i < tunnel->request_capacity; ++i)
            sd_xq_pipeline_request_release(&tunnel->requests[i]);
        free(tunnel->requests);
        tunnel->requests = NULL;
        tunnel->request_capacity = 0u;
    }
    while (tunnel->outbound_head != NULL) {
        sd_xq_runtime_chunk *chunk = tunnel->outbound_head;
        tunnel->outbound_head = chunk->next;
        free(chunk);
    }
    tunnel->outbound_tail = NULL;
    tunnel->outbound_queued_bytes = 0u;
    for (i = 0u; i < tunnel->path_count; ++i) {
        if (tunnel->paths[i].fd >= 0) {
            close(tunnel->paths[i].fd);
            tunnel->paths[i].fd = -1;
        }
    }
    if (tunnel->sender_ready)
        sd_xq_sender_destroy(&tunnel->sender);
    if (tunnel->receiver_ready)
        sd_xq_receiver_destroy(&tunnel->receiver);
    while (tunnel->udp_rx_head != NULL) {
        sd_xq_udp_rx_event *event = tunnel->udp_rx_head;
        tunnel->udp_rx_head = event->next;
        free(event);
    }
    tunnel->udp_rx_tail = NULL;
    tunnel->udp_rx_queued_bytes = 0u;
    if (tunnel->udp_rx_space_cond_ready)
        pthread_cond_destroy(&tunnel->udp_rx_space_cond);
    if (tunnel->udp_rx_cond_ready)
        pthread_cond_destroy(&tunnel->udp_rx_cond);
    if (tunnel->udp_rx_lock_ready)
        pthread_mutex_destroy(&tunnel->udp_rx_lock);
    if (tunnel->rx_cond_ready)
        pthread_cond_destroy(&tunnel->rx_cond);
    if (tunnel->work_cond_ready)
        pthread_cond_destroy(&tunnel->work_cond);
    if (tunnel->io_lock_ready)
        pthread_mutex_destroy(&tunnel->io_lock);
    sd_xq_log_response_diagnostics(tunnel);
    free(tunnel);
}

uint16_t sd_xq_tunnel_qtype(const sd_xq_tunnel *tunnel) {
    return tunnel != NULL ? tunnel->qtype : 0u;
}

size_t sd_xq_tunnel_path_count(const sd_xq_tunnel *tunnel) {
    return tunnel != NULL ? tunnel->path_count : 0u;
}

size_t sd_xq_tunnel_max_payload(const sd_xq_tunnel *tunnel) {
    return tunnel != NULL ? tunnel->max_payload : 0u;
}

const char *sd_xq_tunnel_last_error(const sd_xq_tunnel *tunnel) {
    return tunnel != NULL ? tunnel->last_error : "invalid XQ tunnel";
}

int sd_xq_tunnel_peer_state(const sd_xq_tunnel *tunnel) {
    return tunnel != NULL ? atomic_load(&tunnel->peer_state) : -1;
}


#ifdef SD_XQ_TESTING
void sd_xq_test_pause_receiver(sd_xq_tunnel *tunnel, int paused) {
    if (tunnel == NULL || !tunnel->udp_rx_lock_ready ||
        !tunnel->udp_rx_cond_ready)
        return;
    pthread_mutex_lock(&tunnel->udp_rx_lock);
    tunnel->test_rx_paused = paused != 0;
    pthread_cond_broadcast(&tunnel->udp_rx_cond);
    pthread_mutex_unlock(&tunnel->udp_rx_lock);
}

int sd_xq_test_enqueue_rx(sd_xq_tunnel *tunnel, size_t path_index,
                          const uint8_t *data, size_t length) {
    if (tunnel == NULL)
        return -1;
    return sd_xq_udp_rx_enqueue(tunnel, path_index, data, length, 0,
                                sd_xq_now_ns());
}

size_t sd_xq_test_rx_queue_bytes(sd_xq_tunnel *tunnel) {
    size_t value = 0u;
    if (tunnel == NULL || !tunnel->udp_rx_lock_ready)
        return 0u;
    pthread_mutex_lock(&tunnel->udp_rx_lock);
    value = tunnel->udp_rx_queued_bytes;
    pthread_mutex_unlock(&tunnel->udp_rx_lock);
    return value;
}

size_t sd_xq_test_rx_waiters(sd_xq_tunnel *tunnel) {
    size_t value = 0u;
    if (tunnel == NULL || !tunnel->udp_rx_lock_ready)
        return 0u;
    pthread_mutex_lock(&tunnel->udp_rx_lock);
    value = tunnel->test_udp_rx_waiters;
    pthread_mutex_unlock(&tunnel->udp_rx_lock);
    return value;
}

size_t sd_xq_test_paths_seen(sd_xq_tunnel *tunnel) {
    size_t i;
    size_t value = 0u;
    if (tunnel == NULL || !tunnel->io_lock_ready)
        return 0u;
    pthread_mutex_lock(&tunnel->io_lock);
    for (i = 0u; i < tunnel->path_count; ++i) {
        if (tunnel->paths[i].state.last_response_at_ns != 0u)
            ++value;
    }
    pthread_mutex_unlock(&tunnel->io_lock);
    return value;
}

size_t sd_xq_test_active_requests(sd_xq_tunnel *tunnel) {
    size_t i;
    size_t value = 0u;
    if (tunnel == NULL || !tunnel->io_lock_ready)
        return 0u;
    pthread_mutex_lock(&tunnel->io_lock);
    for (i = 0u; i < tunnel->request_capacity; ++i) {
        if (tunnel->requests[i].active)
            ++value;
    }
    pthread_mutex_unlock(&tunnel->io_lock);
    return value;
}

uint64_t sd_xq_test_expired_requests(sd_xq_tunnel *tunnel) {
    uint64_t value = 0u;
    if (tunnel == NULL || !tunnel->io_lock_ready)
        return 0u;
    pthread_mutex_lock(&tunnel->io_lock);
    value = tunnel->test_expired_dns_requests;
    pthread_mutex_unlock(&tunnel->io_lock);
    return value;
}
#endif