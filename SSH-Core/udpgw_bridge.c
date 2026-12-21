#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <limits.h>
#include <poll.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#define GW_KEEPALIVE 0x01
#define GW_REBIND    0x02
#define GW_DNS       0x04
#define GW_IPV6      0x08
#define GW_MAX_FRAME 65535U
#define GW_MAX_FLOWS 4096U
#define GW_MAX_ASSOC 1024U
#define GW_CONNECT_TIMEOUT_MS 10000
#define GW_SOCKS_REPLY_TIMEOUT_MS 35000U
#define GW_CONTROL_TIMEOUT_MS 3000
#define GW_KEEPALIVE_MS 10000U
#define GW_MAX_PENDING_WRITES 256U
#define GW_WRITE_TIMEOUT_MS 750U
#define GW_RECONNECT_BACKOFF_MS 1000U

typedef struct bridge_assoc bridge_assoc_t;
typedef struct bridge_write_job bridge_write_job_t;

/* Shared with ssh-core.c so UDP sockets participate in the process FD budget. */
extern int ssh_core_reserve_client_slot(int limit);
extern void ssh_core_release_client_slot(void);
struct bridge_assoc {
    int control_fd;
    int udp_fd;
    unsigned int admission_slots;
    struct sockaddr_storage peer_addr;
    socklen_t peer_addr_len;
    bridge_assoc_t *next;
};

typedef struct {
    int used;
    uint16_t conid;
    int family;
    unsigned char address[16];
    uint16_t port;
    bridge_assoc_t *assoc;
    int needs_rebind;
    struct sockaddr_storage client_addr;
    socklen_t client_addr_len;
    uint64_t last_used_ms;
} bridge_flow_t;

typedef struct {
    int fd;
    uint64_t generation;
} reader_args_t;

struct bridge_write_job {
    bridge_write_job_t *next;
    bridge_assoc_t *assoc;
    struct sockaddr_storage client_addr;
    socklen_t client_addr_len;
    unsigned char *packet;
    size_t packet_len;
    unsigned char *frame;
    size_t frame_len;
    int result;
    int done;
};

static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_write_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_cond = PTHREAD_COND_INITIALIZER;
static char g_socks_host[INET6_ADDRSTRLEN + 1] = "127.0.0.1";
static uint16_t g_socks_port = 1080;
static uint16_t g_udpgw_port = 7300;
static int g_initialized;
static int g_stopping;
static int g_gateway_fd = -1;
static uint64_t g_gateway_generation;
static uint64_t g_next_conid = 1;
static uint64_t g_last_keepalive_ms;
static unsigned int g_reader_count;
static unsigned int g_assoc_count;
static bridge_assoc_t *g_associations;
static bridge_flow_t g_flows[GW_MAX_FLOWS];
static bridge_write_job_t *g_write_queue_head;
static bridge_write_job_t *g_write_queue_tail;
static unsigned int g_write_queue_count;
static pthread_t g_writer_thread;
static int g_writer_started;
static int g_writer_stopping;
static uint64_t g_gateway_retry_after_ms;
static int g_stop_eventfd = -1;

static int start_gateway(void);
static void *gateway_writer_main(void *opaque);

static int send_frame(const unsigned char *frame, size_t length);

static int start_detached_worker(pthread_t *thread,
                                 void *(*entry)(void *), void *argument)
{
    pthread_attr_t attr;
    int rc = pthread_attr_init(&attr);
    if (rc != 0) return rc;

    rc = pthread_attr_setstacksize(&attr, 128U * 1024U);
    if (rc == 0)
        rc = pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    if (rc == 0)
        rc = pthread_create(thread, &attr, entry, argument);

    (void)pthread_attr_destroy(&attr);
    return rc;
}

static int start_joinable_worker(pthread_t *thread,
                                 void *(*entry)(void *), void *argument)
{
    pthread_attr_t attr;
    int rc = pthread_attr_init(&attr);
    if (rc != 0) return rc;
    rc = pthread_attr_setstacksize(&attr, 128U * 1024U);
    if (rc == 0)
        rc = pthread_create(thread, &attr, entry, argument);
    (void)pthread_attr_destroy(&attr);
    return rc;
}

static uint64_t now_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (uint64_t)ts.tv_sec * 1000U + (uint64_t)ts.tv_nsec / 1000000U;
}

static int read_full(int fd, void *buffer, size_t length)
{
    unsigned char *p = (unsigned char *)buffer;
    size_t done = 0;
    while (done < length) {
        ssize_t n = recv(fd, p + done, length - done, 0);
        if (n > 0) { done += (size_t)n; continue; }
        if (n == 0) return 0;
        if (errno == EINTR) continue;
        return -1;
    }
    return 1;
}

/* Nonblocking gateway writes share one deadline for the complete TCP frame. */
static int write_full_until(int fd, const void *buffer, size_t length,
                            uint64_t deadline_ms)
{
    const unsigned char *p = (const unsigned char *)buffer;
    size_t done = 0U;
    while (done < length) {
        ssize_t n = send(fd, p + done, length - done,
                         MSG_DONTWAIT | MSG_NOSIGNAL);
        if (n > 0) { done += (size_t)n; continue; }
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            struct pollfd pfd;
            uint64_t now = now_ms();
            int remain = now >= deadline_ms ? 0 :
                (deadline_ms - now > (uint64_t)INT_MAX
                    ? INT_MAX : (int)(deadline_ms - now));
            int rc;
            pfd.fd = fd;
            pfd.events = POLLOUT;
            pfd.revents = 0;
            do {
                rc = poll(&pfd, 1U, remain);
                if (rc < 0 && errno == EINTR) {
                    now = now_ms();
                    remain = now >= deadline_ms ? 0 :
                        (deadline_ms - now > (uint64_t)INT_MAX
                            ? INT_MAX : (int)(deadline_ms - now));
                }
            } while (rc < 0 && errno == EINTR);
            if (rc <= 0) {
                if (rc == 0) errno = ETIMEDOUT;
                return -1;
            }
            if (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) {
                errno = EPIPE;
                return -1;
            }
            continue;
        }
        return -1;
    }
    return 0;
}

static int write_control_reply(int fd, const unsigned char *data, size_t length)
{
    size_t done = 0;
    uint64_t deadline = now_ms() + GW_CONTROL_TIMEOUT_MS;
    while (done < length) {
        ssize_t n = send(fd, data + done, length - done,
                         MSG_DONTWAIT | MSG_NOSIGNAL);
        if (n > 0) { done += (size_t)n; continue; }
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            uint64_t now = now_ms();
            int remain = now >= deadline ? 0 : (int)(deadline - now);
            struct pollfd pfd = { .fd = fd, .events = POLLOUT };
            int rc = poll(&pfd, 1, remain);
            if (rc > 0 && !(pfd.revents & (POLLERR | POLLHUP | POLLNVAL)))
                continue;
        }
        return -1;
    }
    return 0;
}

static void set_tcp_nodelay(int fd)
{
    int one = 1;
    (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
}

static void signal_stop_eventfd(int fd)
{
    uint64_t one = 1U;
    ssize_t n;
    if (fd < 0) return;
    do {
        n = write(fd, &one, sizeof(one));
    } while (n < 0 && errno == EINTR);
}

static int bridge_stopping(void)
{
    int stopping;
    pthread_mutex_lock(&g_lock);
    stopping = g_stopping;
    pthread_mutex_unlock(&g_lock);
    return stopping;
}

static int wait_socket_or_stop(int fd, short events, int stop_fd,
                               uint64_t deadline_ms)
{
    for (;;) {
        struct pollfd pfds[2];
        nfds_t nfds = 1U;
        uint64_t now;
        int remain;
        int rc;

        if (bridge_stopping()) {
            errno = ECANCELED;
            return -1;
        }
        now = now_ms();
        if (now >= deadline_ms) {
            errno = ETIMEDOUT;
            return 0;
        }
        remain = (deadline_ms - now > (uint64_t)INT_MAX)
            ? INT_MAX : (int)(deadline_ms - now);

        pfds[0].fd = fd;
        pfds[0].events = events;
        pfds[0].revents = 0;
        if (stop_fd >= 0) {
            pfds[1].fd = stop_fd;
            pfds[1].events = POLLIN;
            pfds[1].revents = 0;
            nfds = 2U;
        }

        rc = poll(pfds, nfds, remain);
        if (rc < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (rc == 0) {
            errno = ETIMEDOUT;
            return 0;
        }
        if (nfds == 2U && (pfds[1].revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL))) {
            errno = ECANCELED;
            return -1;
        }
        if (pfds[0].revents & POLLNVAL) {
            errno = EBADF;
            return -1;
        }
        if (pfds[0].revents & events) return 1;
        if ((pfds[0].revents & POLLHUP) && (events & POLLIN)) return 1;
        if (pfds[0].revents & (POLLERR | POLLHUP)) {
            int err = 0;
            socklen_t err_len = sizeof(err);
            if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &err_len) == 0 && err != 0)
                errno = err;
            else
                errno = ECONNRESET;
            return -1;
        }
    }
}

static int write_full_cancellable(int fd, const void *buffer, size_t length,
                                  int stop_fd, uint64_t deadline_ms)
{
    const unsigned char *p = (const unsigned char *)buffer;
    size_t done = 0U;
    while (done < length) {
        ssize_t n = send(fd, p + done, length - done,
                         MSG_DONTWAIT | MSG_NOSIGNAL);
        if (n > 0) {
            done += (size_t)n;
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            int waited = wait_socket_or_stop(fd, POLLOUT, stop_fd, deadline_ms);
            if (waited <= 0) return -1;
            continue;
        }
        return -1;
    }
    return 0;
}

static int read_full_cancellable(int fd, void *buffer, size_t length,
                                 int stop_fd, uint64_t deadline_ms)
{
    unsigned char *p = (unsigned char *)buffer;
    size_t done = 0U;
    while (done < length) {
        ssize_t n = recv(fd, p + done, length - done, MSG_DONTWAIT);
        if (n > 0) {
            done += (size_t)n;
            continue;
        }
        if (n == 0) return 0;
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            int waited = wait_socket_or_stop(fd, POLLIN, stop_fd, deadline_ms);
            if (waited <= 0) return -1;
            continue;
        }
        return -1;
    }
    return 1;
}

static int connect_tcp(const char *host, uint16_t port, int stop_fd,
                       int *saved_flags_out)
{
    struct addrinfo hints, *list = NULL, *ai;
    char service[8];
    int fd = -1;
    if (saved_flags_out) *saved_flags_out = 0;
    if (bridge_stopping()) {
        errno = ECANCELED;
        return -1;
    }
    snprintf(service, sizeof(service), "%u", (unsigned int)port);
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, service, &hints, &list) != 0) return -1;

    for (ai = list; ai; ai = ai->ai_next) {
        int flags, rc, err = 0;
        socklen_t err_len = sizeof(err);
        if (bridge_stopping()) {
            errno = ECANCELED;
            break;
        }
        fd = socket(ai->ai_family, SOCK_STREAM, 0);
        if (fd < 0) continue;
        flags = fcntl(fd, F_GETFL, 0);
        if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
            close(fd); fd = -1; continue;
        }
        rc = connect(fd, ai->ai_addr, ai->ai_addrlen);
        if (rc < 0 && errno != EINPROGRESS) {
            close(fd); fd = -1; continue;
        }
        if (rc < 0) {
            uint64_t deadline_ms = now_ms() + (uint64_t)GW_CONNECT_TIMEOUT_MS;
            int waited = wait_socket_or_stop(fd, POLLOUT, stop_fd, deadline_ms);
            if (waited <= 0 ||
                getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &err_len) < 0 ||
                err != 0) {
                close(fd); fd = -1;
                if (bridge_stopping()) break;
                continue;
            }
        }
        if (saved_flags_out) *saved_flags_out = flags;
        break;
    }
    freeaddrinfo(list);
    if (fd >= 0)
        set_tcp_nodelay(fd);
    return fd;
}

static int read_socks_reply(int fd, int stop_fd, uint64_t deadline_ms)
{
    unsigned char reply[4], tail[258];
    size_t n;
    if (read_full_cancellable(fd, reply, 4, stop_fd, deadline_ms) != 1 ||
        reply[0] != 5 || reply[1] != 0 || reply[2] != 0)
        return -1;
    if (reply[3] == 1) n = 6;
    else if (reply[3] == 4) n = 18;
    else if (reply[3] == 3) {
        unsigned char len;
        if (read_full_cancellable(fd, &len, 1, stop_fd, deadline_ms) != 1 ||
            len == 0)
            return -1;
        n = (size_t)len + 2U;
    } else return -1;
    return read_full_cancellable(fd, tail, n, stop_fd, deadline_ms) == 1 ? 0 : -1;
}

static int open_gateway_socket(void)
{
    static const unsigned char hello[3] = {5, 1, 0};
    unsigned char hello_reply[2];
    unsigned char request[10] = {5, 1, 0, 1, 127, 0, 0, 1, 0, 0};
    int stop_fd;
    int saved_flags = 0;
    uint64_t handshake_deadline_ms;
    int fd;

    pthread_mutex_lock(&g_lock);
    if (g_stopping) {
        pthread_mutex_unlock(&g_lock);
        errno = ECANCELED;
        return -1;
    }
    stop_fd = g_stop_eventfd;
    pthread_mutex_unlock(&g_lock);

    fd = connect_tcp(g_socks_host, g_socks_port, stop_fd, &saved_flags);
    if (fd < 0) return -1;
    request[8] = (unsigned char)(g_udpgw_port >> 8);
    request[9] = (unsigned char)g_udpgw_port;
    handshake_deadline_ms = now_ms() + (uint64_t)GW_SOCKS_REPLY_TIMEOUT_MS;

    if (write_full_cancellable(fd, hello, sizeof(hello), stop_fd,
                               handshake_deadline_ms) < 0 ||
        read_full_cancellable(fd, hello_reply, sizeof(hello_reply), stop_fd,
                              handshake_deadline_ms) != 1 ||
        hello_reply[0] != 5 || hello_reply[1] != 0 ||
        write_full_cancellable(fd, request, sizeof(request), stop_fd,
                               handshake_deadline_ms) < 0 ||
        read_socks_reply(fd, stop_fd, handshake_deadline_ms) < 0 ||
        fcntl(fd, F_SETFL, saved_flags & ~O_NONBLOCK) < 0) {
        close(fd);
        return -1;
    }
    {
        struct timeval no_timeout = {0, 0};
        struct timeval send_timeout = {5, 0};
        (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO,
                         &no_timeout, sizeof(no_timeout));
        (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO,
                         &send_timeout, sizeof(send_timeout));
    }
    set_tcp_nodelay(fd);
    return fd;
}

static int send_gateway_frame_locked(const unsigned char *frame, size_t length)
{
    unsigned char prefix[2];
    int fd;
    uint64_t deadline_ms;
    if (!frame || length > GW_MAX_FRAME) {
        errno = EINVAL;
        return -1;
    }
    pthread_mutex_lock(&g_lock);
    fd = g_gateway_fd;
    pthread_mutex_unlock(&g_lock);
    if (fd < 0) { errno = ENOTCONN; return -1; }
    deadline_ms = now_ms() + GW_WRITE_TIMEOUT_MS;
    prefix[0] = (unsigned char)(length & 0xffU);
    prefix[1] = (unsigned char)((length >> 8) & 0xffU);
    if (write_full_until(fd, prefix, sizeof(prefix), deadline_ms) < 0 ||
        write_full_until(fd, frame, length, deadline_ms) < 0) {
        pthread_mutex_lock(&g_lock);
        if (g_gateway_fd == fd) {
            g_gateway_fd = -1;
            g_gateway_retry_after_ms = now_ms() + GW_RECONNECT_BACKOFF_MS;
            (void)shutdown(fd, SHUT_RDWR);
        }
        pthread_mutex_unlock(&g_lock);
        return -1;
    }
    return 0;
}

static int parse_socks_udp(const unsigned char *packet, size_t length,
                           struct sockaddr_storage *dst, socklen_t *dst_len,
                           const unsigned char **payload, size_t *payload_len)
{
    size_t offset = 4;
    if (!packet || length < 4 || packet[0] || packet[1] || packet[2])
        return -1;
    memset(dst, 0, sizeof(*dst));

    if (packet[3] == 1) {
        struct sockaddr_in *a = (struct sockaddr_in *)dst;
        if (length < offset + 6U) return -1;
        a->sin_family = AF_INET;
        memcpy(&a->sin_addr, packet + offset, 4);
        offset += 4;
        memcpy(&a->sin_port, packet + offset, 2);
        offset += 2;
        *dst_len = sizeof(*a);
    } else if (packet[3] == 4) {
        struct sockaddr_in6 *a = (struct sockaddr_in6 *)dst;
        if (length < offset + 18U) return -1;
        a->sin6_family = AF_INET6;
        memcpy(&a->sin6_addr, packet + offset, 16);
        offset += 16;
        memcpy(&a->sin6_port, packet + offset, 2);
        offset += 2;
        *dst_len = sizeof(*a);
    } else {
        /* HEV TUN traffic has numeric IP destinations. Avoid local DNS lookup
         * here so UDP domain requests cannot recurse through the tunnel. */
        return -1;
    }
    *payload = packet + offset;
    *payload_len = length - offset;
    return 0;
}

static int flow_matches(const bridge_flow_t *f, bridge_assoc_t *assoc,
                        const struct sockaddr_storage *dst)
{
    if (!f->used || f->assoc != assoc || f->family != dst->ss_family)
        return 0;
    if (dst->ss_family == AF_INET) {
        const struct sockaddr_in *a = (const struct sockaddr_in *)dst;
        return f->port == a->sin_port && memcmp(f->address, &a->sin_addr, 4) == 0;
    }
    if (dst->ss_family == AF_INET6) {
        const struct sockaddr_in6 *a = (const struct sockaddr_in6 *)dst;
        return f->port == a->sin6_port && memcmp(f->address, &a->sin6_addr, 16) == 0;
    }
    return 0;
}

static int id_in_use_locked(uint16_t id)
{
    size_t i;
    for (i = 0; i < GW_MAX_FLOWS; i++)
        if (g_flows[i].used && g_flows[i].conid == id) return 1;
    return 0;
}

static uint16_t allocate_id_locked(void)
{
    unsigned int tries;
    for (tries = 0; tries < 65535U; tries++) {
        uint16_t id;
        g_next_conid++;
        if (g_next_conid > 65535U) g_next_conid = 1;
        id = (uint16_t)g_next_conid;
        if (!id_in_use_locked(id)) return id;
    }
    return 0;
}

static int get_flow_id(bridge_assoc_t *assoc,
                       const struct sockaddr_storage *dst,
                       const struct sockaddr_storage *client,
                       socklen_t client_len, uint16_t *id, int *rebind,
                       size_t *slot_out, bridge_flow_t *previous_out)
{
    size_t i, existing = GW_MAX_FLOWS, free_slot = GW_MAX_FLOWS;
    size_t lru_slot = 0;
    uint64_t oldest = UINT64_MAX;

    pthread_mutex_lock(&g_lock);
    if (g_stopping) {
        pthread_mutex_unlock(&g_lock);
        return -1;
    }
    if (!slot_out || !previous_out) {
        pthread_mutex_unlock(&g_lock);
        errno = EINVAL;
        return -1;
    }
    for (i = 0; i < GW_MAX_FLOWS; i++) {
        if (flow_matches(&g_flows[i], assoc, dst)) {
            existing = i;
            break;
        }
        if (!g_flows[i].used && free_slot == GW_MAX_FLOWS)
            free_slot = i;
        if (g_flows[i].used && g_flows[i].last_used_ms < oldest) {
            oldest = g_flows[i].last_used_ms;
            lru_slot = i;
        }
    }
    if (existing != GW_MAX_FLOWS) {
        i = existing;
        *rebind = g_flows[i].needs_rebind;
    } else {
        i = free_slot != GW_MAX_FLOWS ? free_slot : lru_slot;
        *rebind = g_flows[i].used;
    }

    /* Snapshot before even assigning a new ID to an unused slot. */
    *previous_out = g_flows[i];
    *slot_out = i;
    if (!g_flows[i].used) {
        g_flows[i].conid = allocate_id_locked();
        if (!g_flows[i].conid) {
            pthread_mutex_unlock(&g_lock);
            return -1;
        }
    }

    g_flows[i].used = 1;
    g_flows[i].assoc = assoc;
    g_flows[i].family = dst->ss_family;
    if (dst->ss_family == AF_INET) {
        const struct sockaddr_in *a = (const struct sockaddr_in *)dst;
        memcpy(g_flows[i].address, &a->sin_addr, 4);
        g_flows[i].port = a->sin_port;
    } else {
        const struct sockaddr_in6 *a = (const struct sockaddr_in6 *)dst;
        memcpy(g_flows[i].address, &a->sin6_addr, 16);
        g_flows[i].port = a->sin6_port;
    }
    memset(&g_flows[i].client_addr, 0, sizeof(g_flows[i].client_addr));
    memcpy(&g_flows[i].client_addr, client, client_len);
    g_flows[i].client_addr_len = client_len;
    g_flows[i].last_used_ms = now_ms();
    *id = g_flows[i].conid;
    pthread_mutex_unlock(&g_lock);
    return 0;
}

/* RFC 1928 section 7 binds a UDP ASSOCIATE relay to the TCP peer's
 * source IP. The UDP source port is deliberately not compared: a client may
 * use a separate ephemeral port for UDP traffic. */
static int same_peer_ip(const struct sockaddr_storage *expected,
                        socklen_t expected_len,
                        const struct sockaddr_storage *actual,
                        socklen_t actual_len)
{
    if (!expected || !actual || expected->ss_family != actual->ss_family)
        return 0;
    if (expected->ss_family == AF_INET) {
        const struct sockaddr_in *a, *b;
        if (expected_len < sizeof(*a) || actual_len < sizeof(*b)) return 0;
        a = (const struct sockaddr_in *)expected;
        b = (const struct sockaddr_in *)actual;
        return a->sin_addr.s_addr == b->sin_addr.s_addr;
    }
    if (expected->ss_family == AF_INET6) {
        const struct sockaddr_in6 *a, *b;
        if (expected_len < sizeof(*a) || actual_len < sizeof(*b)) return 0;
        a = (const struct sockaddr_in6 *)expected;
        b = (const struct sockaddr_in6 *)actual;
        return IN6_ARE_ADDR_EQUAL(&a->sin6_addr, &b->sin6_addr) &&
               a->sin6_scope_id == b->sin6_scope_id;
    }
    return 0;
}

static int process_datagram_now(bridge_assoc_t *assoc,
                                 const struct sockaddr_storage *client,
                             socklen_t client_len,
                             const unsigned char *packet, size_t packet_len)
{
    struct sockaddr_storage dst;
    socklen_t dst_len = 0;
    const unsigned char *payload = NULL;
    size_t payload_len = 0, ip_len, frame_len;
    unsigned char flags = 0, *frame;
    uint16_t id;
    int rebind;
    size_t flow_slot = 0U;
    bridge_flow_t previous_flow;
    int flow_updated = 0;

    if (parse_socks_udp(packet, packet_len, &dst, &dst_len,
                        &payload, &payload_len) < 0)
        return -1;
    (void)dst_len;
    /*
     * The dedicated FIFO writer serializes flow-ID assignment with its frame
     * write. g_write_lock additionally excludes reader dispatch and association
     * teardown until the send/rollback transaction has completed.
     */
    if (start_gateway() < 0)
        return -1;
    pthread_mutex_lock(&g_write_lock);
    /*
     * Validate and allocate the frame before mutating the flow table. This
     * keeps an allocation/size failure from committing an LRU rebind which
     * the gateway never receives.
     */
    if (dst.ss_family == AF_INET) {
        const struct sockaddr_in *a = (const struct sockaddr_in *)&dst;
        ip_len = 4;
        if (ntohs(a->sin_port) == 53) flags |= GW_DNS;
    } else {
        const struct sockaddr_in6 *a = (const struct sockaddr_in6 *)&dst;
        ip_len = 16;
        flags |= GW_IPV6;
        if (ntohs(a->sin6_port) == 53) flags |= GW_DNS;
    }
    frame_len = 3U + ip_len + 2U + payload_len;
    if (frame_len > GW_MAX_FRAME) {
        pthread_mutex_unlock(&g_write_lock);
        return -1;
    }
    frame = (unsigned char *)malloc(frame_len);
    if (!frame) {
        pthread_mutex_unlock(&g_write_lock);
        return -1;
    }

    if (get_flow_id(assoc, &dst, client, client_len, &id, &rebind,
                     &flow_slot, &previous_flow) < 0) {
        free(frame);
        pthread_mutex_unlock(&g_write_lock);
        return -1;
    }
    flow_updated = 1;
    if (rebind) flags |= GW_REBIND;

    frame[0] = flags;
    frame[1] = (unsigned char)(id & 0xffU);
    frame[2] = (unsigned char)(id >> 8);
    if (dst.ss_family == AF_INET) {
        const struct sockaddr_in *a = (const struct sockaddr_in *)&dst;
        memcpy(frame + 3, &a->sin_addr, 4);
        memcpy(frame + 7, &a->sin_port, 2);
    } else {
        const struct sockaddr_in6 *a = (const struct sockaddr_in6 *)&dst;
        memcpy(frame + 3, &a->sin6_addr, 16);
        memcpy(frame + 19, &a->sin6_port, 2);
    }
    if (payload_len)
        memcpy(frame + 3U + ip_len + 2U, payload, payload_len);

    {
        int rc = send_gateway_frame_locked(frame, frame_len);
        if (flow_updated) {
            pthread_mutex_lock(&g_lock);
            if (rc < 0) {
                /*
                 * The reader takes g_write_lock before dispatching replies,
                 * and association cleanup uses the same lock. Restore the
                 * exact previous slot before a late reply or teardown can
                 * observe this tentative mapping.
                 */
                g_flows[flow_slot] = previous_flow;
            } else if (g_flows[flow_slot].used &&
                       g_flows[flow_slot].conid == id) {
                /* Clear only after the complete frame reached the gateway. */
                g_flows[flow_slot].needs_rebind = 0;
            }
            pthread_mutex_unlock(&g_lock);
        }
        pthread_mutex_unlock(&g_write_lock);
        free(frame);
        return rc;
    }
}

static int read_gateway_frame(int fd, unsigned char **frame, size_t *length)
{
    unsigned char prefix[2], *data;
    size_t n;
    if (read_full(fd, prefix, sizeof(prefix)) != 1) return -1;
    n = (size_t)prefix[0] | ((size_t)prefix[1] << 8);
    if (n < 3U || n > GW_MAX_FRAME) return -1;
    data = (unsigned char *)malloc(n);
    if (!data) return -1;
    if (read_full(fd, data, n) != 1) {
        free(data);
        return -1;
    }
    *frame = data;
    *length = n;
    return 0;
}

static void dispatch_gateway_frame(const unsigned char *frame, size_t length)
{
    uint16_t id;
    size_t ip_len, payload_len, packet_len, i;
    unsigned char *packet;
    bridge_flow_t *flow = NULL;

    if (!frame || length < 3U || (frame[0] & GW_KEEPALIVE)) return;
    id = (uint16_t)((unsigned int)frame[1] |
                    ((unsigned int)frame[2] << 8));
    ip_len = (frame[0] & GW_IPV6) ? 16U : 4U;
    if (length < 3U + ip_len + 2U) return;
    payload_len = length - (3U + ip_len + 2U);
    packet_len = 3U + 1U + ip_len + 2U + payload_len;
    if (packet_len > GW_MAX_FRAME) return;

    packet = (unsigned char *)malloc(packet_len);
    if (!packet) return;
    packet[0] = packet[1] = packet[2] = 0;
    packet[3] = ip_len == 16U ? 4 : 1;
    memcpy(packet + 4, frame + 3, ip_len + 2U);
    if (payload_len)
        memcpy(packet + 4U + ip_len + 2U,
               frame + 3U + ip_len + 2U, payload_len);

    pthread_mutex_lock(&g_lock);
    for (i = 0; i < GW_MAX_FLOWS; i++) {
        if (g_flows[i].used && g_flows[i].conid == id) {
            flow = &g_flows[i];
            break;
        }
    }
    if (flow && flow->assoc && flow->assoc->udp_fd >= 0 &&
        flow->client_addr_len > 0) {
        int expected_family = ip_len == 16U ? AF_INET6 : AF_INET;
        const unsigned char *source_ip = frame + 3U;
        const unsigned char *source_port = frame + 3U + ip_len;
        if (flow->family == expected_family &&
            memcmp(flow->address, source_ip, ip_len) == 0 &&
            memcmp(&flow->port, source_port, sizeof(flow->port)) == 0) {
            (void)sendto(flow->assoc->udp_fd, packet, packet_len, MSG_DONTWAIT,
                         (const struct sockaddr *)&flow->client_addr,
                         flow->client_addr_len);
            flow->last_used_ms = now_ms();
        }
    }
    pthread_mutex_unlock(&g_lock);
    free(packet);
}

static void *gateway_reader_main(void *opaque)
{
    reader_args_t *args = (reader_args_t *)opaque;
    int fd = args->fd;
    uint64_t generation = args->generation;
    free(args);

    for (;;) {
        unsigned char *frame = NULL;
        size_t length = 0;
        if (read_gateway_frame(fd, &frame, &length) < 0) break;
        pthread_mutex_lock(&g_write_lock);
        dispatch_gateway_frame(frame, length);
        pthread_mutex_unlock(&g_write_lock);
        free(frame);
    }

    pthread_mutex_lock(&g_write_lock);
    pthread_mutex_lock(&g_lock);
    if (g_gateway_fd == fd && g_gateway_generation == generation) {
        g_gateway_fd = -1;
        if (!g_stopping)
            g_gateway_retry_after_ms = now_ms() + GW_RECONNECT_BACKOFF_MS;
    }
    pthread_mutex_unlock(&g_lock);
    (void)shutdown(fd, SHUT_RDWR);
    close(fd);
    pthread_mutex_lock(&g_lock);
    if (g_reader_count > 0) g_reader_count--;
    pthread_cond_broadcast(&g_cond);
    pthread_mutex_unlock(&g_lock);
    pthread_mutex_unlock(&g_write_lock);
    return NULL;
}

/* Called only by the FIFO writer; connection setup never holds g_write_lock. */
static int start_gateway(void)
{
    reader_args_t *args;
    pthread_t thread;
    int fd;

    pthread_mutex_lock(&g_lock);
    if (g_stopping || !g_initialized || g_udpgw_port == 0) {
        pthread_mutex_unlock(&g_lock);
        errno = ESHUTDOWN;
        return -1;
    }
    if (g_gateway_fd >= 0) {
        pthread_mutex_unlock(&g_lock);
        return 0;
    }
    uint64_t now = now_ms();
    if (g_gateway_retry_after_ms > now) {
        pthread_mutex_unlock(&g_lock);
        errno = EAGAIN;
        return -1;
    }
    pthread_mutex_unlock(&g_lock);

    fd = open_gateway_socket();
    if (fd < 0) {
        int saved_errno = errno;
        pthread_mutex_lock(&g_lock);
        if (!g_stopping)
            g_gateway_retry_after_ms = now_ms() + GW_RECONNECT_BACKOFF_MS;
        pthread_mutex_unlock(&g_lock);
        errno = saved_errno;
        return -1;
    }
    args = (reader_args_t *)malloc(sizeof(*args));
    if (!args) { close(fd); return -1; }

    pthread_mutex_lock(&g_lock);
    if (g_stopping || g_gateway_fd >= 0) {
        int opened = g_gateway_fd >= 0;
        pthread_mutex_unlock(&g_lock);
        free(args);
        close(fd);
        return opened ? 0 : -1;
    }
    g_gateway_fd = fd;
    g_gateway_retry_after_ms = 0U;
    g_gateway_generation++;
    if (g_gateway_generation == 0) g_gateway_generation++;
    /*
     * A new SOCKS UDP gateway connection has a fresh remote flow table.
     * Preserve local conids but force their next datagrams to REBIND so flows
     * survive a gateway reconnect instead of silently targeting stale IDs.
     */
    {
        size_t i;
        for (i = 0; i < GW_MAX_FLOWS; i++)
            if (g_flows[i].used)
                g_flows[i].needs_rebind = 1;
    }
    args->fd = fd;
    args->generation = g_gateway_generation;
    g_reader_count++;
    g_last_keepalive_ms = now_ms();
    pthread_mutex_unlock(&g_lock);

    if (start_detached_worker(&thread, gateway_reader_main, args) != 0) {
        pthread_mutex_lock(&g_lock);
        if (g_gateway_fd == fd) g_gateway_fd = -1;
        if (!g_stopping)
            g_gateway_retry_after_ms = now_ms() + GW_RECONNECT_BACKOFF_MS;
        if (g_reader_count > 0) g_reader_count--;
        pthread_cond_broadcast(&g_cond);
        pthread_mutex_unlock(&g_lock);
        close(fd);
        free(args);
        return -1;
    }
    return 0;
}

static int process_control_frame_now(const unsigned char *frame, size_t length)
{
    int rc;
    if (start_gateway() < 0) return -1;
    pthread_mutex_lock(&g_write_lock);
    rc = send_gateway_frame_locked(frame, length);
    pthread_mutex_unlock(&g_write_lock);
    return rc;
}

static int submit_write_job(bridge_write_job_t *job)
{
    int result;
    if (!job) { errno = EINVAL; return -1; }
    pthread_mutex_lock(&g_lock);
    if (!g_initialized || g_stopping || !g_writer_started || g_writer_stopping) {
        pthread_mutex_unlock(&g_lock);
        errno = ESHUTDOWN;
        goto fail;
    }
    if (g_write_queue_count >= GW_MAX_PENDING_WRITES) {
        pthread_mutex_unlock(&g_lock);
        errno = EAGAIN;
        goto fail;
    }
    job->next = NULL;
    if (g_write_queue_tail) g_write_queue_tail->next = job;
    else g_write_queue_head = job;
    g_write_queue_tail = job;
    g_write_queue_count++;
    pthread_cond_broadcast(&g_cond);
    while (!job->done)
        (void)pthread_cond_wait(&g_cond, &g_lock);
    result = job->result;
    pthread_mutex_unlock(&g_lock);
    free(job->packet);
    free(job->frame);
    free(job);
    return result;
fail:
    free(job->packet);
    free(job->frame);
    free(job);
    return -1;
}

static int dispatch_datagram(bridge_assoc_t *assoc,
                             const struct sockaddr_storage *client,
                             socklen_t client_len,
                             const unsigned char *packet, size_t packet_len)
{
    bridge_write_job_t *job;
    if (!assoc || !client || !packet || packet_len == 0U ||
        client_len > sizeof(struct sockaddr_storage)) {
        errno = EINVAL;
        return -1;
    }
    job = (bridge_write_job_t *)calloc(1, sizeof(*job));
    if (!job) return -1;
    job->packet = (unsigned char *)malloc(packet_len);
    if (!job->packet) { free(job); return -1; }
    memcpy(job->packet, packet, packet_len);
    job->packet_len = packet_len;
    job->assoc = assoc;
    memcpy(&job->client_addr, client, client_len);
    job->client_addr_len = client_len;
    return submit_write_job(job);
}

static int send_frame(const unsigned char *frame, size_t length)
{
    bridge_write_job_t *job;
    if (!frame || length == 0U || length > GW_MAX_FRAME) {
        errno = EINVAL;
        return -1;
    }
    job = (bridge_write_job_t *)calloc(1, sizeof(*job));
    if (!job) return -1;
    job->frame = (unsigned char *)malloc(length);
    if (!job->frame) { free(job); return -1; }
    memcpy(job->frame, frame, length);
    job->frame_len = length;
    return submit_write_job(job);
}

static void *gateway_writer_main(void *opaque)
{
    (void)opaque;
    for (;;) {
        bridge_write_job_t *job;
        int result;
        pthread_mutex_lock(&g_lock);
        while (!g_write_queue_head && !g_writer_stopping)
            (void)pthread_cond_wait(&g_cond, &g_lock);
        if (!g_write_queue_head && g_writer_stopping) {
            pthread_mutex_unlock(&g_lock);
            return NULL;
        }
        job = g_write_queue_head;
        g_write_queue_head = job->next;
        if (!g_write_queue_head) g_write_queue_tail = NULL;
        job->next = NULL;
        if (g_write_queue_count > 0U) g_write_queue_count--;
        pthread_mutex_unlock(&g_lock);

        if (job->frame)
            result = process_control_frame_now(job->frame, job->frame_len);
        else
            result = process_datagram_now(job->assoc, &job->client_addr,
                                          job->client_addr_len,
                                          job->packet, job->packet_len);

        pthread_mutex_lock(&g_lock);
        job->result = result;
        job->done = 1;
        pthread_cond_broadcast(&g_cond);
        pthread_mutex_unlock(&g_lock);
    }
}

static void maybe_send_keepalive(void)
{
    static const unsigned char keepalive[3] = {GW_KEEPALIVE, 0, 0};
    uint64_t now = now_ms();
    int due = 0;

    pthread_mutex_lock(&g_lock);
    if (!g_stopping && g_gateway_fd >= 0 && g_assoc_count > 0 &&
        now >= g_last_keepalive_ms &&
        now - g_last_keepalive_ms >= GW_KEEPALIVE_MS) {
        g_last_keepalive_ms = now;
        due = 1;
    }
    pthread_mutex_unlock(&g_lock);
    if (due) (void)send_frame(keepalive, sizeof(keepalive));
}

/*
 * Bind the UDP relay to the concrete local address of the accepted SOCKS
 * control connection. getsockname() on an accepted socket reports the
 * destination interface address even when the listener itself used a
 * wildcard bind; advertising loopback here would make remote UDP ASSOCIATE
 * clients send packets to their own loopback interface.
 */
static int create_udp_socket(int control_fd,
                            struct sockaddr_storage *bound,
                            socklen_t *bound_len)
{
    struct sockaddr_storage local;
    socklen_t local_len = sizeof(local);
    int fd;
    int flags;

    if (!bound || !bound_len ||
        getsockname(control_fd, (struct sockaddr *)&local, &local_len) < 0)
        return -1;

    if (local.ss_family == AF_INET) {
        struct sockaddr_in *address = (struct sockaddr_in *)&local;
        if (address->sin_addr.s_addr == htonl(INADDR_ANY)) {
            errno = EADDRNOTAVAIL;
            return -1;
        }
        address->sin_port = 0;
        local_len = sizeof(*address);
    } else if (local.ss_family == AF_INET6) {
        struct sockaddr_in6 *address = (struct sockaddr_in6 *)&local;
        if (IN6_IS_ADDR_UNSPECIFIED(&address->sin6_addr)) {
            errno = EADDRNOTAVAIL;
            return -1;
        }
        address->sin6_port = 0;
        local_len = sizeof(*address);
    } else {
        errno = EAFNOSUPPORT;
        return -1;
    }

    fd = socket(local.ss_family, SOCK_DGRAM, 0);
    if (fd < 0) return -1;

    if (local.ss_family == AF_INET6) {
        int one = 1;
        if (setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY,
                       &one, sizeof(one)) < 0) {
            close(fd);
            return -1;
        }
    }

    if (bind(fd, (struct sockaddr *)&local, local_len) < 0) {
        close(fd);
        return -1;
    }

    *bound_len = sizeof(*bound);
    memset(bound, 0, sizeof(*bound));
    if (getsockname(fd, (struct sockaddr *)bound, bound_len) < 0) {
        close(fd);
        return -1;
    }

    flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static void remove_association(bridge_assoc_t *assoc)
{
    bridge_assoc_t **link;
    size_t i;
    pthread_mutex_lock(&g_write_lock);
    pthread_mutex_lock(&g_lock);
    link = &g_associations;
    while (*link && *link != assoc) link = &(*link)->next;
    if (*link == assoc) {
        *link = assoc->next;
    }
    for (i = 0; i < GW_MAX_FLOWS; i++) {
        if (g_flows[i].used && g_flows[i].assoc == assoc) {
            /*
             * Keep the conid reserved until LRU reuse sends REBIND. The
             * association pointer is cleared so late replies are discarded
             * and cannot dereference a freed association object.
             */
            g_flows[i].assoc = NULL;
            g_flows[i].client_addr_len = 0;
            g_flows[i].last_used_ms = now_ms();
        }
    }
    pthread_mutex_unlock(&g_lock);
    pthread_mutex_unlock(&g_write_lock);
}

/* Keep the association counted until sockets are closed and FD slots released. */
static void finish_association_worker(void)
{
    pthread_mutex_lock(&g_lock);
    if (g_assoc_count > 0U) g_assoc_count--;
    pthread_cond_broadcast(&g_cond);
    pthread_mutex_unlock(&g_lock);
}

static void *association_worker_main(void *opaque)
{
    bridge_assoc_t *assoc = (bridge_assoc_t *)opaque;
    struct sockaddr_storage bound;
    socklen_t bound_len = 0;
    unsigned char reply[22] = {5, 0, 0, 1, 0, 0, 0, 0, 0, 0};
    size_t reply_len = 10U;
    unsigned char *buffer = NULL;
    int udp = -1;

    udp = create_udp_socket(assoc->control_fd, &bound, &bound_len);
    if (udp < 0) {
        reply[1] = 1;
        (void)write_control_reply(assoc->control_fd, reply, reply_len);
        goto done;
    }
    pthread_mutex_lock(&g_lock);
    assoc->udp_fd = udp;
    pthread_mutex_unlock(&g_lock);

    if (bound.ss_family == AF_INET) {
        const struct sockaddr_in *address =
            (const struct sockaddr_in *)&bound;
        reply[3] = 1;
        memcpy(reply + 4, &address->sin_addr, 4U);
        memcpy(reply + 8, &address->sin_port, 2U);
        reply_len = 10U;
    } else if (bound.ss_family == AF_INET6) {
        const struct sockaddr_in6 *address =
            (const struct sockaddr_in6 *)&bound;
        reply[3] = 4;
        memcpy(reply + 4, &address->sin6_addr, 16U);
        memcpy(reply + 20, &address->sin6_port, 2U);
        reply_len = 22U;
    } else {
        errno = EAFNOSUPPORT;
        goto done;
    }
    if (write_control_reply(assoc->control_fd, reply, reply_len) < 0)
        goto done;

    buffer = (unsigned char *)malloc(65535U);
    if (!buffer) goto done;

    while (1) {
        struct pollfd fds[2];
        int rc, stopping;
        pthread_mutex_lock(&g_lock);
        stopping = g_stopping;
        pthread_mutex_unlock(&g_lock);
        if (stopping) break;

        fds[0].fd = assoc->control_fd;
        fds[0].events = POLLIN;
        fds[0].revents = 0;
        fds[1].fd = udp;
        fds[1].events = POLLIN;
        fds[1].revents = 0;
        rc = poll(fds, 2, 1000);
        if (rc < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (fds[0].revents & (POLLHUP | POLLERR | POLLNVAL)) break;
        if (fds[0].revents & POLLIN) {
            unsigned char byte;
            ssize_t n = recv(assoc->control_fd, &byte, 1, MSG_DONTWAIT);
            if (n == 0 || n > 0) break;
            if (errno != EINTR && errno != EAGAIN && errno != EWOULDBLOCK)
                break;
        }
        if (fds[1].revents & (POLLERR | POLLHUP | POLLNVAL)) break;
        if (fds[1].revents & POLLIN) {
            unsigned int batch;
            for (batch = 0; batch < 32U; batch++) {
                struct sockaddr_storage client;
                socklen_t client_len = sizeof(client);
                ssize_t n = recvfrom(udp, buffer, 65535U, MSG_DONTWAIT,
                                     (struct sockaddr *)&client, &client_len);
                if (n > 0) {
                    if (!same_peer_ip(&assoc->peer_addr, assoc->peer_addr_len,
                                      &client, client_len))
                        continue;
                    (void)dispatch_datagram(assoc, &client, client_len,
                                            buffer, (size_t)n);
                    continue;
                }
                if (n < 0 && errno == EINTR) continue;
                if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
                    break;
                break;
            }
        }
        maybe_send_keepalive();
    }

done:
    free(buffer);
    remove_association(assoc);
    if (udp >= 0) close(udp);
    close(assoc->control_fd);
    {
        unsigned int slots = assoc->admission_slots;
        free(assoc);
        while (slots-- > 0U)
            ssh_core_release_client_slot();
    }
    finish_association_worker();
    return NULL;
}

int udpgw_bridge_init(const char *listen_host, unsigned int listen_port,
                      unsigned int udpgw_port)
{
    if (!listen_host || !*listen_host || listen_port == 0 ||
        listen_port > 65535U || udpgw_port > 65535U) {
        errno = EINVAL;
        return -1;
    }

    pthread_mutex_lock(&g_lock);
    snprintf(g_socks_host, sizeof(g_socks_host), "%s", listen_host);
    if (strcmp(g_socks_host, "0.0.0.0") == 0)
        snprintf(g_socks_host, sizeof(g_socks_host), "%s", "127.0.0.1");
    else if (strcmp(g_socks_host, "::") == 0)
        snprintf(g_socks_host, sizeof(g_socks_host), "%s", "::1");
    g_socks_port = (uint16_t)listen_port;
    g_udpgw_port = (uint16_t)udpgw_port;
    g_stopping = 0;
    g_initialized = 1;
    g_gateway_fd = -1;
    g_gateway_generation = 0;
    g_gateway_retry_after_ms = 0U;
    g_next_conid = 1;
    g_last_keepalive_ms = 0;
    g_reader_count = 0;
    g_assoc_count = 0;
    g_associations = NULL;
    memset(g_flows, 0, sizeof(g_flows));
    g_write_queue_head = NULL;
    g_write_queue_tail = NULL;
    g_write_queue_count = 0U;
    g_writer_stopping = 0;
    g_writer_started = 1;
    if (g_stop_eventfd >= 0) {
        close(g_stop_eventfd);
        g_stop_eventfd = -1;
    }
    g_stop_eventfd = eventfd(0U, EFD_CLOEXEC | EFD_NONBLOCK);
    if (g_stop_eventfd < 0) {
        int err = errno;
        g_writer_started = 0;
        g_writer_stopping = 1;
        g_initialized = 0;
        pthread_mutex_unlock(&g_lock);
        errno = err;
        return -1;
    }
    pthread_mutex_unlock(&g_lock);
    {
        int rc = start_joinable_worker(&g_writer_thread, gateway_writer_main, NULL);
        if (rc != 0) {
            pthread_mutex_lock(&g_lock);
            g_writer_started = 0;
            g_writer_stopping = 1;
            g_initialized = 0;
            if (g_stop_eventfd >= 0) {
                close(g_stop_eventfd);
                g_stop_eventfd = -1;
            }
            pthread_mutex_unlock(&g_lock);
            errno = rc;
            return -1;
        }
    }
    return 0;
}

/* Duplicate the accepted control socket; the SSH Owner then removes its copy
 * from epoll while this worker owns the UDP ASSOCIATE lifetime. */
int udpgw_bridge_start_association(int control_fd, int client_slot_limit)
{
    bridge_assoc_t *assoc;
    pthread_t thread;
    int duplicate_fd;
    struct sockaddr_storage peer_addr;
    socklen_t peer_addr_len = sizeof(peer_addr);

    if (control_fd < 0 || client_slot_limit < 1) {
        errno = EINVAL;
        return -1;
    }
    memset(&peer_addr, 0, sizeof(peer_addr));
    if (getpeername(control_fd, (struct sockaddr *)&peer_addr,
                    &peer_addr_len) < 0)
        return -1;
    if ((peer_addr.ss_family == AF_INET &&
         peer_addr_len < sizeof(struct sockaddr_in)) ||
        (peer_addr.ss_family == AF_INET6 &&
         peer_addr_len < sizeof(struct sockaddr_in6)) ||
        (peer_addr.ss_family != AF_INET && peer_addr.ss_family != AF_INET6)) {
        errno = EAFNOSUPPORT;
        return -1;
    }

    /*
     * The accepted TCP control connection already owns one admission slot.
     * Reserve another for the UDP relay socket before creating any additional
     * descriptor. On success, ownership of both slots transfers to the worker.
     */
    if (!ssh_core_reserve_client_slot(client_slot_limit)) {
        errno = EMFILE;
        return -1;
    }

    duplicate_fd = dup(control_fd);
    if (duplicate_fd < 0) {
        ssh_core_release_client_slot();
        return -1;
    }
    set_tcp_nodelay(duplicate_fd);

    assoc = (bridge_assoc_t *)calloc(1, sizeof(*assoc));
    if (!assoc) {
        close(duplicate_fd);
        ssh_core_release_client_slot();
        return -1;
    }
    assoc->control_fd = duplicate_fd;
    assoc->udp_fd = -1;
    assoc->admission_slots = 2U;
    memcpy(&assoc->peer_addr, &peer_addr, peer_addr_len);
    assoc->peer_addr_len = peer_addr_len;

    pthread_mutex_lock(&g_lock);
    if (!g_initialized || g_stopping || g_udpgw_port == 0 ||
        g_assoc_count >= GW_MAX_ASSOC) {
        pthread_mutex_unlock(&g_lock);
        ssh_core_release_client_slot();
        close(duplicate_fd);
        free(assoc);
        errno = EBUSY;
        return -1;
    }
    assoc->next = g_associations;
    g_associations = assoc;
    g_assoc_count++;
    pthread_mutex_unlock(&g_lock);

    if (start_detached_worker(&thread, association_worker_main, assoc) != 0) {
        remove_association(assoc);
        close(duplicate_fd);
        free(assoc);
        /* Only the additional UDP slot was reserved here; the caller retains
         * the original accepted-control slot after this function fails. */
        ssh_core_release_client_slot();
        finish_association_worker();
        return -1;
    }
    return 0;
}

void udpgw_bridge_stop(void)
{
    bridge_assoc_t *assoc;
    int gateway_fd;

    /*
     * Keep the gateway descriptor lifecycle serialized with the reader's
     * shutdown/close path. The lock order matches dispatch and reader cleanup
     * (g_write_lock -> g_lock), preventing shutdown() from targeting an FD
     * number which the reader has already closed and the OS has reused.
     */
    pthread_mutex_lock(&g_write_lock);
    pthread_mutex_lock(&g_lock);
    if (!g_initialized) {
        pthread_mutex_unlock(&g_lock);
        pthread_mutex_unlock(&g_write_lock);
        return;
    }
    g_stopping = 1;
    signal_stop_eventfd(g_stop_eventfd);
    for (assoc = g_associations; assoc; assoc = assoc->next)
        (void)shutdown(assoc->control_fd, SHUT_RDWR);
    gateway_fd = g_gateway_fd;
    g_gateway_fd = -1;
    g_gateway_retry_after_ms = 0U;
    g_writer_stopping = 1;
    pthread_cond_broadcast(&g_cond);
    pthread_mutex_unlock(&g_lock);
    if (gateway_fd >= 0) (void)shutdown(gateway_fd, SHUT_RDWR);
    pthread_mutex_unlock(&g_write_lock);

    if (g_writer_started) {
        int join_rc = pthread_join(g_writer_thread, NULL);
        if (join_rc != 0) {
            errno = join_rc;
            /* Keep bridge state intact if the writer cannot be joined safely. */
            return;
        }
    }

    pthread_mutex_lock(&g_lock);
    while (g_assoc_count > 0 || g_reader_count > 0)
        pthread_cond_wait(&g_cond, &g_lock);
    if (g_stop_eventfd >= 0) {
        close(g_stop_eventfd);
        g_stop_eventfd = -1;
    }
    memset(g_flows, 0, sizeof(g_flows));
    g_associations = NULL;
    g_write_queue_head = NULL;
    g_write_queue_tail = NULL;
    g_write_queue_count = 0U;
    g_writer_started = 0;
    g_writer_stopping = 0;
    g_initialized = 0;
    pthread_mutex_unlock(&g_lock);
}
