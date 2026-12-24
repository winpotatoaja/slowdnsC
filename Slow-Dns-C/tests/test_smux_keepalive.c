#define _POSIX_C_SOURCE 200809L
#include "smux_session.h"
#include "smux_v2.h"

#include <assert.h>
#include <errno.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

typedef struct {
    int fd;
} socket_transport;

typedef struct {
    int fd;
    atomic_int stop;
} peer_job;

static int socket_read(void *ctx, void *buffer, size_t capacity,
                       size_t *read_len) {
    socket_transport *transport = (socket_transport *)ctx;
    ssize_t n;
    do {
        n = read(transport->fd, buffer, capacity);
    } while (n < 0 && errno == EINTR);
    if (n <= 0)
        return -1;
    *read_len = (size_t)n;
    return 0;
}

static int socket_write(void *ctx, const void *buffer, size_t length) {
    socket_transport *transport = (socket_transport *)ctx;
    const uint8_t *p = (const uint8_t *)buffer;
    size_t offset = 0u;
    while (offset < length) {
        ssize_t n = write(transport->fd, p + offset, length - offset);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            return -1;
        offset += (size_t)n;
    }
    return 0;
}

static void socket_shutdown(void *ctx) {
    socket_transport *transport = (socket_transport *)ctx;
    if (transport != NULL && transport->fd >= 0)
        (void)shutdown(transport->fd, SHUT_RDWR);
}

static void socket_close(void *ctx) {
    socket_transport *transport = (socket_transport *)ctx;
    if (transport == NULL)
        return;
    if (transport->fd >= 0)
        close(transport->fd);
    free(transport);
}

static const sd_smux_transport_ops socket_ops = {
    socket_read,
    socket_write,
    socket_shutdown,
    socket_close
};

static void sleep_ms(long milliseconds) {
    struct timespec delay;
    delay.tv_sec = milliseconds / 1000;
    delay.tv_nsec = (milliseconds % 1000) * 1000000L;
    while (nanosleep(&delay, &delay) != 0 && errno == EINTR) { }
}

static sd_smux_session *open_session(int sockets[2]) {
    socket_transport *transport;
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0);
    transport = (socket_transport *)calloc(1u, sizeof(*transport));
    assert(transport != NULL);
    transport->fd = sockets[0];
    {
        sd_smux_session *session =
            sd_smux_session_open_transport(transport, &socket_ops, 0u);
        assert(session != NULL);
        return session;
    }
}

static void *send_peer_nops(void *opaque) {
    static const uint8_t nop[SD_SMUX_HEADER_SIZE] = {
        SD_SMUX_VERSION, SD_SMUX_CMD_NOP, 0, 0, 0, 0, 0, 0
    };
    peer_job *job = (peer_job *)opaque;
    while (!atomic_load(&job->stop)) {
        size_t offset = 0u;
        while (offset < sizeof(nop)) {
            ssize_t n = write(job->fd, nop + offset, sizeof(nop) - offset);
            if (n < 0 && errno == EINTR)
                continue;
            if (n <= 0)
                return NULL;
            offset += (size_t)n;
        }
        sleep_ms(20);
    }
    return NULL;
}

static void test_idle_peer_times_out(void) {
    int sockets[2];
    unsigned int elapsed;
    sd_smux_session *session = open_session(sockets);

    for (elapsed = 0u; elapsed < 2000u; elapsed += 10u) {
        if (sd_smux_session_is_closed(session))
            break;
        sleep_ms(10);
    }
    assert(sd_smux_session_is_closed(session));
    sd_smux_session_close(session);
    close(sockets[1]);
}

static void test_active_peer_stays_open(void) {
    int sockets[2];
    peer_job job;
    pthread_t thread;
    sd_smux_session *session = open_session(sockets);

    job.fd = sockets[1];
    atomic_init(&job.stop, 0);
    assert(pthread_create(&thread, NULL, send_peer_nops, &job) == 0);
    sleep_ms(650);
    assert(!sd_smux_session_is_closed(session));

    atomic_store(&job.stop, 1);
    assert(pthread_join(thread, NULL) == 0);
    sd_smux_session_close(session);
    close(sockets[1]);
}

int main(void) {
    test_idle_peer_times_out();
    test_active_peer_stays_open();
    puts("smux v2 keepalive interval and idle timeout: PASS");
    return 0;
}
