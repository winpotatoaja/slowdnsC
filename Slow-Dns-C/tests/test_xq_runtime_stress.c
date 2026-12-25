#define _GNU_SOURCE
#include "xq_tunnel.h"

#include <arpa/inet.h>
#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define STRESS_PATHS 4u
#define STRESS_INJECTORS 4u
#define STRESS_DGRAM_SIZE 4096u
#define STRESS_RECOVERY_EVENTS 1400u
#define STRESS_SHUTDOWN_EVENTS 2400u

typedef struct mock_dns {
    int fd[2];
    pthread_t thread;
    pthread_mutex_t lock;
    atomic_int stop;
    atomic_int respond;
    uint32_t counts[65536];
    uint16_t unique_ids[64];
    size_t unique_count;
} mock_dns;

typedef struct inject_job {
    sd_xq_tunnel *tunnel;
    size_t path_index;
    size_t event_limit;
    uint8_t payload[STRESS_DGRAM_SIZE];
} inject_job;

static uint64_t monotonic_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        return 0u;
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

static void sleep_ms(unsigned int milliseconds) {
    struct timespec ts;
    ts.tv_sec = (time_t)(milliseconds / 1000u);
    ts.tv_nsec = (long)(milliseconds % 1000u) * 1000000L;
    while (nanosleep(&ts, &ts) != 0 && errno == EINTR) {
    }
}

static void *mock_dns_main(void *opaque) {
    mock_dns *mock = (mock_dns *)opaque;
    struct pollfd descriptors[2];

    descriptors[0].fd = mock->fd[0];
    descriptors[0].events = POLLIN;
    descriptors[1].fd = mock->fd[1];
    descriptors[1].events = POLLIN;

    while (!atomic_load(&mock->stop)) {
        int ready = poll(descriptors, 2u, 50);
        size_t i;
        if (ready <= 0)
            continue;
        for (i = 0u; i < 2u; ++i) {
            uint8_t query[2048];
            struct sockaddr_storage peer;
            socklen_t peer_len = sizeof(peer);
            ssize_t received;
            uint16_t dns_id;
            int should_reply = 0;

            if ((descriptors[i].revents & POLLIN) == 0)
                continue;
            received = recvfrom(mock->fd[i], query, sizeof(query), 0,
                                (struct sockaddr *)&peer, &peer_len);
            if (received < 2)
                continue;
            dns_id = (uint16_t)(((uint16_t)query[0] << 8) | query[1]);

            pthread_mutex_lock(&mock->lock);
            if (mock->counts[dns_id] != UINT32_MAX)
                ++mock->counts[dns_id];
            if (mock->counts[dns_id] == 1u) {
                if (mock->unique_count <
                    sizeof(mock->unique_ids) / sizeof(mock->unique_ids[0]))
                    mock->unique_ids[mock->unique_count++] = dns_id;
                should_reply = atomic_load(&mock->respond);
            }
            pthread_mutex_unlock(&mock->lock);

            if (should_reply) {
                uint8_t response[12] = {0};
                response[0] = query[0];
                response[1] = query[1];
                response[2] = 0x81u;
                response[3] = 0x80u;
                (void)sendto(mock->fd[i], response, sizeof(response), 0,
                             (struct sockaddr *)&peer, peer_len);
            }
        }
    }
    return NULL;
}

static int mock_dns_start(mock_dns *mock, unsigned int *port_out) {
    size_t i;
    struct sockaddr_in address;
    socklen_t address_len;

    memset(mock, 0, sizeof(*mock));
    mock->fd[0] = -1;
    mock->fd[1] = -1;
    if (pthread_mutex_init(&mock->lock, NULL) != 0)
        return -1;
    atomic_init(&mock->stop, 0);
    atomic_init(&mock->respond, 1);

    for (i = 0u; i < 2u; ++i) {
        mock->fd[i] = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        if (mock->fd[i] < 0)
            return -1;
        memset(&address, 0, sizeof(address));
        address.sin_family = AF_INET;
        address.sin_addr.s_addr = htonl(0x7f000001u + (uint32_t)i);
        address.sin_port = htons(i == 0u ? 0u : (uint16_t)*port_out);
        if (bind(mock->fd[i], (struct sockaddr *)&address,
                 sizeof(address)) != 0)
            return -1;
        if (i == 0u) {
            address_len = sizeof(address);
            if (getsockname(mock->fd[i], (struct sockaddr *)&address,
                            &address_len) != 0)
                return -1;
            *port_out = (unsigned int)ntohs(address.sin_port);
        }
    }

    if (pthread_create(&mock->thread, NULL, mock_dns_main, mock) != 0)
        return -1;
    return 0;
}

static void mock_dns_stop(mock_dns *mock) {
    size_t i;
    if (mock == NULL)
        return;
    atomic_store(&mock->stop, 1);
    if (mock->thread != (pthread_t)0)
        (void)pthread_join(mock->thread, NULL);
    for (i = 0u; i < 2u; ++i) {
        if (mock->fd[i] >= 0)
            close(mock->fd[i]);
    }
    (void)pthread_mutex_destroy(&mock->lock);
}

static size_t mock_unique_count(mock_dns *mock) {
    size_t value;
    pthread_mutex_lock(&mock->lock);
    value = mock->unique_count;
    pthread_mutex_unlock(&mock->lock);
    return value;
}

static int mock_unique_id_at(mock_dns *mock, size_t index,
                             uint16_t *dns_id_out) {
    int found = 0;
    pthread_mutex_lock(&mock->lock);
    if (index < mock->unique_count) {
        *dns_id_out = mock->unique_ids[index];
        found = 1;
    }
    pthread_mutex_unlock(&mock->lock);
    return found;
}

static uint32_t mock_id_count(mock_dns *mock, uint16_t dns_id) {
    uint32_t value;
    pthread_mutex_lock(&mock->lock);
    value = mock->counts[dns_id];
    pthread_mutex_unlock(&mock->lock);
    return value;
}

static int wait_for_unique_ids(mock_dns *mock, size_t wanted,
                               unsigned int timeout_ms) {
    uint64_t deadline = monotonic_ms() + timeout_ms;
    while (monotonic_ms() < deadline) {
        if (mock_unique_count(mock) >= wanted)
            return 1;
        sleep_ms(10u);
    }
    return mock_unique_count(mock) >= wanted;
}

static int wait_for_id_copies(mock_dns *mock, uint16_t dns_id,
                              uint32_t wanted, unsigned int timeout_ms) {
    uint64_t deadline = monotonic_ms() + timeout_ms;
    while (monotonic_ms() < deadline) {
        if (mock_id_count(mock, dns_id) >= wanted)
            return 1;
        sleep_ms(10u);
    }
    return mock_id_count(mock, dns_id) >= wanted;
}

static int wait_for_path_count(sd_xq_tunnel *tunnel, size_t wanted,
                               unsigned int timeout_ms) {
    uint64_t deadline = monotonic_ms() + timeout_ms;
    while (monotonic_ms() < deadline) {
        if (sd_xq_test_paths_seen(tunnel) >= wanted)
            return 1;
        sleep_ms(5u);
    }
    return sd_xq_test_paths_seen(tunnel) >= wanted;
}

static int wait_for_expiry(sd_xq_tunnel *tunnel, uint64_t wanted,
                           unsigned int timeout_ms) {
    uint64_t deadline = monotonic_ms() + timeout_ms;
    while (monotonic_ms() < deadline) {
        if (sd_xq_test_expired_requests(tunnel) >= wanted)
            return 1;
        sleep_ms(10u);
    }
    return sd_xq_test_expired_requests(tunnel) >= wanted;
}

static void *inject_main(void *opaque) {
    inject_job *job = (inject_job *)opaque;
    size_t i;
    for (i = 0u; i < job->event_limit; ++i) {
        int result = sd_xq_test_enqueue_rx(job->tunnel, job->path_index,
                                            job->payload,
                                            sizeof(job->payload));
        if (result != 1)
            break;
    }
    return NULL;
}

static int spawn_injectors(sd_xq_tunnel *tunnel, size_t event_limit,
                           inject_job jobs[STRESS_INJECTORS],
                           pthread_t threads[STRESS_INJECTORS],
                           size_t *created_out) {
    size_t i;
    *created_out = 0u;
    for (i = 0u; i < STRESS_INJECTORS; ++i) {
        memset(&jobs[i], 0, sizeof(jobs[i]));
        jobs[i].tunnel = tunnel;
        jobs[i].path_index = i;
        jobs[i].event_limit = event_limit;
        jobs[i].payload[0] = 0xeeu;
        jobs[i].payload[1] = 0xeeu;
        if (pthread_create(&threads[i], NULL, inject_main, &jobs[i]) != 0)
            return -1;
        ++*created_out;
    }
    return 0;
}

static int join_injectors(pthread_t threads[STRESS_INJECTORS],
                          size_t created_count) {
    size_t i;
    for (i = 0u; i < created_count; ++i) {
        struct timespec deadline;
        int result;
        if (clock_gettime(CLOCK_REALTIME, &deadline) != 0)
            return -1;
        deadline.tv_sec += 10;
        result = pthread_timedjoin_np(threads[i], NULL, &deadline);
        if (result != 0)
            return -1;
    }
    return 0;
}

static int wait_for_queue_saturation(sd_xq_tunnel *tunnel,
                                     unsigned int timeout_ms) {
    uint64_t deadline = monotonic_ms() + timeout_ms;
    while (monotonic_ms() < deadline) {
        size_t queued = sd_xq_test_rx_queue_bytes(tunnel);
        size_t waiters = sd_xq_test_rx_waiters(tunnel);
        if (waiters != 0u &&
            queued >= SD_XQ_TEST_DNS_QUEUE_LIMIT - 8192u &&
            queued <= SD_XQ_TEST_DNS_QUEUE_LIMIT)
            return 1;
        sleep_ms(5u);
    }
    return 0;
}

static int wait_for_queue_drain(sd_xq_tunnel *tunnel,
                                unsigned int timeout_ms) {
    uint64_t deadline = monotonic_ms() + timeout_ms;
    while (monotonic_ms() < deadline) {
        if (sd_xq_test_rx_queue_bytes(tunnel) == 0u &&
            sd_xq_test_rx_waiters(tunnel) == 0u)
            return 1;
        sleep_ms(10u);
    }
    return sd_xq_test_rx_queue_bytes(tunnel) == 0u &&
           sd_xq_test_rx_waiters(tunnel) == 0u;
}

int main(void) {
    mock_dns mock;
    sd_xq_tunnel *tunnel = NULL;
    sd_io io;
    unsigned int port = 0u;
    char port_text[8];
    uint8_t path_probe[12] = {
        0xffu, 0xffu, 0x81u, 0x80u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u
    };
    uint8_t first_write[128];
    uint8_t second_write[128];
    uint16_t second_dns_id = 0u;
    int mock_started = 0;
    int result = 1;
    inject_job jobs[STRESS_INJECTORS];
    pthread_t threads[STRESS_INJECTORS];
    size_t created = 0u;

    memset(&mock, 0, sizeof(mock));
    mock.fd[0] = -1;
    mock.fd[1] = -1;
    memset(first_write, 0x41, sizeof(first_write));
    memset(second_write, 0x42, sizeof(second_write));

    if (mock_dns_start(&mock, &port) != 0) {
        fprintf(stderr, "FAIL: could not start local dual-address DNS responder\n");
        goto done;
    }
    mock_started = 1;
    (void)snprintf(port_text, sizeof(port_text), "%u", port);
    if (setenv("SD_XQ_TEST_DNS_PORT", port_text, 1) != 0) {
        fprintf(stderr, "FAIL: could not configure test DNS port\n");
        goto done;
    }

    tunnel = sd_xq_tunnel_open("127.0.0.1,127.0.0.2",
                               "stress.example", "1FT5", 2u, 1200u);
    if (tunnel == NULL) {
        fprintf(stderr, "FAIL: runtime open against local resolver failed\n");
        goto done;
    }
    if (sd_xq_tunnel_path_count(tunnel) != STRESS_PATHS) {
        fprintf(stderr, "FAIL: expected four persistent resolver paths\n");
        goto done;
    }

    for (size_t i = 0u; i < STRESS_PATHS; ++i) {
        if (sd_xq_test_enqueue_rx(tunnel, i, path_probe,
                                  sizeof(path_probe)) != 1) {
            fprintf(stderr, "FAIL: could not prime resolver path %zu\n", i);
            goto done;
        }
    }
    if (!wait_for_path_count(tunnel, STRESS_PATHS, 2000u)) {
        fprintf(stderr, "FAIL: concurrent resolver paths did not all become active\n");
        goto done;
    }

    io = sd_xq_tunnel_io(tunnel);
    if (io.write(io.ctx, first_write, sizeof(first_write)) !=
        (ssize_t)sizeof(first_write) ||
        io.write(io.ctx, second_write, sizeof(second_write)) !=
        (ssize_t)sizeof(second_write)) {
        fprintf(stderr, "FAIL: integrated runtime write failed: %s\n",
                sd_xq_tunnel_last_error(tunnel));
        goto done;
    }
    if (!wait_for_unique_ids(&mock, 2u, 2500u) ||
        !mock_unique_id_at(&mock, 1u, &second_dns_id)) {
        fprintf(stderr, "FAIL: mock resolver did not observe two independent DNS transactions\n");
        goto done;
    }
    if (!wait_for_id_copies(&mock, second_dns_id, STRESS_PATHS, 1800u)) {
        fprintf(stderr, "FAIL: resolver fallback did not fan the pending transaction across four paths\n");
        goto done;
    }
    if (!wait_for_expiry(tunnel, 1u, 2500u)) {
        fprintf(stderr, "FAIL: pending DNS transaction did not expire and release its correlation\n");
        goto done;
    }
    printf("PASS: four resolver paths, DNS timeout, and paced fallback copies\n");

    atomic_store(&mock.respond, 0);
    if (!wait_for_queue_drain(tunnel, 2000u)) {
        fprintf(stderr, "FAIL: receive queue did not drain before saturation phase\n");
        goto done;
    }

    sd_xq_test_pause_receiver(tunnel, 1);
    if (spawn_injectors(tunnel, STRESS_RECOVERY_EVENTS, jobs, threads,
                        &created) != 0 ||
        !wait_for_queue_saturation(tunnel, 5000u)) {
        fprintf(stderr, "FAIL: concurrent producers did not hit the 4 MiB backpressure boundary\n");
        sd_xq_test_pause_receiver(tunnel, 0);
        (void)sd_xq_tunnel_shutdown(tunnel);
        (void)join_injectors(threads, created);
        created = 0u;
        goto done;
    }
    printf("PASS: receive queue saturated at %zu bytes with %zu blocked producers\n",
           sd_xq_test_rx_queue_bytes(tunnel),
           sd_xq_test_rx_waiters(tunnel));

    sd_xq_test_pause_receiver(tunnel, 0);
    if (join_injectors(threads, created) != 0 ||
        !wait_for_queue_drain(tunnel, 10000u)) {
        fprintf(stderr, "FAIL: queue did not recover after dispatcher resumed\n");
        (void)sd_xq_tunnel_shutdown(tunnel);
        created = 0u;
        goto done;
    }
    created = 0u;
    printf("PASS: dispatcher resumed and drained detached plus queued events\n");

    sd_xq_test_pause_receiver(tunnel, 1);
    if (spawn_injectors(tunnel, STRESS_SHUTDOWN_EVENTS, jobs, threads,
                        &created) != 0 ||
        !wait_for_queue_saturation(tunnel, 5000u)) {
        fprintf(stderr, "FAIL: could not recreate blocked-producer shutdown condition\n");
        sd_xq_test_pause_receiver(tunnel, 0);
        (void)sd_xq_tunnel_shutdown(tunnel);
        (void)join_injectors(threads, created);
        created = 0u;
        goto done;
    }

    sd_xq_tunnel_shutdown(tunnel);
    if (join_injectors(threads, created) != 0) {
        fprintf(stderr, "FAIL: shutdown did not release blocked queue producers\n");
        created = 0u;
        goto done;
    }
    created = 0u;
    sd_xq_tunnel_close(tunnel);
    tunnel = NULL;
    printf("PASS: shutdown released backpressured producers and runtime workers\n");

    result = 0;

done:
    if (created != 0u && tunnel != NULL) {
        (void)sd_xq_tunnel_shutdown(tunnel);
        (void)join_injectors(threads, created);
        created = 0u;
    }
    if (tunnel != NULL)
        sd_xq_tunnel_close(tunnel);
    if (mock_started)
        mock_dns_stop(&mock);
    (void)unsetenv("SD_XQ_TEST_DNS_PORT");
    if (result == 0)
        puts("ENGINEB_XQ_RUNTIME_STRESS_OK");
    return result;
}
