#define _POSIX_C_SOURCE 200809L

#include "engineb_xq_session.h"

#include "noise.h"
#include "xq_tunnel.h"

#include <errno.h>
#include <openssl/crypto.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

typedef struct sd_engineb_xq_transport {
    sd_xq_tunnel *tunnel;
    sd_noise noise;
} sd_engineb_xq_transport;

typedef struct sd_engineb_handshake_job {
    sd_engineb_xq_transport *transport;
    sd_io xq_io;
    uint8_t server_public_key[32];
    uint8_t client_private_key[32];
    int use_kk;
    int result;
    int done;
    pthread_mutex_t lock;
    pthread_cond_t changed;
} sd_engineb_handshake_job;

static int sd_engineb_noise_transport_read(void *ctx, void *buffer,
                                           size_t capacity,
                                           size_t *read_len) {
    sd_engineb_xq_transport *transport = (sd_engineb_xq_transport *)ctx;
    if (transport == NULL || read_len == NULL)
        return -1;
    return sd_noise_read(&transport->noise, buffer, capacity, read_len);
}

static int sd_engineb_noise_transport_write(void *ctx,
                                            const void *buffer,
                                            size_t length) {
    sd_engineb_xq_transport *transport = (sd_engineb_xq_transport *)ctx;
    if (transport == NULL)
        return -1;
    return sd_noise_write(&transport->noise, buffer, length);
}

static void sd_engineb_noise_transport_shutdown(void *ctx) {
    sd_engineb_xq_transport *transport = (sd_engineb_xq_transport *)ctx;
    if (transport != NULL && transport->tunnel != NULL)
        sd_xq_tunnel_shutdown(transport->tunnel);
}

static void sd_engineb_noise_transport_close(void *ctx) {
    sd_engineb_xq_transport *transport = (sd_engineb_xq_transport *)ctx;
    if (transport == NULL)
        return;
    sd_noise_clear(&transport->noise);
    if (transport->tunnel != NULL)
        sd_xq_tunnel_close(transport->tunnel);
    free(transport);
}

static void *sd_engineb_handshake_worker(void *context) {
    sd_engineb_handshake_job *job = (sd_engineb_handshake_job *)context;
    int result;

    if (job->use_kk) {
        result = sd_noise_client_handshake_kk(
            &job->transport->noise, &job->xq_io,
            job->server_public_key, job->client_private_key);
    } else {
        result = sd_noise_client_handshake(
            &job->transport->noise, &job->xq_io,
            job->server_public_key);
    }

    pthread_mutex_lock(&job->lock);
    job->result = result;
    job->done = 1;
    pthread_cond_broadcast(&job->changed);
    pthread_mutex_unlock(&job->lock);
    return NULL;
}

/*
 * Noise handshake reads block on the XQ stream. Run the handshake in a
 * controlled worker so a deadline can shut down the XQ tunnel, wake the read,
 * and join the worker before the transport or key buffers are released.
 */
static int sd_engineb_run_handshake(
    sd_engineb_xq_transport *transport,
    const sd_io *xq_io,
    const uint8_t server_public_key[32],
    const uint8_t *client_private_key,
    int use_kk,
    unsigned int timeout_ms) {
    sd_engineb_handshake_job job;
    struct timespec deadline;
    pthread_t worker;
    int mutex_ready = 0;
    int cond_ready = 0;
    int worker_started = 0;
    int timed_out = 0;
    int wait_failed = 0;
    int wait_result = 0;
    int join_result;
    int result = -1;

    if (transport == NULL || xq_io == NULL || server_public_key == NULL ||
        (use_kk && client_private_key == NULL) ||
        timeout_ms == 0u ||
        timeout_ms > SD_ENGINEB_NOISE_HANDSHAKE_MAX_TIMEOUT_MS)
        return -1;

    memset(&job, 0, sizeof(job));
    job.transport = transport;
    job.xq_io = *xq_io;
    job.use_kk = use_kk;
    job.result = -1;
    memcpy(job.server_public_key, server_public_key,
           sizeof(job.server_public_key));
    if (use_kk) {
        memcpy(job.client_private_key, client_private_key,
               sizeof(job.client_private_key));
    }

    if (pthread_mutex_init(&job.lock, NULL) != 0)
        goto done;
    mutex_ready = 1;
    if (pthread_cond_init(&job.changed, NULL) != 0)
        goto done;
    cond_ready = 1;

    if (clock_gettime(CLOCK_REALTIME, &deadline) != 0)
        goto done;
    deadline.tv_sec += (time_t)(timeout_ms / 1000u);
    deadline.tv_nsec += (long)(timeout_ms % 1000u) * 1000000L;
    if (deadline.tv_nsec >= 1000000000L) {
        deadline.tv_sec++;
        deadline.tv_nsec -= 1000000000L;
    }

    if (pthread_create(&worker, NULL, sd_engineb_handshake_worker, &job) != 0)
        goto done;
    worker_started = 1;

    pthread_mutex_lock(&job.lock);
    while (!job.done) {
        wait_result = pthread_cond_timedwait(
            &job.changed, &job.lock, &deadline);
        if (wait_result == ETIMEDOUT) {
            if (!job.done)
                timed_out = 1;
            break;
        }
        if (wait_result != 0) {
            wait_failed = 1;
            break;
        }
    }
    if (job.done)
        result = job.result;
    pthread_mutex_unlock(&job.lock);

    if (timed_out || wait_failed)
        sd_xq_tunnel_shutdown(transport->tunnel);

    join_result = pthread_join(worker, NULL);
    worker_started = 0;
    if (join_result != 0) {
        result = -1;
        goto done;
    }

    if (timed_out) {
        fprintf(stderr,
                "Engine B Noise %s handshake timed out after %u ms; XQ read was cancelled.\n",
                use_kk ? "KK" : "NK", timeout_ms);
        result = -2;
    } else if (wait_failed) {
        fprintf(stderr, "Engine B Noise handshake wait failed: %s\n",
                strerror(wait_result));
        result = -1;
    } else {
        result = job.result;
    }

done:
    if (worker_started) {
        sd_xq_tunnel_shutdown(transport->tunnel);
        (void)pthread_join(worker, NULL);
    }
    if (cond_ready)
        pthread_cond_destroy(&job.changed);
    if (mutex_ready)
        pthread_mutex_destroy(&job.lock);
    OPENSSL_cleanse(job.server_public_key, sizeof(job.server_public_key));
    OPENSSL_cleanse(job.client_private_key, sizeof(job.client_private_key));
    return result;
}

static sd_smux_session *sd_engineb_xq_session_open_internal(
    const char *resolvers_csv,
    const char *domain_suffix,
    const uint8_t server_noise_public_key[32],
    const uint8_t *client_static_private_key,
    int use_kk,
    const char *qtype_label,
    unsigned int paths_per_resolver,
    unsigned int dns_timeout_ms,
    unsigned int noise_handshake_timeout_ms) {
    static const sd_smux_transport_ops transport_ops = {
        sd_engineb_noise_transport_read,
        sd_engineb_noise_transport_write,
        sd_engineb_noise_transport_shutdown,
        sd_engineb_noise_transport_close
    };
    sd_engineb_xq_transport *transport;
    sd_io xq_io;
    sd_smux_session *session;
    int handshake_result;

    if (resolvers_csv == NULL || domain_suffix == NULL ||
        server_noise_public_key == NULL || qtype_label == NULL ||
        (use_kk && client_static_private_key == NULL) ||
        noise_handshake_timeout_ms == 0u ||
        noise_handshake_timeout_ms >
            SD_ENGINEB_NOISE_HANDSHAKE_MAX_TIMEOUT_MS)
        return NULL;

    transport = (sd_engineb_xq_transport *)calloc(1, sizeof(*transport));
    if (transport == NULL)
        return NULL;

    transport->tunnel = sd_xq_tunnel_open(
        resolvers_csv, domain_suffix, qtype_label,
        paths_per_resolver, dns_timeout_ms);
    if (transport->tunnel == NULL) {
        free(transport);
        return NULL;
    }

    xq_io = sd_xq_tunnel_io(transport->tunnel);
    handshake_result = sd_engineb_run_handshake(
        transport, &xq_io, server_noise_public_key,
        client_static_private_key, use_kk, noise_handshake_timeout_ms);
    if (handshake_result != 0) {
        const char *detail = sd_xq_tunnel_last_error(transport->tunnel);
        if (handshake_result != -2) {
            fprintf(stderr, "Engine B Noise %s over XQ failed: %s\n",
                    use_kk ? "KK" : "NK",
                    detail != NULL && detail[0] != '\0'
                        ? detail : "transport ended or responder authentication failed");
        }
        sd_noise_clear(&transport->noise);
        sd_xq_tunnel_close(transport->tunnel);
        free(transport);
        return NULL;
    }

    /*
     * The generic smux constructor takes ownership of transport on success
     * and on every failure path. Its reader and writer are Noise records
     * carried by the Engine B XQ byte stream rather than the legacy KCP path.
     */
    session = sd_smux_session_open_transport(transport, &transport_ops, 0u);
    return session;
}

sd_smux_session *sd_engineb_xq_session_open_with_timeout(
    const char *resolvers_csv,
    const char *domain_suffix,
    const uint8_t server_noise_public_key[32],
    const char *qtype_label,
    unsigned int paths_per_resolver,
    unsigned int dns_timeout_ms,
    unsigned int noise_handshake_timeout_ms) {
    return sd_engineb_xq_session_open_internal(
        resolvers_csv, domain_suffix, server_noise_public_key,
        NULL, 0, qtype_label, paths_per_resolver, dns_timeout_ms,
        noise_handshake_timeout_ms);
}

sd_smux_session *sd_engineb_xq_session_open(
    const char *resolvers_csv,
    const char *domain_suffix,
    const uint8_t server_noise_public_key[32],
    const char *qtype_label,
    unsigned int paths_per_resolver,
    unsigned int dns_timeout_ms) {
    return sd_engineb_xq_session_open_with_timeout(
        resolvers_csv, domain_suffix, server_noise_public_key,
        qtype_label, paths_per_resolver, dns_timeout_ms,
        SD_ENGINEB_NOISE_HANDSHAKE_DEFAULT_TIMEOUT_MS);
}

sd_smux_session *sd_engineb_xq_session_open_kk_with_timeout(
    const char *resolvers_csv,
    const char *domain_suffix,
    const uint8_t server_noise_public_key[32],
    const uint8_t client_static_private_key[32],
    const char *qtype_label,
    unsigned int paths_per_resolver,
    unsigned int dns_timeout_ms,
    unsigned int noise_handshake_timeout_ms) {
    return sd_engineb_xq_session_open_internal(
        resolvers_csv, domain_suffix, server_noise_public_key,
        client_static_private_key, 1, qtype_label,
        paths_per_resolver, dns_timeout_ms, noise_handshake_timeout_ms);
}

sd_smux_session *sd_engineb_xq_session_open_kk(
    const char *resolvers_csv,
    const char *domain_suffix,
    const uint8_t server_noise_public_key[32],
    const uint8_t client_static_private_key[32],
    const char *qtype_label,
    unsigned int paths_per_resolver,
    unsigned int dns_timeout_ms) {
    return sd_engineb_xq_session_open_kk_with_timeout(
        resolvers_csv, domain_suffix, server_noise_public_key,
        client_static_private_key, qtype_label, paths_per_resolver,
        dns_timeout_ms, SD_ENGINEB_NOISE_HANDSHAKE_DEFAULT_TIMEOUT_MS);
}
