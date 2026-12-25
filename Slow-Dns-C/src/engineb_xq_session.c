#include "engineb_xq_session.h"

#include "noise.h"
#include "xq_tunnel.h"

#include <stdio.h>
#include <stdlib.h>

typedef struct sd_engineb_xq_transport {
    sd_xq_tunnel *tunnel;
    sd_noise noise;
} sd_engineb_xq_transport;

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

static sd_smux_session *sd_engineb_xq_session_open_internal(
    const char *resolvers_csv,
    const char *domain_suffix,
    const uint8_t server_noise_public_key[32],
    const uint8_t *client_static_private_key,
    int use_kk,
    const char *qtype_label,
    unsigned int paths_per_resolver,
    unsigned int dns_timeout_ms) {
    static const sd_smux_transport_ops transport_ops = {
        sd_engineb_noise_transport_read,
        sd_engineb_noise_transport_write,
        sd_engineb_noise_transport_shutdown,
        sd_engineb_noise_transport_close
    };
    sd_engineb_xq_transport *transport;
    sd_io xq_io;
    sd_smux_session *session;

    if (resolvers_csv == NULL || domain_suffix == NULL ||
        server_noise_public_key == NULL || qtype_label == NULL ||
        (use_kk && client_static_private_key == NULL))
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
    if (use_kk) {
        if (sd_noise_client_handshake_kk(
                &transport->noise, &xq_io, server_noise_public_key,
                client_static_private_key) != 0) {
            const char *detail = sd_xq_tunnel_last_error(transport->tunnel);
            fprintf(stderr, "Engine B Noise KK over XQ failed: %s\\n",
                    detail != NULL && detail[0] != '\\0'
                        ? detail : "no XQ transport detail (timeout or Noise authentication failure)");
            sd_noise_clear(&transport->noise);
            sd_xq_tunnel_close(transport->tunnel);
            free(transport);
            return NULL;
        }
    } else if (sd_noise_client_handshake(
                   &transport->noise, &xq_io,
                   server_noise_public_key) != 0) {
        const char *detail = sd_xq_tunnel_last_error(transport->tunnel);
        fprintf(stderr, "Engine B Noise NK over XQ failed: %s\\n",
                detail != NULL && detail[0] != '\\0'
                    ? detail : "no XQ transport detail (timeout or Noise authentication failure)");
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

sd_smux_session *sd_engineb_xq_session_open(
    const char *resolvers_csv,
    const char *domain_suffix,
    const uint8_t server_noise_public_key[32],
    const char *qtype_label,
    unsigned int paths_per_resolver,
    unsigned int dns_timeout_ms) {
    return sd_engineb_xq_session_open_internal(
        resolvers_csv, domain_suffix, server_noise_public_key,
        NULL, 0, qtype_label, paths_per_resolver, dns_timeout_ms);
}

sd_smux_session *sd_engineb_xq_session_open_kk(
    const char *resolvers_csv,
    const char *domain_suffix,
    const uint8_t server_noise_public_key[32],
    const uint8_t client_static_private_key[32],
    const char *qtype_label,
    unsigned int paths_per_resolver,
    unsigned int dns_timeout_ms) {
    return sd_engineb_xq_session_open_internal(
        resolvers_csv, domain_suffix, server_noise_public_key,
        client_static_private_key, 1, qtype_label,
        paths_per_resolver, dns_timeout_ms);
}
