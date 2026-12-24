#ifndef UDPC_PROTOCOL_H
#define UDPC_PROTOCOL_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define UDPC_PROTOCOL_VERSION 0x03u
#define UDPC_XPLUS_SALT_SIZE 16u
#define UDPC_XPLUS_SECRET "2023@ePro.Dev.Team"
#define UDPC_MAX_UDP_PAYLOAD 65535u
#define UDPC_MAX_UDP_FRAGMENTS 255u

struct udpc_client_hello {
    uint64_t send_bps;
    uint64_t recv_bps;
    const uint8_t *user;
    size_t user_len;
    const uint8_t *auth;
    size_t auth_len;
};

struct udpc_server_hello {
    uint8_t accepted;
    uint64_t send_bps;
    uint64_t recv_bps;
    const uint8_t *message;
    size_t message_len;
};

struct udpc_udp_association_response {
    uint8_t accepted;
    uint32_t session_id;
    const uint8_t *message;
    size_t message_len;
};

struct udpc_udp_datagram {
    uint32_t session_id;
    const uint8_t *host;
    size_t host_len;
    uint16_t port;
    uint16_t message_id;
    uint8_t fragment;
    uint8_t fragments;
    const uint8_t *data;
    size_t data_len;
};

struct udpc_tcp_response {
    uint8_t accepted;
    const uint8_t *message;
    size_t message_len;
};

#define UDPC_PORT_BITMAP_BYTES 8192u

struct udpc_port_hopper {
    uint16_t *ports;
    size_t count;
    size_t cursor;
    /* 1 bit per UDP port; O(1) source-port validation on the RX hot path. */
    uint8_t port_bitmap[UDPC_PORT_BITMAP_BYTES];
};

struct udpc_defragger;

int udpc_encode_client_hello(const struct udpc_client_hello *hello,
                             uint8_t *out, size_t out_cap, size_t *out_len);
int udpc_decode_server_hello(const uint8_t *buf, size_t len,
                             struct udpc_server_hello *out);
size_t udpc_encode_udp_association_request(uint8_t out[5]);
int udpc_decode_udp_association_response(const uint8_t *buf, size_t len,
                                         struct udpc_udp_association_response *out);
int udpc_encode_udp_datagram(const struct udpc_udp_datagram *packet,
                             uint8_t *out, size_t out_cap, size_t *out_len);
int udpc_decode_udp_datagram(const uint8_t *buf, size_t len,
                             struct udpc_udp_datagram *out);
int udpc_encode_tcp_request(const uint8_t *host, size_t host_len, uint16_t port,
                            uint8_t *out, size_t out_cap, size_t *out_len);
int udpc_decode_tcp_response(const uint8_t *buf, size_t len,
                             struct udpc_tcp_response *out);

int udpc_fragment_udp_datagram(const struct udpc_udp_datagram *input,
                               size_t max_datagram_size,
                               struct udpc_udp_datagram *out,
                               size_t out_cap, size_t *out_count);
struct udpc_defragger *udpc_defragger_new(void);
void udpc_defragger_free(struct udpc_defragger *d);
int udpc_defragger_feed(struct udpc_defragger *d,
                        const struct udpc_udp_datagram *fragment,
                        uint64_t now_ms,
                        struct udpc_udp_datagram *complete,
                        int *ready);
void udpc_udp_datagram_free(struct udpc_udp_datagram *packet);

/*
 * Reusable XPlus digest context. A context is owned by one event loop and
 * must not be used concurrently by multiple threads.
 */
struct udpc_xplus_ctx;
struct udpc_xplus_ctx *udpc_xplus_ctx_new(void);
void udpc_xplus_ctx_free(struct udpc_xplus_ctx *ctx);
int udpc_xplus_seal_into(struct udpc_xplus_ctx *ctx,
                         const uint8_t *plain, size_t plain_len,
                         uint8_t *wrapped, size_t wrapped_cap,
                         size_t *wrapped_len);
/* Decrypts in place: buffer contains salt || ciphertext on entry and plaintext
 * at buffer[0..*plain_len) on success. */
int udpc_xplus_open_inplace(struct udpc_xplus_ctx *ctx,
                            uint8_t *buffer, size_t wrapped_len,
                            size_t *plain_len);
/* Allocation-based compatibility wrappers for callers outside the hot path. */
int udpc_xplus_seal(const uint8_t *plain, size_t plain_len,
                    uint8_t **out, size_t *out_len);
int udpc_xplus_open(const uint8_t *wrapped, size_t wrapped_len,
                    uint8_t **out, size_t *out_len);

int udpc_parse_port_spec(const char *spec, uint16_t **ports, size_t *count);
void udpc_port_hopper_init(struct udpc_port_hopper *hopper,
                           uint16_t *owned_ports, size_t count, size_t start_index);
int udpc_port_hopper_next(struct udpc_port_hopper *hopper, uint16_t *port);
int udpc_port_hopper_contains(const struct udpc_port_hopper *hopper,
                              uint16_t port);
void udpc_port_hopper_destroy(struct udpc_port_hopper *hopper);

#ifdef __cplusplus
}
#endif
#endif
