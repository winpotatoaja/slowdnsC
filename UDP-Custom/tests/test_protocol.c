#include "udpc_protocol.h"

#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void test_client_hello(void)
{
    static const uint8_t user[] = "alice";
    static const uint8_t auth[] = "secret";
    uint8_t out[64];
    size_t n = 0;
    struct udpc_client_hello h = {1000, 2000, user, 5, auth, 6};
    assert(udpc_encode_client_hello(&h, out, sizeof(out), &n) == 0);
    assert(n == 32 && out[0] == 3);
    assert(out[1] == 0 && out[8] == 0xe8);
    assert(out[17] == 0 && out[18] == 5);
    assert(out[19] == 0 && out[20] == 6);
    assert(memcmp(out + 21, user, 5) == 0);
    assert(memcmp(out + 26, auth, 6) == 0);
    assert(udpc_encode_client_hello(&h, out, 10, &n) == -1 && errno == ENOSPC);
}

static void test_server_hello(void)
{
    uint8_t in[22] = {1};
    struct udpc_server_hello h;
    in[17] = 0; in[18] = 3;
    memcpy(in + 19, "ok!", 3);
    assert(udpc_decode_server_hello(in, sizeof(in), &h) == 0);
    assert(h.accepted == 1 && h.message_len == 3 && memcmp(h.message, "ok!", 3) == 0);
    assert(udpc_decode_server_hello(in, sizeof(in) - 1, &h) == -1);
}

static void test_udp_association(void)
{
    uint8_t request[5];
    uint8_t response[10] = {1, 0x12, 0x34, 0x56, 0x78, 0, 3, 'y', 'e', 's'};
    struct udpc_udp_association_response r;
    assert(udpc_encode_udp_association_request(request) == 5);
    assert(request[0] == 1 && request[1] == 0 && request[4] == 0);
    assert(udpc_decode_udp_association_response(response, sizeof(response), &r) == 0);
    assert(r.accepted == 1 && r.session_id == 0x12345678 && r.message_len == 3);
}

static void test_udp_datagram_and_fragments(void)
{
    static const uint8_t host[] = "dns.example";
    uint8_t payload[1000], encoded[1200];
    struct udpc_udp_datagram in = {7, host, sizeof(host)-1, 53, 0, 0, 1, payload, sizeof(payload)};
    struct udpc_udp_datagram decoded, fragments[8], complete;
    struct udpc_defragger *d;
    size_t encoded_len, count, i;
    int ready = 0;
    for (i = 0; i < sizeof(payload); i++) payload[i] = (uint8_t)(i & 0xff);
    assert(udpc_encode_udp_datagram(&in, encoded, sizeof(encoded), &encoded_len) == 0);
    assert(udpc_decode_udp_datagram(encoded, encoded_len, &decoded) == 0);
    assert(decoded.session_id == in.session_id && decoded.port == 53 && decoded.data_len == sizeof(payload));
    assert(memcmp(decoded.data, payload, sizeof(payload)) == 0);

    assert(udpc_fragment_udp_datagram(&in, 300, fragments, 8, &count) == 0);
    assert(count > 1 && count <= 8);
    d = udpc_defragger_new();
    assert(d != NULL);
    for (i = count; i > 0; i--) {
        assert(udpc_defragger_feed(d, &fragments[i-1], 1000 + i, &complete, &ready) == 0);
    }
    assert(ready == 1 && complete.data_len == sizeof(payload));
    assert(memcmp(complete.data, payload, sizeof(payload)) == 0);
    assert(complete.fragments == 1 && complete.fragment == 0);
    udpc_udp_datagram_free(&complete);
    udpc_defragger_free(d);
}


static void test_udp_fragment_interleaving(void)
{
    static const uint8_t host_a[] = "dns-one.example";
    static const uint8_t host_b[] = "dns-two.example";
    uint8_t payload_a[1500], payload_b[1100];
    struct udpc_udp_datagram input_a = {
        77, host_a, sizeof(host_a) - 1u, 53, 0x1111, 0, 1,
        payload_a, sizeof(payload_a)
    };
    struct udpc_udp_datagram input_b = {
        77, host_b, sizeof(host_b) - 1u, 5353, 0x2222, 0, 1,
        payload_b, sizeof(payload_b)
    };
    struct udpc_udp_datagram fragments_a[16], fragments_b[16], complete;
    struct udpc_defragger *d;
    size_t count_a = 0, count_b = 0, i, max_count;
    int ready = 0, complete_a = 0, complete_b = 0;

    for (i = 0; i < sizeof(payload_a); i++)
        payload_a[i] = (uint8_t)((i * 7u) & 0xffu);
    for (i = 0; i < sizeof(payload_b); i++)
        payload_b[i] = (uint8_t)((i * 13u + 3u) & 0xffu);

    assert(udpc_fragment_udp_datagram(&input_a, 300, fragments_a, 16,
                                      &count_a) == 0);
    assert(udpc_fragment_udp_datagram(&input_b, 240, fragments_b, 16,
                                      &count_b) == 0);
    assert(count_a > 1 && count_b > 1);
    d = udpc_defragger_new();
    assert(d != NULL);
    max_count = count_a > count_b ? count_a : count_b;

    /* Feed both messages in alternating order to model QUIC DATAGRAM reordering. */
    for (i = 0; i < max_count; i++) {
        if (i < count_a) {
            assert(udpc_defragger_feed(d, &fragments_a[i], 2000u + i,
                                       &complete, &ready) == 0);
            if (ready) {
                assert(complete.message_id == input_a.message_id);
                assert(complete.port == input_a.port);
                assert(complete.data_len == sizeof(payload_a));
                assert(memcmp(complete.host, host_a, sizeof(host_a) - 1u) == 0);
                assert(memcmp(complete.data, payload_a, sizeof(payload_a)) == 0);
                complete_a++;
                udpc_udp_datagram_free(&complete);
                ready = 0;
            }
        }
        if (i < count_b) {
            assert(udpc_defragger_feed(d, &fragments_b[i], 2000u + i,
                                       &complete, &ready) == 0);
            if (ready) {
                assert(complete.message_id == input_b.message_id);
                assert(complete.port == input_b.port);
                assert(complete.data_len == sizeof(payload_b));
                assert(memcmp(complete.host, host_b, sizeof(host_b) - 1u) == 0);
                assert(memcmp(complete.data, payload_b, sizeof(payload_b)) == 0);
                complete_b++;
                udpc_udp_datagram_free(&complete);
                ready = 0;
            }
        }
    }

    assert(complete_a == 1 && complete_b == 1);
    udpc_defragger_free(d);
}

static void test_udp_production_wire_boundary(void)
{
    static const uint8_t host[] = "1.1.1.1";
    uint8_t payload[1200];
    uint8_t single_wire[1200];
    uint8_t fragment_wire[2][1133];
    struct udpc_udp_datagram single, input, fragments[8], decoded[8], complete;
    struct udpc_defragger *d;
    size_t single_len = 0, count = 0, wire_len[8] = {0}, i;
    int ready = 0, complete_count = 0;

    for (i = 0; i < sizeof(payload); i++)
        payload[i] = (uint8_t)((i * 29u + 11u) & 0xffu);

    /* 1100 payload bytes must fit in one 1133-byte protocol datagram. */
    single = (struct udpc_udp_datagram){
        19, host, sizeof(host) - 1u, 53, 0x3456, 0, 1,
        payload, 1100
    };
    assert(udpc_encode_udp_datagram(&single, single_wire,
                                    sizeof(single_wire), &single_len) == 0);
    assert(single_len == 14u + sizeof(host) - 1u + 1100u);
    assert(single_len <= 1133u);

    /* 1200 payload bytes must split into exactly two production-size frames. */
    input = single;
    input.message_id = 0x4567;
    input.data_len = sizeof(payload);
    assert(udpc_fragment_udp_datagram(&input, 1133u, fragments, 8,
                                      &count) == 0);
    assert(count == 2u);

    for (i = 0; i < count; i++) {
        assert(udpc_encode_udp_datagram(&fragments[i], fragment_wire[i],
                                        sizeof(fragment_wire[i]),
                                        &wire_len[i]) == 0);
        assert(wire_len[i] <= 1133u);
        assert(udpc_decode_udp_datagram(fragment_wire[i], wire_len[i],
                                        &decoded[i]) == 0);
        assert(decoded[i].session_id == input.session_id);
        assert(decoded[i].message_id == input.message_id);
        assert(decoded[i].fragment == i);
        assert(decoded[i].fragments == count);
    }
    assert(wire_len[0] == 1133u && wire_len[1] == 109u);

    d = udpc_defragger_new();
    assert(d != NULL);
    /* Feed the wire-decoded fragments in reverse order. */
    for (i = count; i > 0; i--) {
        ready = 0;
        assert(udpc_defragger_feed(d, &decoded[i - 1u], 3000u + i,
                                   &complete, &ready) == 0);
        if (ready) {
            assert(complete.session_id == input.session_id);
            assert(complete.message_id == input.message_id);
            assert(complete.port == input.port);
            assert(complete.data_len == sizeof(payload));
            assert(memcmp(complete.host, host, sizeof(host) - 1u) == 0);
            assert(memcmp(complete.data, payload, sizeof(payload)) == 0);
            complete_count++;
            udpc_udp_datagram_free(&complete);
        }
    }
    assert(complete_count == 1);
    udpc_defragger_free(d);
}

static void test_xplus(void)
{
    static const uint8_t input[] = {0x40, 0x01, 0x02, 0x03, 0xde, 0xad, 0xbe, 0xef};
    static const uint8_t golden[] = {0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,
        0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f,0xdf,0xfd,0x1e,0x4d,0x25,0xc2,0xb9,0x6c};
    uint8_t *wrapped = NULL, *plain = NULL;
    uint8_t reusable[sizeof(golden)];
    size_t wrapped_len = 0, plain_len = 0;
    struct udpc_xplus_ctx *ctx = udpc_xplus_ctx_new();

    assert(ctx != NULL);
    memcpy(reusable, golden, sizeof(golden));
    assert(udpc_xplus_open_inplace(ctx, reusable, sizeof(golden),
                                   &plain_len) == 0);
    assert(plain_len == sizeof(input) &&
           memcmp(reusable, input, sizeof(input)) == 0);

    assert(udpc_xplus_seal_into(ctx, input, sizeof(input), reusable,
                                sizeof(reusable), &wrapped_len) == 0);
    assert(wrapped_len == UDPC_XPLUS_SALT_SIZE + sizeof(input));
    assert(udpc_xplus_open_inplace(ctx, reusable, wrapped_len,
                                   &plain_len) == 0);
    assert(plain_len == sizeof(input) &&
           memcmp(reusable, input, sizeof(input)) == 0);
    errno = 0;
    assert(udpc_xplus_seal_into(ctx, input, sizeof(input), reusable,
                                sizeof(reusable) - 1u, &wrapped_len) == -1);
    assert(errno == ENOSPC);
    udpc_xplus_ctx_free(ctx);

    assert(udpc_xplus_open(golden, sizeof(golden), &plain, &plain_len) == 0);
    assert(plain_len == sizeof(input) && memcmp(plain, input, sizeof(input)) == 0);
    free(plain); plain = NULL;
    assert(udpc_xplus_seal(input, sizeof(input), &wrapped, &wrapped_len) == 0);
    assert(wrapped_len == UDPC_XPLUS_SALT_SIZE + sizeof(input));
    assert(udpc_xplus_open(wrapped, wrapped_len, &plain, &plain_len) == 0);
    assert(plain_len == sizeof(input) && memcmp(plain, input, sizeof(input)) == 0);
    free(wrapped); free(plain);
}

static void test_ports(void)
{
    uint16_t *ports = NULL, port;
    size_t count = 0;
    struct udpc_port_hopper h;
    assert(udpc_parse_port_spec("53, 80, 443-445", &ports, &count) == 0);
    assert(count == 5 && ports[0] == 53 && ports[4] == 445);
    udpc_port_hopper_init(&h, ports, count, 3);
    assert(udpc_port_hopper_next(&h, &port) == 0 && port == 444);
    assert(udpc_port_hopper_next(&h, &port) == 0 && port == 445);
    assert(udpc_port_hopper_next(&h, &port) == 0 && port == 53);
    assert(udpc_port_hopper_contains(&h, 53) == 1);
    assert(udpc_port_hopper_contains(&h, 80) == 1);
    assert(udpc_port_hopper_contains(&h, 444) == 1);
    assert(udpc_port_hopper_contains(&h, 54) == 0);
    assert(udpc_port_hopper_contains(&h, 0) == 0);
    udpc_port_hopper_destroy(&h);

    assert(udpc_parse_port_spec("1-65535", &ports, &count) == 0);
    assert(count == 65535);
    udpc_port_hopper_init(&h, ports, count, 32767);
    assert(udpc_port_hopper_contains(&h, 1) == 1);
    assert(udpc_port_hopper_contains(&h, 32768) == 1);
    assert(udpc_port_hopper_contains(&h, 65535) == 1);
    assert(udpc_port_hopper_contains(&h, 0) == 0);
    udpc_port_hopper_destroy(&h);

    assert(udpc_parse_port_spec("0-10", &ports, &count) == -1);
    assert(udpc_parse_port_spec("1,,2", &ports, &count) == -1);
    assert(udpc_parse_port_spec("1,   ", &ports, &count) == -1);
}

static void test_tcp_request(void)
{
    uint8_t out[64];
    size_t n = 0;
    struct udpc_tcp_response response;
    uint8_t response_wire[9] = {1, 0, 0, 0, 0, 0, 2, 'o', 'k'};
    assert(udpc_encode_tcp_request((const uint8_t *)"example.com", 11, 443, out, sizeof(out), &n) == 0);
    assert(n == 16 && out[0] == 0 && out[1] == 0 && out[2] == 11);
    assert(memcmp(out + 3, "example.com", 11) == 0);
    assert(out[14] == 1 && out[15] == 0xbb);
    assert(udpc_decode_tcp_response(response_wire, sizeof(response_wire), &response) == 0);
    assert(response.accepted == 1 && response.message_len == 2 && memcmp(response.message, "ok", 2) == 0);
}

int main(void)
{
    test_client_hello();
    test_server_hello();
    test_udp_association();
    test_udp_datagram_and_fragments();
    test_udp_fragment_interleaving();
    test_udp_production_wire_boundary();
    test_xplus();
    test_ports();
    test_tcp_request();
    puts("PASS: C protocol codec, interleaved and 1133-byte production-boundary fragmentation, reusable XPlus, and bitmap port tests");
    return 0;
}
