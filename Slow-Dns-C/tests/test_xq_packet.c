#include "xq_packet.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static void test_initial_engineb_data_packet(void) {
    /* COUNTER|DATA, counter=1, ack=0, seq=0, Noise stream length=48 + body. */
    static const uint8_t noise_stream[50] = {
        0x00, 0x30,
        0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,
        0x18,0x19,0x1a,0x1b,0x1c,0x1d,0x1e,0x1f,
        0x20,0x21,0x22,0x23,0x24,0x25,0x26,0x27,
        0x28,0x29,0x2a,0x2b,0x2c,0x2d,0x2e,0x2f,
        0x30,0x31,0x32,0x33,0x34,0x35,0x36,0x37,
        0x38,0x39,0x3a,0x3b,0x3c,0x3d,0x3e,0x3f
    };
    uint8_t wire[128];
    size_t wire_len = 0;
    sd_xq_packet packet;

    memset(&packet, 0, sizeof(packet));
    packet.flags = SD_XQ_FLAG_COUNTER | SD_XQ_FLAG_DATA;
    packet.counter = 1;
    packet.cumulative_ack = 0;
    packet.data_sequence = 0;
    packet.data = noise_stream;
    packet.data_len = sizeof(noise_stream);

    assert(sd_xq_packet_build(&packet, wire, sizeof(wire), &wire_len) == 0);
    assert(wire_len == 57u);
    assert(wire[0] == 0x11);
    assert(wire[1] == 0x00 && wire[2] == 0x01);
    assert(wire[3] == 0x00 && wire[4] == 0x00);
    assert(wire[5] == 0x00 && wire[6] == 0x00);
    assert(memcmp(wire + 7, noise_stream, sizeof(noise_stream)) == 0);

    memset(&packet, 0, sizeof(packet));
    assert(sd_xq_packet_parse(wire, wire_len, &packet) == 0);
    assert(packet.flags == (SD_XQ_FLAG_COUNTER | SD_XQ_FLAG_DATA));
    assert(packet.counter == 1u);
    assert(packet.cumulative_ack == 0u);
    assert(packet.data_sequence == 0u);
    assert(packet.data_len == sizeof(noise_stream));
    assert(memcmp(packet.data, noise_stream, sizeof(noise_stream)) == 0);
}

static void test_sack_packet_round_trip(void) {
    static const uint8_t bitmap[] = {0x05, 0x80, 0x01};
    static const uint8_t body[] = {0xde, 0xad, 0xbe, 0xef};
    uint8_t wire[64], rebuilt[64];
    size_t wire_len = 0, rebuilt_len = 0;
    sd_xq_packet source, parsed;

    memset(&source, 0, sizeof(source));
    source.flags = SD_XQ_FLAG_COUNTER | SD_XQ_FLAG_SACK | SD_XQ_FLAG_DATA;
    source.counter = 0x1234;
    source.cumulative_ack = 0x0102;
    source.sack_base = 0x0304;
    source.sack_bitmap = bitmap;
    source.sack_len = sizeof(bitmap);
    source.data_sequence = 0x0506;
    source.data = body;
    source.data_len = sizeof(body);

    assert(sd_xq_packet_build(&source, wire, sizeof(wire), &wire_len) == 0);
    memset(&parsed, 0, sizeof(parsed));
    assert(sd_xq_packet_parse(wire, wire_len, &parsed) == 0);
    assert(parsed.flags == source.flags);
    assert(parsed.counter == source.counter);
    assert(parsed.cumulative_ack == source.cumulative_ack);
    assert(parsed.sack_base == source.sack_base);
    assert(parsed.sack_len == sizeof(bitmap));
    assert(memcmp(parsed.sack_bitmap, bitmap, sizeof(bitmap)) == 0);
    assert(parsed.data_sequence == source.data_sequence);
    assert(parsed.data_len == sizeof(body));
    assert(memcmp(parsed.data, body, sizeof(body)) == 0);

    assert(sd_xq_packet_build(&parsed, rebuilt, sizeof(rebuilt), &rebuilt_len) == 0);
    assert(rebuilt_len == wire_len);
    assert(memcmp(rebuilt, wire, wire_len) == 0);
}

static void test_ack_only_and_control_flags(void) {
    static const uint8_t ack_wire[] = {0x10, 0x00, 0x07, 0x00, 0x02};
    static const uint8_t control_wire[] = {0x0c, 0x00, 0x00};
    sd_xq_packet packet;
    uint8_t rebuilt[16];
    size_t rebuilt_len = 0;

    memset(&packet, 0, sizeof(packet));
    assert(sd_xq_packet_parse(ack_wire, sizeof(ack_wire), &packet) == 0);
    assert(packet.flags == SD_XQ_FLAG_COUNTER);
    assert(packet.counter == 7u);
    assert(packet.cumulative_ack == 2u);
    assert(packet.data_len == 0u);
    assert(sd_xq_packet_build(&packet, rebuilt, sizeof(rebuilt), &rebuilt_len) == 0);
    assert(rebuilt_len == sizeof(ack_wire));
    assert(memcmp(rebuilt, ack_wire, sizeof(ack_wire)) == 0);

    memset(&packet, 0, sizeof(packet));
    assert(sd_xq_packet_parse(control_wire, sizeof(control_wire), &packet) == 0);
    assert(packet.flags == (SD_XQ_FLAG_REJECT | SD_XQ_FLAG_STATE));
    assert(packet.cumulative_ack == 0u);
}

static void expect_bad(const uint8_t *wire, size_t wire_len) {
    sd_xq_packet packet;
    memset(&packet, 0xa5, sizeof(packet));
    assert(sd_xq_packet_parse(wire, wire_len, &packet) != 0);
}

static void test_malformed_packets_are_rejected(void) {
    static const uint8_t reserved_flag[] = {0x20,0x00,0x00};
    static const uint8_t short_counter[] = {0x11,0x00,0x00};
    static const uint8_t short_ack[] = {0x00,0x00};
    static const uint8_t short_sack_header[] = {0x02,0x00,0x00,0x00};
    static const uint8_t short_sack_bitmap[] = {0x02,0x00,0x00,0x02,0x00,0x01,0x80};
    static const uint8_t short_data_sequence[] = {0x01,0x00,0x00,0x00};
    static const uint8_t trailing_ack_bytes[] = {0x00,0x00,0x00,0xaa};

    expect_bad(reserved_flag, sizeof(reserved_flag));
    expect_bad(short_counter, sizeof(short_counter));
    expect_bad(short_ack, sizeof(short_ack));
    expect_bad(short_sack_header, sizeof(short_sack_header));
    expect_bad(short_sack_bitmap, sizeof(short_sack_bitmap));
    expect_bad(short_data_sequence, sizeof(short_data_sequence));
    expect_bad(trailing_ack_bytes, sizeof(trailing_ack_bytes));

    {
        static const uint8_t backing[] = {0xaa};
        sd_xq_packet packet;
        uint8_t out[32];
        size_t out_len = 0;
        memset(&packet, 0, sizeof(packet));
        packet.flags = 0;
        packet.data = backing;
        packet.data_len = sizeof(backing);
        assert(sd_xq_packet_build(&packet, out, sizeof(out), &out_len) != 0);
        packet.flags = SD_XQ_FLAG_SACK;
        packet.sack_len = 1;
        packet.sack_bitmap = NULL;
        assert(sd_xq_packet_build(&packet, out, sizeof(out), &out_len) != 0);
        packet.sack_bitmap = backing;
        assert(sd_xq_packet_build(&packet, out, 2, &out_len) != 0);

        memset(&packet, 0, sizeof(packet));
        packet.flags = SD_XQ_FLAG_DATA;
        packet.data = backing;
        packet.data_len = (size_t)-1;
        assert(sd_xq_packet_build(&packet, out, sizeof(out), &out_len) != 0);
    }
}

int main(void) {
    test_initial_engineb_data_packet();
    test_sack_packet_round_trip();
    test_ack_only_and_control_flags();
    test_malformed_packets_are_rejected();
    puts("Engine B XQ packet codec tests: PASS");
    return 0;
}
