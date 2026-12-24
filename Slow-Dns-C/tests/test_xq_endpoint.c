#include "xq_packet.h"
#include "xq_receiver.h"
#include "xq_sender.h"

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define WIRE_CAPACITY 512u

static size_t encode_packet(const sd_xq_packet *packet, uint8_t *wire,
                            size_t capacity) {
    size_t wire_len = 0u;
    assert(sd_xq_packet_build(packet, wire, capacity, &wire_len) == 0);
    return wire_len;
}

static sd_xq_packet decode_packet(const uint8_t *wire, size_t wire_len) {
    sd_xq_packet packet;
    assert(sd_xq_packet_parse(wire, wire_len, &packet) == 0);
    return packet;
}

static void transmit_data(sd_xq_sender *sender, sd_xq_receiver *receiver,
                          uint16_t sequence, const uint8_t *payload,
                          size_t payload_len, uint64_t sent_at_ns,
                          int drop_on_network) {
    uint8_t wire[WIRE_CAPACITY];
    sd_xq_packet outgoing;
    sd_xq_packet incoming;
    size_t wire_len;
    uint16_t expected_before;

    memset(&outgoing, 0, sizeof(outgoing));
    outgoing.flags = SD_XQ_FLAG_DATA | SD_XQ_FLAG_COUNTER;
    outgoing.counter = 1u;
    outgoing.cumulative_ack = receiver->next_expected;
    outgoing.data_sequence = sequence;
    outgoing.data = payload;
    outgoing.data_len = payload_len;

    assert(sd_xq_sender_mark_sent_at(sender, sequence, payload_len,
                                     sent_at_ns) == 0);
    wire_len = encode_packet(&outgoing, wire, sizeof(wire));
    incoming = decode_packet(wire, wire_len);
    assert(incoming.flags == outgoing.flags);
    assert(incoming.cumulative_ack == receiver->next_expected);
    assert(incoming.counter == outgoing.counter);
    assert(incoming.data_sequence == sequence);
    assert(incoming.data_len == payload_len);
    assert(memcmp(incoming.data, payload, payload_len) == 0);

    if (!drop_on_network) {
        sd_xq_rx_result result;
        expected_before = receiver->next_expected;
        result = sd_xq_receiver_on_chunk(
            receiver, incoming.data_sequence, incoming.data,
            incoming.data_len);
        if (sequence == expected_before)
            assert(result == SD_XQ_RX_ACCEPTED_IN_ORDER);
        else
            assert(result == SD_XQ_RX_BUFFERED_OUT_OF_ORDER);
    }
}

static void send_receiver_ack(sd_xq_sender *sender,
                              sd_xq_receiver *receiver) {
    uint8_t wire[WIRE_CAPACITY];
    uint8_t sack[32];
    sd_xq_packet ack;
    sd_xq_packet parsed;
    uint16_t sack_base = 0u;
    size_t sack_len = 0u;
    size_t wire_len;
    int have_sack;

    have_sack = sd_xq_receiver_append_sack(
        receiver, sizeof(sack), &sack_base, sack, sizeof(sack), &sack_len);
    assert(have_sack >= 0);

    memset(&ack, 0, sizeof(ack));
    ack.flags = have_sack == 1 ? SD_XQ_FLAG_SACK : 0u;
    ack.cumulative_ack = receiver->next_expected;
    ack.sack_base = sack_base;
    ack.sack_bitmap = have_sack == 1 ? sack : NULL;
    ack.sack_len = have_sack == 1 ? sack_len : 0u;

    wire_len = encode_packet(&ack, wire, sizeof(wire));
    parsed = decode_packet(wire, wire_len);
    assert(parsed.cumulative_ack == receiver->next_expected);
    assert(parsed.sack_len == ack.sack_len);
    assert(sd_xq_sender_on_ack(sender, parsed.cumulative_ack,
                               parsed.sack_base, parsed.sack_bitmap,
                               parsed.sack_len) == 0);
}

static void test_bidirectional_codec_receiver_sender_recovery(void) {
    static const uint8_t first[] = "alpha/";
    static const uint8_t missing[] = "bravo/";
    static const uint8_t last[] = "charlie";
    static const uint8_t expected[] = "alpha/bravo/charlie";
    sd_xq_sender sender;
    sd_xq_receiver receiver;
    uint8_t stream[128];
    size_t stream_len;
    uint16_t retransmit_sequence = 0u;
    uint8_t wire[WIRE_CAPACITY];
    sd_xq_packet retransmit_packet;
    sd_xq_packet parsed_retransmit;
    size_t wire_len;

    assert(sd_xq_sender_init(&sender, 100u, 16u) == 0);
    assert(sd_xq_receiver_init(&receiver, 100u, 4096u) == 0);
    assert(sd_xq_sender_rtt_sample(&sender, 100000000u) == 0);

    /* Send three ordered chunks; the network drops sequence 101. */
    transmit_data(&sender, &receiver, 100u, first, sizeof(first) - 1u,
                  1000000000u, 0);
    transmit_data(&sender, &receiver, 101u, missing, sizeof(missing) - 1u,
                  1100000000u, 1);
    transmit_data(&sender, &receiver, 102u, last, sizeof(last) - 1u,
                  1200000000u, 0);

    assert(receiver.next_expected == 101u);
    assert(receiver.out_of_order_count == 1u);
    send_receiver_ack(&sender, &receiver);

    /* The SACK for 102 exposes 101 as a hole and advances the delivery anchor. */
    assert(sender.base == 101u);
    assert(sender.loss_candidates == 1u);
    assert(sender.delivery_anchor_initialized == 1);
    assert(sender.delivery_anchor_sequence == 102u);

    assert(sd_xq_sender_next_retransmission(
               &sender, 1400000000u, sizeof(missing), &retransmit_sequence) == 1);
    assert(retransmit_sequence == 101u);

    memset(&retransmit_packet, 0, sizeof(retransmit_packet));
    retransmit_packet.flags = SD_XQ_FLAG_DATA | SD_XQ_FLAG_COUNTER;
    retransmit_packet.counter = 2u;
    retransmit_packet.cumulative_ack = receiver.next_expected;
    retransmit_packet.data_sequence = retransmit_sequence;
    retransmit_packet.data = missing;
    retransmit_packet.data_len = sizeof(missing) - 1u;
    wire_len = encode_packet(&retransmit_packet, wire, sizeof(wire));
    parsed_retransmit = decode_packet(wire, wire_len);
    assert(parsed_retransmit.counter == 2u);
    assert(parsed_retransmit.data_sequence == 101u);
    assert(sd_xq_receiver_on_chunk(
               &receiver, parsed_retransmit.data_sequence,
               parsed_retransmit.data, parsed_retransmit.data_len) ==
           SD_XQ_RX_ACCEPTED_IN_ORDER);
    assert(sd_xq_sender_mark_retransmitted_at(
               &sender, retransmit_sequence, 1400000000u) == 0);

    /* Filling the hole drains buffered sequence 102 into the byte stream. */
    assert(receiver.next_expected == 103u);
    assert(receiver.out_of_order_count == 0u);
    stream_len = sd_xq_receiver_read(&receiver, stream, sizeof(stream));
    assert(stream_len == sizeof(expected) - 1u);
    assert(memcmp(stream, expected, stream_len) == 0);

    /* A duplicate retransmission is rejected without corrupting stream bytes. */
    assert(sd_xq_receiver_on_chunk(
               &receiver, 102u, last, sizeof(last) - 1u) ==
           SD_XQ_RX_DROPPED_OLD_OR_DUPLICATE);
    assert(sd_xq_receiver_read(&receiver, stream, sizeof(stream)) == 0u);

    /* Final cumulative ACK retires all sender slots. */
    assert(sd_xq_sender_on_ack(&sender, 103u, 0u, NULL, 0u) == 0);
    assert(sender.outstanding_count == 0u);
    assert(sender.in_flight_count == 0u);

    sd_xq_receiver_destroy(&receiver);
    sd_xq_sender_destroy(&sender);
}

static void test_sequence_wrap_through_endpoint_path(void) {
    static const uint8_t a[] = {0xa1};
    static const uint8_t b[] = {0xb2};
    sd_xq_sender sender;
    sd_xq_receiver receiver;
    uint8_t wire[WIRE_CAPACITY];
    uint8_t stream[2];
    sd_xq_packet packet;
    size_t wire_len;

    assert(sd_xq_sender_init(&sender, 65535u, 16u) == 0);
    assert(sd_xq_receiver_init(&receiver, 65535u, 1024u) == 0);

    memset(&packet, 0, sizeof(packet));
    packet.flags = SD_XQ_FLAG_DATA;
    packet.cumulative_ack = 65535u;
    packet.data_sequence = 65535u;
    packet.data = a;
    packet.data_len = sizeof(a);
    assert(sd_xq_sender_mark_sent_at(&sender, 65535u, 1u, 100u) == 0);
    wire_len = encode_packet(&packet, wire, sizeof(wire));
    packet = decode_packet(wire, wire_len);
    assert(sd_xq_receiver_on_chunk(&receiver, packet.data_sequence,
                                   packet.data, packet.data_len) ==
           SD_XQ_RX_ACCEPTED_IN_ORDER);

    packet.cumulative_ack = 0u;
    packet.data_sequence = 0u;
    packet.data = b;
    packet.data_len = sizeof(b);
    assert(sd_xq_sender_mark_sent_at(&sender, 0u, 1u, 200u) == 0);
    wire_len = encode_packet(&packet, wire, sizeof(wire));
    packet = decode_packet(wire, wire_len);
    assert(sd_xq_receiver_on_chunk(&receiver, packet.data_sequence,
                                   packet.data, packet.data_len) ==
           SD_XQ_RX_ACCEPTED_IN_ORDER);
    assert(receiver.next_expected == 1u);
    assert(sd_xq_receiver_read(&receiver, stream, sizeof(stream)) ==
           sizeof(stream));
    assert(stream[0] == a[0] && stream[1] == b[0]);

    assert(sd_xq_sender_on_ack(&sender, 1u, 0u, NULL, 0u) == 0);
    assert(sender.outstanding_count == 0u);

    sd_xq_receiver_destroy(&receiver);
    sd_xq_sender_destroy(&sender);
}

int main(void) {
    test_bidirectional_codec_receiver_sender_recovery();
    test_sequence_wrap_through_endpoint_path();
    puts("Engine B XQ endpoint integration tests: PASS");
    return 0;
}
