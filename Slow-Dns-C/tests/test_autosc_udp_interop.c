#define _POSIX_C_SOURCE 200809L
#include "autosc_dns.h"
#include "autosc_carriers.h"

#include <arpa/inet.h>
#include <errno.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

enum {
    QTYPE_A = 1, QTYPE_AAAA = 28, QTYPE_CERT = 37, QTYPE_HTTPS = 65,
    QTYPE_OPENPGPKEY = 61, QTYPE_SSHFP = 44, QTYPE_SVCB = 64, QTYPE_TLSA = 52
};

typedef struct server_context {
    int fd;
    uint16_t expected_qtype;
    uint8_t expected_packet[64];
    size_t expected_packet_len;
    uint8_t expected_client_id[8];
    int is_poll;
    int result;
} server_context;

static uint16_t read16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static void write16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

static void write32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}


/*
 * Independent server-side encoder for this loopback fixture.
 *
 * Deliberately do not call autosc_carrier_encode_answers(): the server emits
 * DNS RDATA using its own code so the client decoder is not merely tested
 * against output produced by the same implementation.
 */
static void independent_server_free_answers(autosc_rr_record *records,
                                            size_t count) {
    size_t i;
    if (!records) return;
    for (i = 0; i < count; ++i) free(records[i].rdata);
    free(records);
}

static int independent_server_encode_answers(uint16_t qtype,
                                             const uint8_t *payload,
                                             size_t payload_len,
                                             autosc_rr_record **out,
                                             size_t *out_count) {
    autosc_rr_record *records = NULL;
    uint8_t *framed = NULL;
    size_t count = 1, i;

    if (!out || !out_count || (!payload && payload_len != 0)) return -1;
    *out = NULL;
    *out_count = 0;

    if (qtype == QTYPE_A || qtype == QTYPE_AAAA) {
        const size_t fragment_size = qtype == QTYPE_A ? 3u : 15u;
        const size_t max_payload = qtype == QTYPE_A ? 766u : 3838u;
        size_t framed_len;

        if (payload_len > max_payload) return -1;
        framed_len = payload_len + 2u;
        framed = (uint8_t *)calloc(1, framed_len);
        if (!framed) return -1;
        framed[0] = (uint8_t)(payload_len >> 8);
        framed[1] = (uint8_t)payload_len;
        if (payload_len) memcpy(framed + 2u, payload, payload_len);
        count = (framed_len + fragment_size - 1u) / fragment_size;
        if (count == 0) count = 1;
        if (count > 256u) {
            free(framed);
            return -1;
        }
        records = (autosc_rr_record *)calloc(count, sizeof(*records));
        if (!records) {
            free(framed);
            return -1;
        }
        for (i = 0; i < count; ++i) {
            size_t offset = i * fragment_size;
            size_t remaining = framed_len > offset ? framed_len - offset : 0;
            size_t copy_len = remaining < fragment_size ? remaining : fragment_size;
            records[i].rdata = (uint8_t *)calloc(1, fragment_size + 1u);
            if (!records[i].rdata) {
                free(framed);
                independent_server_free_answers(records, count);
                return -1;
            }
            records[i].rdata[0] = (uint8_t)i;
            if (copy_len) memcpy(records[i].rdata + 1u, framed + offset, copy_len);
            records[i].rdlength = fragment_size + 1u;
        }
        free(framed);
    } else if (qtype == QTYPE_CERT || qtype == QTYPE_SSHFP ||
               qtype == QTYPE_TLSA || qtype == QTYPE_OPENPGPKEY) {
        if (payload_len > 65535u) return -1;
        records = (autosc_rr_record *)calloc(1, sizeof(*records));
        if (!records) return -1;
        if (payload_len) {
            records[0].rdata = (uint8_t *)malloc(payload_len);
            if (!records[0].rdata) {
                free(records);
                return -1;
            }
            memcpy(records[0].rdata, payload, payload_len);
        }
        records[0].rdlength = payload_len;
    } else if (qtype == QTYPE_SVCB || qtype == QTYPE_HTTPS) {
        if (payload_len > 65535u) return -1;
        records = (autosc_rr_record *)calloc(1, sizeof(*records));
        if (!records) return -1;
        records[0].rdlength = 7u + payload_len;
        records[0].rdata = (uint8_t *)calloc(1, records[0].rdlength);
        if (!records[0].rdata) {
            free(records);
            return -1;
        }
        /* SvcPriority=1, TargetName=root, SvcParamKey=65280. */
        write16(records[0].rdata, 1u);
        records[0].rdata[2] = 0;
        write16(records[0].rdata + 3u, 65280u);
        write16(records[0].rdata + 5u, (uint16_t)payload_len);
        if (payload_len) memcpy(records[0].rdata + 7u, payload, payload_len);
    } else {
        return -1;
    }

    for (i = 0; i < count; ++i) {
        records[i].type = qtype;
        records[i].class_code = 1u;
        records[i].ttl = 60u;
    }
    *out = records;
    *out_count = count;
    return 0;
}

static int base32_value(uint8_t c) {
    if (c >= 'a' && c <= 'z') return (int)(c - 'a');
    if (c >= 'A' && c <= 'Z') return (int)(c - 'A');
    if (c >= '2' && c <= '7') return (int)(c - '2') + 26;
    return -1;
}

static int base32_decode(const char *src, size_t src_len,
                         uint8_t *dst, size_t dst_cap, size_t *dst_len) {
    uint32_t acc = 0;
    unsigned bits = 0;
    size_t i, out = 0;
    for (i = 0; i < src_len; ++i) {
        int v = base32_value((uint8_t)src[i]);
        if (v < 0) return -1;
        acc = (acc << 5) | (uint32_t)v;
        bits += 5;
        if (bits >= 8) {
            bits -= 8;
            if (out >= dst_cap) return -1;
            dst[out++] = (uint8_t)(acc >> bits);
        }
    }
    if (bits && (acc & ((1u << bits) - 1u)) != 0) return -1;
    *dst_len = out;
    return 0;
}

static int parse_question_and_frame(const uint8_t *wire, size_t wire_len,
                                    const server_context *ctx) {
    static const char *domain_labels[] = {"t", "example", "com"};
    uint8_t decoded[512];
    char encoded[512];
    size_t pos = 12, encoded_len = 0, decoded_len = 0;
    size_t label_count = 0, qtype_offset, i;

    if (wire_len < 12 || (read16(wire + 2) & 0x8000u) != 0 ||
        read16(wire + 4) != 1 || read16(wire + 10) != 1)
        return -1;
    while (pos < wire_len) {
        size_t n = wire[pos++];
        if (n == 0) break;
        if (n > 63 || n > wire_len - pos || label_count >= 128) return -1;
        if (label_count + 3u >= 128u && n > 63u) return -1;
        /* Save only the leading Base32 labels; tunnel suffix is t.example.com. */
        for (i = 0; i < n; ++i) {
            if (encoded_len >= sizeof(encoded)) return -1;
            encoded[encoded_len++] = (char)wire[pos + i];
        }
        pos += n;
        ++label_count;
        if (pos >= wire_len) return -1;
        /* A full label match against the expected three-label suffix ends data. */
        if (label_count >= 3u) {
            size_t cursor = 12, current = 0, lengths[128];
            const uint8_t *labels[128];
            while (cursor < pos) {
                size_t len = wire[cursor++];
                if (len == 0 || len > 63 || len > pos - cursor || current >= 128) return -1;
                labels[current] = wire + cursor;
                lengths[current] = len;
                ++current;
                cursor += len;
            }
            if (current >= 3u &&
                lengths[current-3] == 1 && memcmp(labels[current-3], domain_labels[0], 1) == 0 &&
                lengths[current-2] == 7 && memcmp(labels[current-2], domain_labels[1], 7) == 0 &&
                lengths[current-1] == 3 && memcmp(labels[current-1], domain_labels[2], 3) == 0) {
                /* Remove the three domain labels and their bytes from Base32 stream. */
                encoded_len = 0;
                for (i = 0; i + 3u < current; ++i) {
                    size_t len = lengths[i];
                    if (encoded_len + len > sizeof(encoded)) return -1;
                    memcpy(encoded + encoded_len, labels[i], len);
                    encoded_len += len;
                }
                break;
            }
        }
    }
    if (pos >= wire_len || wire[pos] != 0) return -1;
    ++pos;
    qtype_offset = pos;
    if (wire_len - pos < 4u || read16(wire + pos) != ctx->expected_qtype ||
        read16(wire + pos + 2u) != 1u)
        return -1;
    pos += 4u;
    if (wire_len - pos != 11u || wire[pos] != 0 ||
        read16(wire + pos + 1u) != 41u || read16(wire + pos + 3u) < 512u ||
        read16(wire + pos + 9u) != 0u)
        return -1;
    (void)qtype_offset;

    if (base32_decode(encoded, encoded_len, decoded, sizeof(decoded), &decoded_len) != 0 ||
        decoded_len < 9u || memcmp(decoded, ctx->expected_client_id, 8u) != 0)
        return -1;
    if (ctx->is_poll) {
        if (decoded[8] != 0xe8u || decoded_len != 17u) return -1;
    } else {
        size_t packet_len;
        if (decoded[8] != 0xe3u || decoded_len < 13u) return -1;
        packet_len = decoded[12];
        if (decoded_len != 13u + packet_len ||
            packet_len != ctx->expected_packet_len ||
            memcmp(decoded + 13u, ctx->expected_packet, packet_len) != 0)
            return -1;
    }
    return 0;
}

static size_t build_response(const uint8_t *query, size_t query_len,
                             const autosc_rr_record *records, size_t count,
                             uint8_t *response, size_t response_cap) {
    size_t pos = 12, qend, i;
    memset(response, 0, 12);
    memcpy(response, query, 2);
    write16(response + 2, 0x8180u);
    write16(response + 4, 1u);
    write16(response + 6, (uint16_t)count);
    write16(response + 10, 1u);
    while (pos < query_len && query[pos] != 0) {
        size_t n = query[pos++];
        if (n > query_len - pos) return 0;
        pos += n;
    }
    if (pos >= query_len) return 0;
    ++pos;
    if (query_len - pos < 4u) return 0;
    qend = pos + 4u;
    if (qend - 12u + 12u > response_cap) return 0;
    memcpy(response + 12, query + 12, qend - 12u);
    pos = qend;
    for (i = 0; i < count; ++i) {
        if (pos + 12u + records[i].rdlength > response_cap) return 0;
        response[pos++] = 0xc0; response[pos++] = 0x0c;
        write16(response + pos, records[i].type); pos += 2;
        write16(response + pos, records[i].class_code); pos += 2;
        write32(response + pos, records[i].ttl); pos += 4;
        write16(response + pos, (uint16_t)records[i].rdlength); pos += 2;
        if (records[i].rdlength) {
            memcpy(response + pos, records[i].rdata, records[i].rdlength);
            pos += records[i].rdlength;
        }
    }
    if (pos + 11u > response_cap) return 0;
    response[pos++] = 0;
    write16(response + pos, 41u); pos += 2;
    write16(response + pos, 1232u); pos += 2;
    write32(response + pos, 0u); pos += 4;
    write16(response + pos, 0u); pos += 2;
    return pos;
}

static void *mock_autosc_server(void *arg) {
    server_context *ctx = (server_context *)arg;
    uint8_t query[2048], response[8192];
    static const uint8_t reply_payload[] = {0x44,0x4e,0x53,0x54,0x54,0x2d,0x52,0x58};
    struct sockaddr_in peer;
    socklen_t peer_len = sizeof(peer);
    ssize_t n;
    autosc_rr_record *records = NULL;
    size_t record_count = 0, response_len;

    n = recvfrom(ctx->fd, query, sizeof(query), 0,
                 (struct sockaddr *)&peer, &peer_len);
    if (n <= 0 || parse_question_and_frame(query, (size_t)n, ctx) != 0) {
        ctx->result = -1;
        return NULL;
    }
    if (independent_server_encode_answers(ctx->expected_qtype, reply_payload,
                                          sizeof(reply_payload),
                                          &records, &record_count) != 0) {
        ctx->result = -1;
        return NULL;
    }
    response_len = build_response(query, (size_t)n, records, record_count,
                                  response, sizeof(response));
    independent_server_free_answers(records, record_count);
    if (!response_len || sendto(ctx->fd, response, response_len, 0,
                                (struct sockaddr *)&peer, peer_len) != (ssize_t)response_len) {
        ctx->result = -1;
        return NULL;
    }
    ctx->result = 0;
    return NULL;
}

static int run_exchange(uint16_t qtype, int is_poll) {
    static const uint8_t client_id[8] = {'U','D','P','T','E','S','T','1'};
    static const uint8_t data_packet[] = {0x78,0x56,0x34,0x12,0x01,0x02,0x03};
    static const uint8_t data_padding[3] = {0xd9,0xa3,0x15};
    static const uint8_t poll_padding[8] = {1,2,3,4,5,6,7,8};
    static const uint8_t expected_reply[] = {0x44,0x4e,0x53,0x54,0x54,0x2d,0x52,0x58};
    int server_fd = -1, client_fd = -1, rc = -1;
    struct sockaddr_in server_addr;
    socklen_t server_len = sizeof(server_addr);
    struct timeval timeout = {3, 0};
    pthread_t thread;
    server_context ctx;
    uint8_t query[2048], response[8192];
    size_t query_len = 0, response_len = 0, decoded_len = 0;
    uint8_t *decoded = NULL;
    ssize_t received;

    memset(&ctx, 0, sizeof(ctx));
    ctx.expected_qtype = qtype;
    memcpy(ctx.expected_client_id, client_id, sizeof(client_id));
    ctx.is_poll = is_poll;
    if (!is_poll) {
        memcpy(ctx.expected_packet, data_packet, sizeof(data_packet));
        ctx.expected_packet_len = sizeof(data_packet);
    }

    server_fd = socket(AF_INET, SOCK_DGRAM, 0);
    client_fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (server_fd < 0 || client_fd < 0) goto done;
    memset(&server_addr, 0, sizeof(server_addr));
    server_addr.sin_family = AF_INET;
    server_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    server_addr.sin_port = 0;
    if (bind(server_fd, (struct sockaddr *)&server_addr, sizeof(server_addr)) != 0 ||
        getsockname(server_fd, (struct sockaddr *)&server_addr, &server_len) != 0)
        goto done;
    setsockopt(client_fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));

    ctx.fd = server_fd;
    if (pthread_create(&thread, NULL, mock_autosc_server, &ctx) != 0) goto done;

    if (autosc_dns_build_query(client_id,
                               is_poll ? NULL : data_packet,
                               is_poll ? 0u : sizeof(data_packet),
                               is_poll ? poll_padding : data_padding,
                               is_poll ? sizeof(poll_padding) : sizeof(data_padding),
                               "t.example.com", qtype, (uint16_t)(0x1000u + qtype),
                               1232u, query, sizeof(query), &query_len) != 0)
        goto join;
    if (sendto(client_fd, query, query_len, 0,
               (struct sockaddr *)&server_addr, sizeof(server_addr)) != (ssize_t)query_len)
        goto join;
    received = recvfrom(client_fd, response, sizeof(response), 0, NULL, NULL);
    if (received <= 0) goto join;
    response_len = (size_t)received;
    /* Resolver/server may rewrite the DNS ID; the tunnel payload must survive. */
    response[0] ^= 0x5au;
    if (autosc_dns_decode_response(response, response_len, "t.example.com", qtype,
                                   &decoded, &decoded_len) != 0 ||
        decoded_len != sizeof(expected_reply) ||
        memcmp(decoded, expected_reply, sizeof(expected_reply)) != 0)
        goto join;
    rc = 0;

join:
    pthread_join(thread, NULL);
    if (ctx.result != 0) rc = -1;
done:
    free(decoded);
    if (client_fd >= 0) close(client_fd);
    if (server_fd >= 0) close(server_fd);
    return rc;
}

int main(void) {
    static const uint16_t types[] = {
        QTYPE_A, QTYPE_AAAA, QTYPE_CERT, QTYPE_HTTPS,
        QTYPE_OPENPGPKEY, QTYPE_SSHFP, QTYPE_SVCB, QTYPE_TLSA
    };
    size_t i;
    for (i = 0; i < sizeof(types) / sizeof(types[0]); ++i) {
        if (run_exchange(types[i], 0) != 0) {
            fprintf(stderr, "loopback data exchange failed for QTYPE %u\n", types[i]);
            return 1;
        }
    }
    if (run_exchange(QTYPE_HTTPS, 1) != 0) {
        fprintf(stderr, "loopback polling exchange failed\n");
        return 1;
    }
    puts("AutoSC independent UDP server interoperability tests: PASS");
    return 0;
}
