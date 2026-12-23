#define _POSIX_C_SOURCE 200809L
#include "autosc_dns.h"
#include "autosc_carriers.h"
#include "httpcustom.h"

#include <arpa/inet.h>
#include <errno.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define DNS_WIRE_CAP 4096u
#define KCP_HEADER_LEN 24u
#define MAX_POLLS 3u

typedef struct packet_stats {
    unsigned segments;
    unsigned acknowledgements;
    unsigned pushes;
    unsigned other;
    unsigned malformed;
    uint64_t server_push_payload_bytes;
} packet_stats;

typedef struct trial_result {
    const char *profile;
    const char *name;
    uint16_t qtype;
    uint32_t conv;
    unsigned queries;
    unsigned dns_responses;
    unsigned timeouts;
    unsigned rcode_errors;
    unsigned no_answer;
    unsigned decode_errors;
    unsigned empty_payload_responses;
    unsigned nonempty_payload_responses;
    uint16_t last_rcode;
    uint16_t last_answers;
    size_t last_response_bytes;
    packet_stats packets;
    char status[40];
} trial_result;

static uint16_t read_be16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static uint32_t read_le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void write_le16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
}

static void write_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

static int random_bytes(uint8_t *out, size_t len) {
    FILE *f;
    size_t done = 0;
    if (!out && len) return -1;
    f = fopen("/dev/urandom", "rb");
    if (!f) return -1;
    while (done < len) {
        size_t n = fread(out + done, 1, len - done, f);
        if (n == 0) {
            if (ferror(f) && errno == EINTR) {
                clearerr(f);
                continue;
            }
            fclose(f);
            return -1;
        }
        done += n;
    }
    fclose(f);
    return 0;
}

static int inspect_kcp_segments(const uint8_t *buf, size_t len,
                                uint32_t expected_conv,
                                packet_stats *stats) {
    size_t off = 0;
    if (!buf && len) return -1;
    while (off < len) {
        size_t remaining = len - off;
        uint32_t conv, data_len;
        uint8_t cmd;
        if (remaining < KCP_HEADER_LEN) {
            stats->malformed++;
            return -1;
        }
        conv = read_le32(buf + off);
        cmd = buf[off + 4u];
        data_len = read_le32(buf + off + 20u);
        if ((uint64_t)data_len > (uint64_t)remaining - KCP_HEADER_LEN) {
            stats->malformed++;
            return -1;
        }
        if (conv == expected_conv) {
            stats->segments++;
            if (cmd == 82u) {
                stats->acknowledgements++;
            } else if (cmd == 81u) {
                stats->pushes++;
                stats->server_push_payload_bytes += data_len;
            } else {
                stats->other++;
            }
        }
        off += KCP_HEADER_LEN + (size_t)data_len;
    }
    return 0;
}

/* Legacy DNSTT responses frame each KCP UDP datagram with uint16-BE length.
 * The experimental AutoSC response adapter currently returns raw KCP bytes. */
static int inspect_response_payload(const uint8_t *payload, size_t payload_len,
                                    int legacy_framing, uint32_t conv,
                                    packet_stats *stats) {
    size_t off = 0;
    if (!payload && payload_len) return -1;
    if (!legacy_framing)
        return inspect_kcp_segments(payload, payload_len, conv, stats);

    while (off < payload_len) {
        size_t packet_len;
        if (payload_len - off < 2u) {
            stats->malformed++;
            return -1;
        }
        packet_len = read_be16(payload + off);
        off += 2u;
        if (packet_len == 0 || packet_len > payload_len - off) {
            stats->malformed++;
            return -1;
        }
        if (inspect_kcp_segments(payload + off, packet_len, conv, stats) != 0)
            return -1;
        off += packet_len;
    }
    return 0;
}

static size_t make_kcp_push(uint32_t conv, uint8_t *out, size_t capacity) {
    static const uint8_t payload[] = "DNS-QTYPE-KCP-PROBE";
    const size_t payload_len = sizeof(payload) - 1u;
    const size_t total = KCP_HEADER_LEN + payload_len;
    if (!out || capacity < total || payload_len > UINT32_MAX) return 0;
    memset(out, 0, total);
    write_le32(out, conv);
    out[4] = 81u;                 /* KCP_CMD_PUSH */
    out[5] = 0u;                  /* fragment */
    write_le16(out + 6u, 512u);  /* receive window */
    write_le32(out + 8u, 1u);    /* timestamp */
    write_le32(out + 12u, 0u);   /* sequence number */
    write_le32(out + 16u, 0u);  /* una */
    write_le32(out + 20u, (uint32_t)payload_len);
    memcpy(out + KCP_HEADER_LEN, payload, payload_len);
    return total;
}

static int open_resolver_socket(const char *resolver, uint16_t port) {
    struct sockaddr_in addr;
    int fd;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    if (inet_pton(AF_INET, resolver, &addr.sin_addr) != 1) return -1;
    fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (fd < 0) return -1;
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static int decode_dns_response(const uint8_t *wire, size_t wire_len,
                               const char *domain, int is_legacy,
                               uint16_t qtype, uint32_t conv,
                               trial_result *result) {
    uint16_t flags, answers;
    uint8_t *payload = NULL;
    size_t payload_len = 0;
    int rc;

    if (!wire || wire_len < 12u) {
        result->decode_errors++;
        return -1;
    }
    flags = read_be16(wire + 2u);
    answers = read_be16(wire + 6u);
    result->last_rcode = (uint16_t)(flags & 0x000fu);
    result->last_answers = answers;
    result->last_response_bytes = wire_len;
    result->dns_responses++;

    if ((flags & 0x8000u) == 0) {
        result->decode_errors++;
        return -1;
    }
    if (result->last_rcode != 0) {
        result->rcode_errors++;
        return 0;
    }
    if (answers == 0) {
        result->no_answer++;
        return 0;
    }

    if (is_legacy) {
        rc = hc_decode_response(wire, wire_len, domain, qtype,
                                &payload, &payload_len);
    } else {
        rc = autosc_dns_decode_response(wire, wire_len, domain, qtype,
                                        &payload, &payload_len);
    }
    if (rc != 0) {
        result->decode_errors++;
        free(payload);
        return -1;
    }
    if (payload_len == 0) {
        result->empty_payload_responses++;
    } else {
        result->nonempty_payload_responses++;
    }
    if (inspect_response_payload(payload, payload_len, is_legacy,
                                 conv, &result->packets) != 0) {
        result->decode_errors++;
        free(payload);
        return -1;
    }
    free(payload);
    return 0;
}

static int send_one_query(int fd, const char *domain,
                          const uint8_t client_id[8],
                          const uint8_t *kcp_packet, size_t kcp_packet_len,
                          int is_poll, int is_legacy, uint16_t qtype,
                          uint32_t conv, unsigned timeout_ms,
                          trial_result *result) {
    uint8_t wire[DNS_WIRE_CAP];
    uint8_t padding[8];
    size_t wire_len = 0;
    uint16_t dns_id = 0;
    struct pollfd pfd;
    uint8_t response[65535];
    ssize_t n;
    int rc;

    if (random_bytes(padding, is_poll ? 8u : 3u) != 0 ||
        random_bytes((uint8_t *)&dns_id, sizeof(dns_id)) != 0)
        return -1;

    if (is_legacy) {
        if (hc_build_query(client_id,
                           is_poll ? NULL : kcp_packet,
                           is_poll ? 0u : kcp_packet_len,
                           domain, qtype, wire, sizeof(wire), &wire_len) != 0)
            return -1;
    } else {
        if (autosc_dns_build_query(client_id,
                                   is_poll ? NULL : kcp_packet,
                                   is_poll ? 0u : kcp_packet_len,
                                   padding, is_poll ? 8u : 3u,
                                   domain, qtype, dns_id, 1232u,
                                   wire, sizeof(wire), &wire_len) != 0)
            return -1;
    }

    do {
        n = send(fd, wire, wire_len, 0);
    } while (n < 0 && errno == EINTR);
    if (n != (ssize_t)wire_len) return -1;
    result->queries++;

    pfd.fd = fd;
    pfd.events = POLLIN;
    pfd.revents = 0;
    do {
        rc = poll(&pfd, 1, (int)timeout_ms);
    } while (rc < 0 && errno == EINTR);
    if (rc == 0) {
        result->timeouts++;
        return 0;
    }
    if (rc < 0 || !(pfd.revents & POLLIN)) {
        result->decode_errors++;
        return -1;
    }
    do {
        n = recv(fd, response, sizeof(response), 0);
    } while (n < 0 && errno == EINTR);
    if (n < 0) {
        result->decode_errors++;
        return -1;
    }
    return decode_dns_response(response, (size_t)n, domain,
                               is_legacy, qtype, conv, result) == 0 ? 1 : -1;
}

static int run_trial(const char *resolver, uint16_t port,
                     const char *domain, int is_legacy,
                     uint16_t qtype, unsigned timeout_ms,
                     unsigned max_polls, trial_result *result) {
    uint8_t client_id[8], packet[HC_MAX_KCP_PACKET];
    size_t packet_len;
    uint32_t conv;
    int fd = -1;
    unsigned i;
    int rc = -1;

    memset(result, 0, sizeof(*result));
    result->profile = is_legacy ? "legacy-dnstt" : "experimental-autosc";
    result->qtype = qtype;
    result->name = is_legacy ? hc_qtype_name(qtype) : autosc_carrier_name(qtype);

    if (random_bytes(client_id, sizeof(client_id)) != 0 ||
        random_bytes((uint8_t *)&conv, sizeof(conv)) != 0)
        goto done;
    if (conv == 0) conv = 0x51A7C0DEu;
    result->conv = conv;

    packet_len = make_kcp_push(conv, packet, sizeof(packet));
    if (!packet_len) goto done;

    fd = open_resolver_socket(resolver, port);
    if (fd < 0) goto done;

    /* First send one valid KCP PUSH carrying a small probe payload. */
    rc = send_one_query(fd, domain, client_id, packet, packet_len, 0,
                        is_legacy, qtype, conv, timeout_ms, result);
    if (rc < 0) goto done;
    if (result->packets.acknowledgements || result->packets.pushes) {
        rc = 0;
        goto done;
    }

    /* Poll the same ClientID/QTYPE to collect any queued KCP response. */
    for (i = 0; i < max_polls; ++i) {
        struct timespec pause;
        pause.tv_sec = 0;
        pause.tv_nsec = 200000000L;
        while (nanosleep(&pause, &pause) != 0 && errno == EINTR) { }
        rc = send_one_query(fd, domain, client_id, NULL, 0, 1,
                            is_legacy, qtype, conv, timeout_ms, result);
        if (rc < 0) goto done;
        if (result->packets.acknowledgements || result->packets.pushes)
            break;
    }
    rc = 0;

done:
    if (fd >= 0) close(fd);
    if (rc != 0) {
        (void)snprintf(result->status, sizeof(result->status), "PROBE_ERROR");
        return -1;
    }
    if (result->packets.acknowledgements)
        (void)snprintf(result->status, sizeof(result->status), "KCP_ACK_RECEIVED");
    else if (result->packets.pushes)
        (void)snprintf(result->status, sizeof(result->status), "KCP_PUSH_RECEIVED");
    else if (result->packets.other)
        (void)snprintf(result->status, sizeof(result->status), "KCP_OTHER_RECEIVED");
    else if (result->decode_errors)
        (void)snprintf(result->status, sizeof(result->status), "DNS_DECODE_REJECTED");
    else if (result->dns_responses == 0)
        (void)snprintf(result->status, sizeof(result->status), "DNS_TIMEOUT");
    else if (result->rcode_errors)
        (void)snprintf(result->status, sizeof(result->status), "DNS_RCODE_ERROR");
    else
        (void)snprintf(result->status, sizeof(result->status), "NO_KCP_REPLY");
    return 0;
}

static const struct {
    uint16_t qtype;
    const char *name;
} legacy_types[] = {
    {16u, "TXT"}, {2u, "NS"}, {5u, "CNAME"},
    {33u, "SRV"}, {15u, "MX"}, {10u, "NULL"}
};

static const struct {
    uint16_t qtype;
    const char *name;
} autosc_types[] = {
    {1u, "A"}, {28u, "AAAA"}, {37u, "CERT"}, {65u, "HTTPS"},
    {61u, "OPENPGPKEY"}, {44u, "SSHFP"}, {64u, "SVCB"}, {52u, "TLSA"}
};

int main(int argc, char **argv) {
    const char *resolver, *domain, *output_path;
    unsigned long port_value, timeout_value, polls_value;
    char *end = NULL;
    FILE *out;
    trial_result results[sizeof(legacy_types) / sizeof(legacy_types[0]) +
                         sizeof(autosc_types) / sizeof(autosc_types[0])];
    size_t count = 0, i;
    unsigned failures = 0;

    if (argc != 7) {
        fprintf(stderr,
                "usage: %s <resolver-ipv4> <port> <zone-suffix> "
                "<timeout-ms> <max-polls> <output-json>\n", argv[0]);
        return 2;
    }
    resolver = argv[1];
    domain = argv[3];
    errno = 0;
    port_value = strtoul(argv[2], &end, 10);
    if (errno || !end || *end || port_value == 0 || port_value > 65535u) return 2;
    errno = 0;
    timeout_value = strtoul(argv[4], &end, 10);
    if (errno || !end || *end || timeout_value < 100u || timeout_value > 10000u) return 2;
    errno = 0;
    polls_value = strtoul(argv[5], &end, 10);
    if (errno || !end || *end || polls_value > MAX_POLLS) return 2;
    output_path = argv[6];

    for (i = 0; i < sizeof(legacy_types) / sizeof(legacy_types[0]); ++i) {
        if (run_trial(resolver, (uint16_t)port_value, domain, 1,
                      legacy_types[i].qtype, (unsigned)timeout_value,
                      (unsigned)polls_value, &results[count]) != 0)
            failures++;
        count++;
    }
    for (i = 0; i < sizeof(autosc_types) / sizeof(autosc_types[0]); ++i) {
        if (run_trial(resolver, (uint16_t)port_value, domain, 0,
                      autosc_types[i].qtype, (unsigned)timeout_value,
                      (unsigned)polls_value, &results[count]) != 0)
            failures++;
        count++;
    }

    out = fopen(output_path, "w");
    if (!out) {
        perror("fopen output");
        return 2;
    }
    fprintf(out, "{\n  \"scope\": \"valid KCP PUSH packet; no Noise handshake or production tunnel\",\n");
    fprintf(out, "  \"resolver\": \"%s\",\n  \"port\": %lu,\n  \"zone_suffix\": \"%s\",\n",
            resolver, port_value, domain);
    fprintf(out, "  \"timeout_ms_per_query\": %lu,\n  \"max_empty_polls_per_trial\": %lu,\n",
            timeout_value, polls_value);
    fprintf(out, "  \"trial_count\": %zu,\n  \"trials\": [\n", count);
    for (i = 0; i < count; ++i) {
        const trial_result *r = &results[i];
        fprintf(out,
            "    {\"profile\":\"%s\",\"qtype\":\"%s\",\"qtype_code\":%u,"
            "\"conv\":\"%08x\",\"status\":\"%s\",\"queries\":%u,"
            "\"dns_responses\":%u,\"timeouts\":%u,\"rcode_errors\":%u,"
            "\"no_answer\":%u,\"decode_errors\":%u,"
            "\"empty_payload_responses\":%u,\"nonempty_payload_responses\":%u,"
            "\"last_rcode\":%u,\"last_answer_count\":%u,"
            "\"last_response_bytes\":%zu,\"matching_kcp_segments\":%u,"
            "\"kcp_acknowledgements\":%u,\"kcp_pushes\":%u,"
            "\"kcp_other\":%u,\"malformed_kcp\":%u,"
            "\"server_push_payload_bytes\":%llu}%s\n",
            r->profile, r->name, (unsigned)r->qtype, (unsigned)r->conv,
            r->status, r->queries, r->dns_responses, r->timeouts,
            r->rcode_errors, r->no_answer, r->decode_errors,
            r->empty_payload_responses, r->nonempty_payload_responses,
            (unsigned)r->last_rcode, (unsigned)r->last_answers,
            r->last_response_bytes, r->packets.segments,
            r->packets.acknowledgements, r->packets.pushes, r->packets.other,
            r->packets.malformed,
            (unsigned long long)r->packets.server_push_payload_bytes,
            i + 1u == count ? "" : ",");
        printf("%-18s %-9s status=%-20s ACK=%u PUSH=%u dns=%u timeout=%u\n",
               r->profile, r->name, r->status,
               r->packets.acknowledgements, r->packets.pushes,
               r->dns_responses, r->timeouts);
    }
    fprintf(out, "  ],\n  \"probe_errors\": %u\n}\n", failures);
    fclose(out);
    printf("KCP live probe: %zu trials complete; report=%s\n", count, output_path);
    return failures ? 1 : 0;
}
