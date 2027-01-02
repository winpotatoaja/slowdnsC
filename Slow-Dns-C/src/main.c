#define _POSIX_C_SOURCE 200809L
#include "httpcustom.h"
#include "smux_session.h"
#include "enginea_cache.h"
#include "enginea_selector.h"
#include "enginea_resolver.h"
#include "noise_kcp.h"

#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <netdb.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#define BRIDGE_BUFFER_SIZE 16384u
#define LISTEN_BACKLOG 128
#define SESSION_CHECK_INTERVAL_MS 500
#define RECONNECT_INITIAL_DELAY_SEC 1u
#define RECONNECT_MAX_DELAY_SEC 30u
#define SESSION_STABLE_RESET_MS 30000u

typedef struct app_state app_state;
typedef struct client_worker client_worker;

typedef struct resolver_input {
    const char *endpoint;
    const char *cache_path;
} resolver_input;

typedef struct resolver_choice {
    const char *endpoint;
    ea_ranked_candidate profile;
    uint32_t resolver_score_basis_points;
} resolver_choice;

struct client_worker {
    app_state *app;
    int fd;
    sd_smux_stream *stream;
    uint32_t stream_id;
    client_worker *next;
};

struct app_state {
    sd_smux_session *session;
    pthread_mutex_t workers_lock;
    pthread_cond_t workers_changed;
    client_worker *workers;
    size_t active_workers;
};

static volatile sig_atomic_t stop_requested = 0;

static void on_signal(int signo) {
    (void)signo;
    stop_requested = 1;
}

static uint64_t monotonic_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

static int write_connected_status(const char *path, uint32_t conv) {
    char line[96];
    size_t length, offset = 0;
    int fd;
    int n;

    if (!path || !*path) return 0;
    n = snprintf(line, sizeof(line), "%ld %08x\n", (long)getpid(), conv);
    if (n <= 0 || (size_t)n >= sizeof(line)) {
        errno = EOVERFLOW;
        return -1;
    }
    length = (size_t)n;
    fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) return -1;
    while (offset < length) {
        ssize_t written = write(fd, line + offset, length - offset);
        if (written < 0 && errno == EINTR) continue;
        if (written <= 0) {
            int saved = written < 0 ? errno : EIO;
            close(fd);
            unlink(path);
            errno = saved;
            return -1;
        }
        offset += (size_t)written;
    }
    if (close(fd) != 0) {
        int saved = errno;
        unlink(path);
        errno = saved;
        return -1;
    }
    return 0;
}

static void clear_connected_status(const char *path) {
    if (path && *path) (void)unlink(path);
}

static unsigned next_reconnect_delay(unsigned current) {
    if (current >= RECONNECT_MAX_DELAY_SEC / 2u)
        return RECONNECT_MAX_DELAY_SEC;
    current *= 2u;
    return current > RECONNECT_MAX_DELAY_SEC
        ? RECONNECT_MAX_DELAY_SEC : current;
}

static int wait_reconnect_delay(unsigned seconds) {
    struct timespec request, remaining;
    request.tv_sec = (time_t)seconds;
    request.tv_nsec = 0;
    while (!stop_requested && nanosleep(&request, &remaining) != 0) {
        if (errno != EINTR) return -1;
        request = remaining;
    }
    return stop_requested ? 0 : 1;
}

static void usage(FILE *out, const char *program) {
    fprintf(out,
        "Usage:\n"
        "  %s -udp UDP_ENDPOINT (-pubkey HEX|-pubkey-file FILE) "
        "[-qtype auto|ns|cname|null|mx|txt|srv] "
        "[-edns-size 0|512..4096] [-qname-budget 128..255] "
        "[-kcp-window 1..4096] [-noise-timeout DURATION] "
        "[-adaptive-cache FILE] [-status-file FILE] DOMAIN LOCALADDR\n"
        "  %s -resolver-cache ENDPOINT CACHE -resolver-cache ENDPOINT CACHE [...] "
        "(-pubkey HEX|-pubkey-file FILE) [-kcp-window 1..4096] "
        "[-noise-timeout DURATION] [-status-file FILE] DOMAIN LOCALADDR\n\n"
        "Example (single resolver):\n"
        "  %s -udp udp://1.1.1.1:53 -qtype auto -pubkey-file server.pub "
        "t.example.com 127.0.0.1:7000\n\n"
        "DNSTT AUTO probes TXT, NS, CNAME, SRV, MX and NULL, then "
        "locks to the carrier that returns a matching KCP PUSH.\n"
        "Fixed DNS profile defaults: -edns-size 4096, -qname-budget 255.\n"
"        "UDP_ENDPOINT accepts udp://, IPv4, hostname, or bracketed IPv6.\n"
        "TLS, DoT and HTTPS resolver transports are not supported.\n"
        "QNAME budget includes label-length octets and the root terminator.\n"
        "Use -adaptive-cache FILE with one -udp endpoint to lock a measured profile.\n"
        "For failover, repeat -resolver-cache ENDPOINT CACHE at least twice; use caches from equivalent enginea-calibrate runs.\n"
        "Each reconnect preflights Noise NK plus matching KCP PUSH before opening a new session.\n"
        "A live session is never rotated; failover happens only after it closes.\n"
        "Resolver-cache mode selects EDNS/QNAME from the calibration cache.\n"
        "Cache matching also requires the same -noise-timeout used during calibration.\n"
        "Service-compatible defaults: -kcp-window 512, -noise-timeout 60s.\n"
        "DOMAIN is the tunnel DNS zone. LOCALADDR is the local TCP listener.\n",
        program, program, program);
}

static int hex_value(char ch) {
    if (ch >= '0' && ch <= '9') return ch - '0';
    if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
    if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
    return -1;
}

static int decode_pubkey(const char *text, uint8_t out[32]) {
    char compact[65];
    size_t begin = 0, end, i, n;
    if (!text || !out) return -1;
    n = strlen(text);
    while (begin < n && (text[begin] == ' ' || text[begin] == '\t' ||
                         text[begin] == '\r' || text[begin] == '\n'))
        begin++;
    end = n;
    while (end > begin && (text[end - 1] == ' ' || text[end - 1] == '\t' ||
                           text[end - 1] == '\r' || text[end - 1] == '\n'))
        end--;
    if (end - begin != 64) return -1;
    memcpy(compact, text + begin, 64);
    compact[64] = '\0';
    for (i = 0; i < 32; ++i) {
        int hi = hex_value(compact[i * 2]);
        int lo = hex_value(compact[i * 2 + 1]);
        if (hi < 0 || lo < 0) return -1;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    memset(compact, 0, sizeof(compact));
    return 0;
}

static int read_pubkey_file(const char *path, uint8_t out[32]) {
    char text[256];
    size_t n;
    FILE *file;
    int extra;
    if (!path || !out) return -1;
    file = fopen(path, "rb");
    if (!file) return -1;
    n = fread(text, 1, sizeof(text) - 1, file);
    extra = fgetc(file);
    if (ferror(file) || extra != EOF) {
        fclose(file);
        memset(text, 0, sizeof(text));
        errno = EINVAL;
        return -1;
    }
    fclose(file);
    text[n] = '\0';
    if (decode_pubkey(text, out)) {
        memset(text, 0, sizeof(text));
        errno = EINVAL;
        return -1;
    }
    memset(text, 0, sizeof(text));
    return 0;
}

static int random_conv(uint32_t *conv) {
    uint8_t *p;
    size_t done = 0;
    int fd;
    if (!conv) return -1;
    fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0) return -1;
    p = (uint8_t *)conv;
    while (done < sizeof(*conv)) {
        ssize_t n = read(fd, p + done, sizeof(*conv) - done);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) {
            close(fd);
            return -1;
        }
        done += (size_t)n;
    }
    close(fd);
    if (*conv == 0) *conv = 1;
    return 0;
}

static int parse_kcp_window(const char *text, int *window) {
    char *end = NULL;
    long value;
    if (!text || !*text || !window) return -1;
    errno = 0;
    value = strtol(text, &end, 10);
    if (errno || end == text || *end != '\0' ||
        value < 1 || value > 4096)
        return -1;
    *window = (int)value;
    return 0;
}

static int parse_edns_udp_size(const char *text, uint16_t *udp_size) {
    char *end = NULL;
    unsigned long value;
    if (!text || !*text || !udp_size) return -1;
    errno = 0;
    value = strtoul(text, &end, 10);
    if (errno || end == text || *end != '\0' || value > UINT16_MAX ||
        (value != 0 && (value < HC_EDNS_MIN_UDP_SIZE ||
                        value > HC_EDNS_MAX_UDP_SIZE)))
        return -1;
    *udp_size = (uint16_t)value;
    return 0;
}

static int parse_qname_wire_budget(const char *text, uint16_t *budget) {
    char *end = NULL;
    unsigned long value;
    if (!text || !*text || !budget) return -1;
    errno = 0;
    value = strtoul(text, &end, 10);
    if (errno || end == text || *end != '\0' ||
        value < HC_QNAME_MIN_WIRE_BUDGET ||
        value > HC_QNAME_MAX_WIRE_BUDGET)
        return -1;
    *budget = (uint16_t)value;
    return 0;
}

static int parse_noise_timeout_ms(const char *text, uint64_t *timeout_ms) {
    char *end = NULL;
    unsigned long long value;
    uint64_t multiplier;
    if (!text || !*text || !timeout_ms) return -1;
    if (!strcmp(text, "0")) {
        *timeout_ms = 0;
        return 0;
    }
    errno = 0;
    value = strtoull(text, &end, 10);
    if (errno || end == text) return -1;
    if (!strcmp(end, "ms")) multiplier = 1u;
    else if (!strcmp(end, "s")) multiplier = 1000u;
    else if (!strcmp(end, "m")) multiplier = 60000u;
    else if (!strcmp(end, "h")) multiplier = 3600000u;
    else return -1;
    if (value > UINT64_MAX / multiplier) return -1;
    *timeout_ms = (uint64_t)value * multiplier;
    return 0;
}


static int load_resolver_choices(
    const resolver_input *inputs, size_t input_count,
    const char *domain, const uint8_t server_pubkey[32],
    int kcp_window, uint64_t noise_timeout_ms,
    resolver_choice *choices, size_t choice_capacity,
    size_t *choice_count) {
    ea_candidate_stats *matrix = NULL;
    ea_resolver_batch batches[EA_RESOLVER_MAX_ENDPOINTS];
    ea_ranked_resolver ranked[EA_RESOLVER_MAX_ENDPOINTS];
    ea_resolver_score_policy resolver_policy;
    ea_score_policy profile_policy;
    size_t valid_count = 0u, ranked_count = 0u, produced = 0u, i;
    time_t now;
    int rc = -1;

    if (!inputs || input_count < 2u ||
        input_count > EA_RESOLVER_MAX_ENDPOINTS ||
        !domain || !server_pubkey || !choices || !choice_count ||
        choice_capacity < input_count || kcp_window < 1 ||
        kcp_window > 4096 || noise_timeout_ms == 0u)
        return -1;
    *choice_count = 0u;
    now = time(NULL);
    if (now < 1) {
        errno = EINVAL;
        return -1;
    }
    matrix = (ea_candidate_stats *)calloc(
        EA_RESOLVER_MAX_ENDPOINTS * EA_CAL_MAX_PROBES,
        sizeof(*matrix));
    if (!matrix) return -1;

    for (i = 0u; i < input_count; ++i) {
        ea_cache_key key;
        ea_candidate_stats *rows =
            matrix + valid_count * EA_CAL_MAX_PROBES;
        size_t count = 0u;
        uint64_t created_at = 0u;
        uint32_t ttl = 0u;
        int load_rc;

        memset(&key, 0, sizeof(key));
        key.resolver = inputs[i].endpoint;
        key.domain = domain;
        key.server_pubkey = server_pubkey;
        key.client_profile_version = EA_CACHE_PROFILE_VERSION;
        key.kcp_window = (uint32_t)kcp_window;
        key.handshake_timeout_ms = noise_timeout_ms;
        load_rc = ea_calibration_cache_load(
            inputs[i].cache_path, &key, (uint64_t)now,
            rows, EA_CAL_MAX_PROBES, &count, &created_at, &ttl);
        if (load_rc != 1) {
            fprintf(stderr,
                    "resolver candidate excluded: %s cache=%s (%s)\n",
                    inputs[i].endpoint, inputs[i].cache_path,
                    load_rc < 0 ? strerror(errno) : "missing/stale/exact-key mismatch");
            continue;
        }
        batches[valid_count].resolver = inputs[i].endpoint;
        batches[valid_count].created_at = created_at;
        batches[valid_count].candidates = rows;
        batches[valid_count].candidate_count = count;
        fprintf(stderr,
                "resolver cache loaded: %s profiles=%zu age=%llus ttl=%us\n",
                inputs[i].endpoint, count,
                (unsigned long long)((uint64_t)now - created_at), ttl);
        ++valid_count;
    }

    if (valid_count < 2u) {
        fprintf(stderr,
                "resolver failover requires at least two fresh exact-key caches\n");
        goto done;
    }
    ea_resolver_score_policy_default(&resolver_policy);
    if (ea_resolver_rank(batches, valid_count, &resolver_policy,
                         ranked, EA_RESOLVER_MAX_ENDPOINTS,
                         &ranked_count) != 0) {
        fprintf(stderr,
                "resolver caches are not comparable: profile matrix, sample count, or creation-time skew differs\n");
        goto done;
    }

    ea_score_policy_default(&profile_policy);
    for (i = 0u; i < ranked_count; ++i) {
        size_t batch_index;
        ea_ranked_candidate selected;
        int selected_rc;
        for (batch_index = 0u; batch_index < valid_count; ++batch_index)
            if (strcmp(ranked[i].resolver, batches[batch_index].resolver) == 0)
                break;
        if (batch_index == valid_count) {
            fprintf(stderr, "internal resolver rank mapping failed\n");
            goto done;
        }
        selected_rc = ea_select_single_session(
            batches[batch_index].candidates,
            batches[batch_index].candidate_count,
            &profile_policy, &selected);
        if (selected_rc != 1) {
            fprintf(stderr,
                    "resolver excluded: %s has no profile meeting authenticated Noise/KCP reliability policy\n",
                    ranked[i].resolver);
            continue;
        }
        if (hc_transport_mtu_ex(domain, selected.spec.qtype,
                                selected.spec.qname_wire_budget) < 80) {
            fprintf(stderr,
                    "resolver excluded: %s selected profile leaves insufficient runtime MTU\n",
                    ranked[i].resolver);
            continue;
        }
        if (produced >= choice_capacity) goto done;
        choices[produced].endpoint = batches[batch_index].resolver;
        choices[produced].profile = selected;
        choices[produced].resolver_score_basis_points =
            ranked[i].score_basis_points;
        fprintf(stderr,
                "resolver order %zu: %s score=%u/10000 profile=%s edns=%u qname=%u\n",
                produced + 1u, ranked[i].resolver,
                ranked[i].score_basis_points,
                hc_qtype_name(selected.spec.qtype),
                (unsigned)selected.spec.edns_udp_size,
                (unsigned)selected.spec.qname_wire_budget);
        ++produced;
    }
    if (produced < 2u) {
        fprintf(stderr,
                "resolver failover requires at least two endpoints with cache-qualified tunnel profiles; refusing single-endpoint downgrade\n");
        goto done;
    }
    *choice_count = produced;
    rc = 0;

done:
    if (matrix) {
        memset(matrix, 0,
               EA_RESOLVER_MAX_ENDPOINTS * EA_CAL_MAX_PROBES *
                   sizeof(*matrix));
        free(matrix);
    }
    return rc;
}

static int resolver_choice_preflight(
    const resolver_choice *choice, const char *domain,
    const uint8_t server_pubkey[32], int kcp_window,
    uint64_t noise_timeout_ms, const volatile sig_atomic_t *stop_flag) {
    sd_noise_kcp_probe_metrics metrics;
    uint32_t conv;
    int probe_rc;

    if (!choice || !choice->endpoint || !domain || !server_pubkey ||
        !stop_flag)
        return -1;
    if (random_conv(&conv) != 0) {
        fprintf(stderr, "cannot generate preflight KCP conversation ID: %s\n",
                strerror(errno));
        return -1;
    }
    probe_rc = sd_noise_kcp_probe_cancellable_profile(
        choice->endpoint, domain, server_pubkey, conv,
        choice->profile.spec.qtype,
        choice->profile.spec.edns_udp_size,
        choice->profile.spec.qname_wire_budget,
        kcp_window, noise_timeout_ms, stop_flag, &metrics);
    if (*stop_flag) return -1;
    if (probe_rc == 0 && metrics.noise_handshake_succeeded &&
        metrics.tunnel.dns.matching_kcp_pushes > 0u &&
        metrics.tunnel.dns.decoded_payload_bytes > 0u) {
        fprintf(stderr,
                "resolver preflight PASS: %s profile=%s matched_pushes=%llu payload=%llu\n",
                choice->endpoint,
                hc_qtype_name(choice->profile.spec.qtype),
                (unsigned long long)metrics.tunnel.dns.matching_kcp_pushes,
                (unsigned long long)metrics.tunnel.dns.decoded_payload_bytes);
        return 1;
    }
    fprintf(stderr,
            "resolver preflight FAIL: %s profile=%s noise=%d matched_pushes=%llu dns_errors=%llu\n",
            choice->endpoint,
            hc_qtype_name(choice->profile.spec.qtype),
            metrics.noise_handshake_succeeded,
            (unsigned long long)metrics.tunnel.dns.matching_kcp_pushes,
            (unsigned long long)metrics.tunnel.dns.dns_errors);
    return 0;
}

static int parse_options(int argc, char **argv, const char **resolver,
                         resolver_input *resolver_inputs,
                         size_t resolver_capacity, size_t *resolver_count,
                         const char **pubkey_hex, const char **pubkey_file,
                         const char **qtype, const char **domain,
                         const char **local_addr, const char **status_file,
                         const char **adaptive_cache_file,
                         int *kcp_window, uint64_t *noise_timeout_ms,
                         uint16_t *edns_udp_size,
                         uint16_t *qname_wire_budget) {
    int i;
    int edns_option_set = 0, qname_option_set = 0;
    *resolver = NULL;
    if (!resolver_inputs || !resolver_count || resolver_capacity == 0u)
        return -1;
    *resolver_count = 0u;
    memset(resolver_inputs, 0, resolver_capacity * sizeof(*resolver_inputs));
    *pubkey_hex = NULL;
    *pubkey_file = NULL;
    *qtype = "auto";
    *domain = NULL;
    *local_addr = NULL;
    *status_file = NULL;
    if (adaptive_cache_file) *adaptive_cache_file = NULL;
    if (!adaptive_cache_file || !kcp_window || !noise_timeout_ms || !edns_udp_size ||
        !qname_wire_budget) return -1;
    *kcp_window = 512;
    *noise_timeout_ms = 60000u;
    *edns_udp_size = HC_EDNS_DEFAULT_UDP_SIZE;
    *qname_wire_budget = HC_QNAME_DEFAULT_WIRE_BUDGET;

    for (i = 1; i < argc; ++i) {
        const char *arg = argv[i];
        const char *value = NULL;
        if (!strcmp(arg, "-h") || !strcmp(arg, "--help") ||
            !strcmp(arg, "-help")) {
            return 1;
        }
        if (!strcmp(arg, "-udp") || !strcmp(arg, "--udp")) {
            if (++i >= argc || *resolver || *resolver_count != 0u)
                return -1;
            *resolver = argv[i];
        } else if (!strcmp(arg, "-resolver-cache") ||
                   !strcmp(arg, "--resolver-cache")) {
            size_t j;
            if (*resolver || *resolver_count >= resolver_capacity ||
                i + 2 >= argc || !argv[i + 1][0] || !argv[i + 2][0])
                return -1;
            for (j = 0u; j < *resolver_count; ++j)
                if (strcmp(resolver_inputs[j].endpoint, argv[i + 1]) == 0)
                    return -1;
            resolver_inputs[*resolver_count].endpoint = argv[++i];
            resolver_inputs[*resolver_count].cache_path = argv[++i];
            ++*resolver_count;
        } else if (!strcmp(arg, "-pubkey") || !strcmp(arg, "--pubkey")) {
            if (++i >= argc) return -1;
            *pubkey_hex = argv[i];
        } else if (!strcmp(arg, "-pubkey-file") ||
                   !strcmp(arg, "--pubkey-file")) {
            if (++i >= argc) return -1;
            *pubkey_file = argv[i];
        } else if (!strcmp(arg, "-qtype") || !strcmp(arg, "--qtype")) {
            if (++i >= argc) return -1;
            *qtype = argv[i];
        } else if (!strcmp(arg, "-edns-size") ||
                   !strcmp(arg, "--edns-size")) {
            if (++i >= argc ||
                parse_edns_udp_size(argv[i], edns_udp_size)) {
                fprintf(stderr, "invalid -edns-size: use 0 or 512..4096\n");
                return -1;
            }
            edns_option_set = 1;
        } else if (!strcmp(arg, "-qname-budget") ||
                   !strcmp(arg, "--qname-budget")) {
            if (++i >= argc ||
                parse_qname_wire_budget(argv[i], qname_wire_budget)) {
                fprintf(stderr, "invalid -qname-budget: expected 128..255\n");
                return -1;
            }
            qname_option_set = 1;
        } else if (!strcmp(arg, "-kcp-window") ||
                   !strcmp(arg, "--kcp-window")) {
            if (++i >= argc || parse_kcp_window(argv[i], kcp_window)) {
                fprintf(stderr, "invalid -kcp-window: expected 1..4096\n");
                return -1;
            }
        } else if (!strcmp(arg, "-noise-timeout") ||
                   !strcmp(arg, "--noise-timeout")) {
            if (++i >= argc ||
                parse_noise_timeout_ms(argv[i], noise_timeout_ms)) {
                fprintf(stderr, "invalid -noise-timeout: use 0 or a duration such as 60s\n");
                return -1;
            }
        } else if (!strcmp(arg, "-adaptive-cache") ||
                   !strcmp(arg, "--adaptive-cache")) {
            if (++i >= argc || !argv[i][0] || *adaptive_cache_file)
                return -1;
            *adaptive_cache_file = argv[i];
        } else if (!strcmp(arg, "-status-file") ||
                   !strcmp(arg, "--status-file")) {
            if (++i >= argc || !argv[i][0]) return -1;
            *status_file = argv[i];
        } else if (arg[0] == '-') {
            fprintf(stderr, "unknown option: %s\n", arg);
            return -1;
        } else if (!*domain) {
            *domain = arg;
        } else if (!*local_addr) {
            *local_addr = arg;
        } else {
            fprintf(stderr, "unexpected argument: %s\n", arg);
            return -1;
        }
        (void)value;
    }
    if ((!*resolver && *resolver_count < 2u) ||
        (*resolver && *resolver_count != 0u) || !*domain || !*local_addr)
        return -1;
    if (!!*pubkey_hex == !!*pubkey_file) return -1;
    {
        uint16_t parsed_qtype;
        if (hc_parse_qtype(*qtype, &parsed_qtype) != 0) {
            fprintf(stderr, "unsupported -qtype %s (choose auto, ns, cname, null, mx, txt, or srv)\n",
                    *qtype);
            return -1;
        }
        if (*adaptive_cache_file && parsed_qtype != HC_QTYPE_AUTO) {
            fprintf(stderr, "-adaptive-cache requires -qtype auto\n");
            return -1;
        }
        if (*resolver_count && parsed_qtype != HC_QTYPE_AUTO) {
            fprintf(stderr, "-resolver-cache requires -qtype auto\n");
            return -1;
        }
        if (*resolver_count && (edns_option_set || qname_option_set)) {
            fprintf(stderr,
                    "-edns-size and -qname-budget are selected by resolver caches; do not set them in -resolver-cache mode\n");
            return -1;
        }
        if (*resolver_count && *adaptive_cache_file) {
            fprintf(stderr, "-resolver-cache and -adaptive-cache are mutually exclusive\n");
            return -1;
        }
    }
    return 0;
}

static int split_local_address(const char *address, char **host_out,
                               char **service_out) {
    const char *colon;
    const char *host_start = address;
    size_t host_len;
    char *host, *service;
    if (!address || !*address || !host_out || !service_out) return -1;
    if (address[0] == '[') {
        const char *close = strchr(address, ']');
        if (!close || close[1] != ':' || !close[2]) return -1;
        host_start = address + 1;
        host_len = (size_t)(close - host_start);
        service = strdup(close + 2);
    } else {
        colon = strrchr(address, ':');
        if (!colon || colon == address + strlen(address) - 1) return -1;
        host_len = (size_t)(colon - address);
        service = strdup(colon + 1);
    }
    if (!service) return -1;
    host = malloc(host_len + 1);
    if (!host) {
        free(service);
        return -1;
    }
    if (host_len) memcpy(host, host_start, host_len);
    host[host_len] = '\0';
    *host_out = host;
    *service_out = service;
    return 0;
}

static int open_tcp_listener(const char *address) {
    struct addrinfo hints, *list = NULL, *ai;
    char *host = NULL, *service = NULL;
    int fd = -1, one = 1;
    if (split_local_address(address, &host, &service)) {
        fprintf(stderr, "invalid LOCALADDR %s (expected HOST:PORT)\n", address);
        return -1;
    }
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;
    hints.ai_flags = AI_PASSIVE | AI_NUMERICSERV;
    if (getaddrinfo(*host ? host : NULL, service, &hints, &list) != 0) {
        fprintf(stderr, "cannot resolve local listener address %s\n", address);
        goto done;
    }
    for (ai = list; ai; ai = ai->ai_next) {
        fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd < 0) continue;
        (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        if (bind(fd, ai->ai_addr, ai->ai_addrlen) == 0 &&
            listen(fd, LISTEN_BACKLOG) == 0)
            break;
        close(fd);
        fd = -1;
    }
    if (fd < 0)
        fprintf(stderr, "cannot bind TCP listener at %s: %s\n",
                address, strerror(errno));
done:
    if (list) freeaddrinfo(list);
    free(host);
    free(service);
    return fd;
}

static void bridge_fail(client_worker *worker, const char *direction,
                        int error_code) {
    if (error_code && error_code != EPIPE && error_code != ECONNRESET &&
        error_code != EBADF) {
        fprintf(stderr, "stream %u %s failed: %s\n",
                worker->stream_id, direction, strerror(error_code));
    }
    (void)sd_smux_stream_cancel(worker->stream);
    shutdown(worker->fd, SHUT_RDWR);
}

static int smux_write_all(sd_smux_stream *stream, const uint8_t *data,
                          size_t length) {
    size_t offset = 0;
    while (offset < length) {
        ssize_t n = sd_smux_stream_write(stream, data + offset,
                                         length - offset, -1);
        if (n < 0) return -1;
        if (n == 0) {
            errno = EPIPE;
            return -1;
        }
        offset += (size_t)n;
    }
    return 0;
}

static int tcp_send_all(int fd, const uint8_t *data, size_t length) {
    size_t offset = 0;
    while (offset < length) {
#ifdef MSG_NOSIGNAL
        ssize_t n = send(fd, data + offset, length - offset, MSG_NOSIGNAL);
#else
        ssize_t n = send(fd, data + offset, length - offset, 0);
#endif
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return -1;
        offset += (size_t)n;
    }
    return 0;
}

typedef struct bridge_direction {
    client_worker *worker;
    atomic_int *failed;
    int local_to_remote;
} bridge_direction;

static void *bridge_worker(void *opaque) {
    bridge_direction *direction = (bridge_direction *)opaque;
    client_worker *worker = direction->worker;
    uint8_t buffer[BRIDGE_BUFFER_SIZE];

    if (direction->local_to_remote) {
        for (;;) {
            ssize_t n = recv(worker->fd, buffer, sizeof(buffer), 0);
            if (n < 0 && errno == EINTR) continue;
            if (n == 0) {
                if (sd_smux_stream_close_write(worker->stream) != 0) {
                    atomic_store(direction->failed, 1);
                    bridge_fail(worker, "local EOF / FIN", errno);
                }
                break;
            }
            if (n < 0) {
                int saved = errno;
                atomic_store(direction->failed, 1);
                bridge_fail(worker, "TCP-to-smux", saved);
                break;
            }
            if (smux_write_all(worker->stream, buffer, (size_t)n) != 0) {
                int saved = errno;
                atomic_store(direction->failed, 1);
                bridge_fail(worker, "TCP-to-smux", saved);
                break;
            }
        }
    } else {
        for (;;) {
            ssize_t n = sd_smux_stream_read(worker->stream, buffer,
                                            sizeof(buffer), -1);
            if (n == 0) {
                (void)shutdown(worker->fd, SHUT_WR);
                break;
            }
            if (n < 0) {
                int saved = errno;
                atomic_store(direction->failed, 1);
                bridge_fail(worker, "smux-to-TCP read", saved);
                break;
            }
            if (tcp_send_all(worker->fd, buffer, (size_t)n) != 0) {
                int saved = errno;
                atomic_store(direction->failed, 1);
                bridge_fail(worker, "smux-to-TCP write", saved);
                break;
            }
        }
    }
    return NULL;
}

static void worker_finished(client_worker *worker) {
    app_state *app = worker->app;
    client_worker **link;
    pthread_mutex_lock(&app->workers_lock);
    for (link = &app->workers; *link && *link != worker;
         link = &(*link)->next) { }
    if (*link == worker) {
        *link = worker->next;
        if (app->active_workers) app->active_workers--;
    }
    close(worker->fd);
    pthread_cond_broadcast(&app->workers_changed);
    pthread_mutex_unlock(&app->workers_lock);
    free(worker);
}

static void *client_connection_worker(void *opaque) {
    client_worker *worker = (client_worker *)opaque;
    pthread_t upstream, downstream;
    bridge_direction up_job, down_job;
    atomic_int failed;
    int up_started = 0, down_started = 0;
    atomic_init(&failed, 0);

    fprintf(stderr, "begin stream %08x:%u\n",
            sd_smux_session_conv(worker->app->session), worker->stream_id);

    up_job.worker = worker;
    up_job.failed = &failed;
    up_job.local_to_remote = 1;
    down_job.worker = worker;
    down_job.failed = &failed;
    down_job.local_to_remote = 0;

    if (pthread_create(&upstream, NULL, bridge_worker, &up_job) == 0) {
        up_started = 1;
    } else {
        atomic_store(&failed, 1);
        shutdown(worker->fd, SHUT_RDWR);
    }
    if (up_started && pthread_create(&downstream, NULL, bridge_worker,
                                     &down_job) == 0) {
        down_started = 1;
    } else {
        atomic_store(&failed, 1);
        shutdown(worker->fd, SHUT_RDWR);
    }
    if (up_started) pthread_join(upstream, NULL);
    if (down_started) pthread_join(downstream, NULL);

    if (atomic_load(&failed)) {
        (void)sd_smux_stream_abort(worker->stream);
    } else if (sd_smux_stream_close(worker->stream) != 0) {
        int saved = errno;
        fprintf(stderr, "stream %u close deferred to abort: %s\n",
                worker->stream_id, strerror(saved));
        (void)sd_smux_stream_abort(worker->stream);
    }
    fprintf(stderr, "end stream %08x:%u\n",
            sd_smux_session_conv(worker->app->session), worker->stream_id);
    worker_finished(worker);
    return NULL;
}

static void stop_active_clients(app_state *app) {
    client_worker *worker;
    pthread_mutex_lock(&app->workers_lock);
    for (worker = app->workers; worker; worker = worker->next)
        (void)shutdown(worker->fd, SHUT_RDWR);
    pthread_mutex_unlock(&app->workers_lock);
}

static void wait_active_clients(app_state *app) {
    pthread_mutex_lock(&app->workers_lock);
    while (app->active_workers != 0)
        pthread_cond_wait(&app->workers_changed, &app->workers_lock);
    pthread_mutex_unlock(&app->workers_lock);
}

static int run_session(sd_smux_session *session, int listener) {
    app_state app;
    int rc = 1;

    memset(&app, 0, sizeof(app));
    app.session = session;
    if (pthread_mutex_init(&app.workers_lock, NULL) != 0) return -1;
    if (pthread_cond_init(&app.workers_changed, NULL) != 0) {
        pthread_mutex_destroy(&app.workers_lock);
        return -1;
    }

    while (!stop_requested && !sd_smux_session_is_closed(session)) {
        struct pollfd pfd;
        int poll_rc;
        pfd.fd = listener;
        pfd.events = POLLIN;
        pfd.revents = 0;
        poll_rc = poll(&pfd, 1, SESSION_CHECK_INTERVAL_MS);
        if (poll_rc < 0) {
            if (errno == EINTR) continue;
            fprintf(stderr, "TCP listener poll failed: %s\n", strerror(errno));
            rc = -1;
            break;
        }
        if (poll_rc == 0) continue;
        if (!(pfd.revents & POLLIN)) {
            if (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) {
                fprintf(stderr, "TCP listener stopped unexpectedly\n");
                rc = -1;
                break;
            }
            continue;
        }

        {
            int fd = accept(listener, NULL, NULL);
            client_worker *worker;
            pthread_t thread;
            if (fd < 0) {
                if (errno == EINTR || errno == EAGAIN ||
                    errno == EWOULDBLOCK) continue;
                if (stop_requested) break;
                fprintf(stderr, "TCP accept failed: %s\n", strerror(errno));
                rc = -1;
                break;
            }
            if (sd_smux_session_is_closed(session)) {
                close(fd);
                rc = 1;
                break;
            }

            {
                sd_smux_stream *stream =
                    sd_smux_session_open_stream_ex(session);
                if (!stream) {
                    int saved = errno;
                    close(fd);
                    if (sd_smux_session_is_closed(session)) {
                        rc = 1;
                        break;
                    }
                    fprintf(stderr, "cannot open smux stream: %s\n",
                            strerror(saved));
                    continue;
                }
                worker = calloc(1, sizeof(*worker));
                if (!worker) {
                    (void)sd_smux_stream_abort(stream);
                    close(fd);
                    continue;
                }
                worker->app = &app;
                worker->fd = fd;
                worker->stream = stream;
                worker->stream_id = sd_smux_stream_id(stream);

                pthread_mutex_lock(&app.workers_lock);
                worker->next = app.workers;
                app.workers = worker;
                app.active_workers++;
                pthread_mutex_unlock(&app.workers_lock);

                if (pthread_create(&thread, NULL, client_connection_worker,
                                   worker) != 0) {
                    fprintf(stderr, "cannot start TCP bridge worker\n");
                    (void)sd_smux_stream_abort(stream);
                    worker_finished(worker);
                    continue;
                }
                pthread_detach(thread);
            }
        }
    }

    if (stop_requested) {
        fprintf(stderr, "shutdown requested\n");
        rc = 0;
    } else if (sd_smux_session_is_closed(session)) {
        fprintf(stderr, "smux session closed; reconnect supervisor taking over\n");
        if (rc >= 0) rc = 1;
    }

    stop_active_clients(&app);
    sd_smux_session_shutdown(session);
    wait_active_clients(&app);
    pthread_cond_destroy(&app.workers_changed);
    pthread_mutex_destroy(&app.workers_lock);
    return rc;
}

int main(int argc, char **argv) {
    const char *resolver, *pubkey_hex, *pubkey_file, *qtype, *domain, *local_addr;
    const char *status_file, *adaptive_cache_file;
    resolver_input resolver_inputs[EA_RESOLVER_MAX_ENDPOINTS];
    resolver_choice resolver_choices[EA_RESOLVER_MAX_ENDPOINTS];
    size_t resolver_input_count = 0u, resolver_choice_count = 0u;
    size_t resolver_choice_cursor = 0u;
    int multi_resolver_mode = 0;
    uint8_t pubkey[32];
    uint32_t conv;
    unsigned reconnect_delay = RECONNECT_INITIAL_DELAY_SEC;
    int parse_rc, mtu, listener, exit_status = 0;
    int kcp_window;
    uint64_t noise_timeout_ms;
    uint16_t qtype_code, edns_udp_size, qname_wire_budget;
    struct sigaction action;

    parse_rc = parse_options(argc, argv, &resolver,
                             resolver_inputs, EA_RESOLVER_MAX_ENDPOINTS,
                             &resolver_input_count,
                             &pubkey_hex, &pubkey_file,
                             &qtype, &domain, &local_addr, &status_file,
                             &adaptive_cache_file,
                             &kcp_window, &noise_timeout_ms,
                             &edns_udp_size, &qname_wire_budget);
    if (parse_rc == 1) {
        usage(stdout, argv[0]);
        return 0;
    }
    if (parse_rc != 0) {
        usage(stderr, argv[0]);
        return 2;
    }

    if (hc_parse_qtype(qtype, &qtype_code) != 0) {
        fprintf(stderr, "invalid -qtype: %s\n", qtype);
        return 2;
    }

    if (pubkey_hex) {
        if (decode_pubkey(pubkey_hex, pubkey)) {
            fprintf(stderr, "invalid -pubkey: expected exactly 64 hexadecimal digits\n");
            return 2;
        }
    } else if (read_pubkey_file(pubkey_file, pubkey)) {
        fprintf(stderr, "cannot read -pubkey-file %s as a 64-digit hexadecimal key: %s\n",
                pubkey_file, strerror(errno));
        return 2;
    }

    if (resolver_input_count > 0u) {
        if (load_resolver_choices(resolver_inputs, resolver_input_count,
                                  domain, pubkey, kcp_window,
                                  noise_timeout_ms, resolver_choices,
                                  EA_RESOLVER_MAX_ENDPOINTS,
                                  &resolver_choice_count) != 0) {
            fprintf(stderr, "cannot build an equivalent authenticated resolver failover order\n");
            memset(pubkey, 0, sizeof(pubkey));
            return 2;
        }
        multi_resolver_mode = 1;
        resolver = resolver_choices[0].endpoint;
        qtype_code = resolver_choices[0].profile.spec.qtype;
        edns_udp_size = resolver_choices[0].profile.spec.edns_udp_size;
        qname_wire_budget = resolver_choices[0].profile.spec.qname_wire_budget;
        fprintf(stderr,
                "Engine A resolver failover enabled: %zu ranked candidates; each reconnect requires fresh Noise NK + matching KCP PUSH\n",
                resolver_choice_count);
    }

    if (adaptive_cache_file) {
        ea_cache_key cache_key;
        ea_candidate_stats cached[EA_CAL_MAX_PROBES];
        ea_score_policy policy;
        ea_ranked_candidate selected;
        size_t cached_count = 0;
        uint64_t cache_created = 0;
        uint32_t cache_ttl = 0;
        time_t now = time(NULL);
        int cache_rc;

        memset(&cache_key, 0, sizeof(cache_key));
        cache_key.resolver = resolver;
        cache_key.domain = domain;
        cache_key.server_pubkey = pubkey;
        cache_key.client_profile_version = EA_CACHE_PROFILE_VERSION;
        cache_key.kcp_window = (uint32_t)kcp_window;
        cache_key.handshake_timeout_ms = noise_timeout_ms;
        cache_rc = now < 1 ? -1 :
            ea_calibration_cache_load(adaptive_cache_file, &cache_key,
                                      (uint64_t)now, cached,
                                      EA_CAL_MAX_PROBES, &cached_count,
                                      &cache_created, &cache_ttl);
        if (cache_rc == 1) {
            ea_score_policy_default(&policy);
            cache_rc = ea_select_single_session(cached, cached_count,
                                                 &policy, &selected);
            if (cache_rc == 1) {
                qtype_code = selected.spec.qtype;
                edns_udp_size = selected.spec.edns_udp_size;
                qname_wire_budget = selected.spec.qname_wire_budget;
                fprintf(stderr,
                        "Engine A adaptive cache selected QTYPE=%s EDNS=%u "
                        "QNAME=%u score=%u/10000 samples=%u matched=%u "
                        "p95=%llums (cache age=%llus ttl=%us); profile locked "
                        "for this supervisor\n",
                        hc_qtype_name(qtype_code),
                        (unsigned)edns_udp_size,
                        (unsigned)qname_wire_budget,
                        selected.score_basis_points,
                        selected.attempts, selected.matched_kcp_pushes,
                        (unsigned long long)selected.p95_latency_ms,
                        (unsigned long long)((uint64_t)now - cache_created),
                        cache_ttl);
            } else if (cache_rc == 0) {
                fprintf(stderr,
                        "Engine A adaptive cache has no candidate meeting "
                        "Noise/KCP reliability gates; falling back to legacy "
                        "AUTO defaults\n");
            } else {
                fprintf(stderr,
                        "Engine A adaptive cache entries failed ranking; "
                        "falling back to legacy AUTO defaults\n");
            }
        } else if (cache_rc == 0) {
            fprintf(stderr,
                    "Engine A adaptive cache missing, stale or mismatched; "
                    "falling back to legacy AUTO defaults\n");
        } else {
            fprintf(stderr,
                    "Engine A adaptive cache unavailable (%s); falling back "
                    "to legacy AUTO defaults\n",
                    now < 1 ? "system clock unavailable" : strerror(errno));
        }
    }

    mtu = hc_transport_mtu_ex(domain, qtype_code, qname_wire_budget);
    if (mtu < 80) {
        fprintf(stderr, "domain %s leaves only %d bytes for DNSTT %s payload\n",
                domain, mtu, hc_qtype_name(qtype_code));
        memset(pubkey, 0, sizeof(pubkey));
        return 2;
    }

    memset(&action, 0, sizeof(action));
    action.sa_handler = on_signal;
    sigemptyset(&action.sa_mask);
    (void)sigaction(SIGINT, &action, NULL);
    (void)sigaction(SIGTERM, &action, NULL);
    (void)signal(SIGPIPE, SIG_IGN);

    clear_connected_status(status_file);
    listener = open_tcp_listener(local_addr);
    if (listener < 0) {
        memset(pubkey, 0, sizeof(pubkey));
        return 1;
    }
    fprintf(stderr, "local TCP listener ready at %s\n", local_addr);
    fprintf(stderr,
            "starting SlowDNS supervisor: mode=%s resolver=%s qtype=%s mtu=%d "
            "edns=%u qname_budget=%u reconnect_backoff=1-30s\n",
            multi_resolver_mode ? "resolver-failover" : "fixed",
            resolver, hc_qtype_name(qtype_code), mtu,
            (unsigned)edns_udp_size, (unsigned)qname_wire_budget);


    while (!stop_requested) {
        sd_smux_session *session = NULL;
        uint64_t session_started = 0;
        int session_rc;
        size_t active_choice = 0u;

        if (multi_resolver_mode) {
            resolver_choice refreshed[EA_RESOLVER_MAX_ENDPOINTS];
            size_t refreshed_count = 0u;
            if (load_resolver_choices(resolver_inputs, resolver_input_count,
                                      domain, pubkey, kcp_window,
                                      noise_timeout_ms, refreshed,
                                      EA_RESOLVER_MAX_ENDPOINTS,
                                      &refreshed_count) != 0) {
                fprintf(stderr,
                        "no fresh equivalent resolver cache set; refusing stale resolver choices\n");
                if (wait_reconnect_delay(reconnect_delay) < 0) {
                    fprintf(stderr, "resolver cache retry delay failed: %s\n",
                            strerror(errno));
                    exit_status = 1;
                    break;
                }
                reconnect_delay = next_reconnect_delay(reconnect_delay);
                continue;
            }
            memcpy(resolver_choices, refreshed,
                   refreshed_count * sizeof(resolver_choices[0]));
            resolver_choice_count = refreshed_count;
            if (resolver_choice_cursor >= resolver_choice_count)
                resolver_choice_cursor = 0u;
        }

        if (multi_resolver_mode) {
            size_t offset;
            size_t start_choice = resolver_choice_cursor;
            for (offset = 0u; offset < resolver_choice_count && !stop_requested;
                 ++offset) {
                size_t index = (start_choice + offset) % resolver_choice_count;
                const resolver_choice *choice = &resolver_choices[index];
                int preflight_rc;

                resolver = choice->endpoint;
                qtype_code = choice->profile.spec.qtype;
                edns_udp_size = choice->profile.spec.edns_udp_size;
                qname_wire_budget = choice->profile.spec.qname_wire_budget;
                fprintf(stderr,
                        "trying resolver candidate %s qtype=%s edns=%u qname=%u score=%u/10000\n",
                        resolver, hc_qtype_name(qtype_code),
                        (unsigned)edns_udp_size, (unsigned)qname_wire_budget,
                        choice->resolver_score_basis_points);
                preflight_rc = resolver_choice_preflight(
                    choice, domain, pubkey, kcp_window,
                    noise_timeout_ms, &stop_requested);
                if (stop_requested) break;
                if (preflight_rc != 1) continue;

                if (random_conv(&conv)) {
                    fprintf(stderr,
                            "cannot generate session KCP conversation ID for %s: %s\n",
                            resolver, strerror(errno));
                    continue;
                }
                fprintf(stderr,
                        "opening new smux session on preflight-qualified resolver=%s conv=%08x\n",
                        resolver, conv);
                session = sd_smux_session_open_cancellable_profile(
                    resolver, domain, pubkey, conv, qtype_code,
                    edns_udp_size, qname_wire_budget, kcp_window,
                    noise_timeout_ms, &stop_requested);
                if (stop_requested) break;
                if (session) {
                    active_choice = index;
                    break;
                }
                fprintf(stderr,
                        "session open failed after successful preflight: resolver=%s; trying next ranked endpoint\n",
                        resolver);
            }
            if (!session && !stop_requested)
                resolver_choice_cursor =
                    (start_choice + 1u) % resolver_choice_count;
        } else {
            if (random_conv(&conv)) {
                fprintf(stderr, "cannot generate random KCP conversation ID\n");
            } else {
                fprintf(stderr, "connecting: new KCP conv=%08x\n", conv);
                fprintf(stderr, "starting Noise NK handshake\n");
                session = sd_smux_session_open_cancellable_profile(
                    resolver, domain, pubkey, conv, qtype_code,
                    edns_udp_size, qname_wire_budget, kcp_window,
                    noise_timeout_ms, &stop_requested);
            }
        }

        if (stop_requested) {
            if (session) sd_smux_session_close(session);
            break;
        }

        if (!session) {
            fprintf(stderr,
                    "DNSTT %s / KCP / Noise NK connection attempt failed for all eligible endpoints\n",
                    hc_qtype_name(qtype_code));
        } else {
            session_started = monotonic_ms();
            fprintf(stderr,
                    "Noise NK and smux v2 session ready: resolver=%s qtype=%s conv=%08x\n",
                    resolver, hc_qtype_name(qtype_code),
                    sd_smux_session_conv(session));
            if (write_connected_status(status_file,
                                       sd_smux_session_conv(session)) != 0) {
                fprintf(stderr, "cannot write tunnel status file %s: %s\n",
                        status_file ? status_file : "(unset)", strerror(errno));
                sd_smux_session_close(session);
                exit_status = 1;
                break;
            }

            session_rc = run_session(session, listener);
            clear_connected_status(status_file);
            sd_smux_session_close(session);

            if (session_rc == 0 || stop_requested) break;
            if (session_rc < 0) {
                exit_status = 1;
                break;
            }

            if (monotonic_ms() - session_started >= SESSION_STABLE_RESET_MS) {
                reconnect_delay = RECONNECT_INITIAL_DELAY_SEC;
                if (multi_resolver_mode) resolver_choice_cursor = 0u;
            } else if (multi_resolver_mode) {
                resolver_choice_cursor =
                    (active_choice + 1u) % resolver_choice_count;
            }
        }

        if (!stop_requested) {
            fprintf(stderr, "reconnect in %u second%s\n",
                    reconnect_delay, reconnect_delay == 1 ? "" : "s");
            if (wait_reconnect_delay(reconnect_delay) < 0) {
                fprintf(stderr, "reconnect delay failed: %s\n", strerror(errno));
                exit_status = 1;
                break;
            }
            reconnect_delay = next_reconnect_delay(reconnect_delay);
        }
    }

    if (stop_requested) fprintf(stderr, "SlowDNS C stopped\n");
    close(listener);
    clear_connected_status(status_file);
    memset(pubkey, 0, sizeof(pubkey));
    return exit_status;
}
