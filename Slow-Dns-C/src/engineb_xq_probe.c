#define _POSIX_C_SOURCE 200809L

#include "engineb_xq_session.h"
#include "smux_session.h"

#include <errno.h>
#include <fcntl.h>
#include <openssl/crypto.h>
#include <openssl/rand.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

static int parse_hex_key(const char *hex, uint8_t output[32]) {
    size_t i;
    if (hex == NULL || output == NULL || strlen(hex) != 64u)
        return -1;
    for (i = 0u; i < 32u; ++i) {
        int high = hex_nibble(hex[i * 2u]);
        int low = hex_nibble(hex[i * 2u + 1u]);
        if (high < 0 || low < 0)
            return -1;
        output[i] = (uint8_t)((high << 4) | low);
    }
    return 0;
}

static int ensure_device_tag_env(void) {
    const char *current = getenv("SC_DEVICE_TAG");
    uint8_t tag[3];
    char encoded[7];
    int written;

    /* The Android launcher supplies one process-local random 3-byte tag. */
    if (current != NULL && *current != '\0')
        return 0;
    if (RAND_bytes(tag, sizeof(tag)) != 1)
        return -1;
    written = snprintf(encoded, sizeof(encoded), "%02x%02x%02x",
                       tag[0], tag[1], tag[2]);
    OPENSSL_cleanse(tag, sizeof(tag));
    if (written != 6 || setenv("SC_DEVICE_TAG", encoded, 1) != 0) {
        OPENSSL_cleanse(encoded, sizeof(encoded));
        return -1;
    }
    OPENSSL_cleanse(encoded, sizeof(encoded));
    return 0;
}

static int parse_uint_option(const char *value, unsigned long minimum,
                             unsigned long maximum, unsigned int *output) {
    unsigned long parsed;
    char *end = NULL;

    if (value == NULL || output == NULL || *value == '\0')
        return -1;
    errno = 0;
    parsed = strtoul(value, &end, 10);
    if (errno != 0 || end == value || *end != '\0' ||
        parsed < minimum || parsed > maximum)
        return -1;
    *output = (unsigned int)parsed;
    return 0;
}

/*
 * Accept either 32 raw bytes or 64 hexadecimal characters (optionally
 * followed by LF/CRLF). The file must be regular and inaccessible to
 * group/other users. Never place a client static private key in argv.
 */
static int read_client_static_key_file(const char *path, uint8_t output[32]) {
    int fd = -1;
    int flags = O_RDONLY;
    struct stat st;
    uint8_t data[67];
    size_t used = 0u;
    int result = -1;

#ifdef O_CLOEXEC
    flags |= O_CLOEXEC;
#endif
#ifdef O_NOFOLLOW
    flags |= O_NOFOLLOW;
#endif
    if (path == NULL || *path == '\0' || output == NULL)
        return -1;

    fd = open(path, flags);
    if (fd < 0)
        goto done;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
        (st.st_mode & 0077) != 0)
        goto done;

    while (used < sizeof(data)) {
        ssize_t count = read(fd, data + used, sizeof(data) - used);
        if (count < 0) {
            if (errno == EINTR)
                continue;
            goto done;
        }
        if (count == 0)
            break;
        used += (size_t)count;
    }
    if (used == sizeof(data))
        goto done;

    if (used == 32u) {
        memcpy(output, data, 32u);
        result = 0;
        goto done;
    }

    while (used != 0u &&
           (data[used - 1u] == (uint8_t)'\n' ||
            data[used - 1u] == (uint8_t)'\r'))
        --used;
    if (used == 64u) {
        char hex[65];
        memcpy(hex, data, 64u);
        hex[64] = '\0';
        result = parse_hex_key(hex, output);
        OPENSSL_cleanse(hex, sizeof(hex));
    }

done:
    if (fd >= 0)
        close(fd);
    OPENSSL_cleanse(data, sizeof(data));
    if (result != 0)
        OPENSSL_cleanse(output, 32u);
    return result;
}

static void print_usage(const char *program) {
    fprintf(stderr,
        "Usage: %s <resolvers-csv> <domain-suffix> <server-pubkey-hex> <EngineB-QTYPE-label> "
        "[paths-per-resolver dns-timeout-ms] "
        "[--noise-mode nk|kk] [--client-static-key-file PATH] "
        "[--noise-timeout-ms N]\n"
        "Optional flags: --paths N --dns-timeout-ms N\n"
        "KK key file: 32 raw bytes or 64 hex chars, regular file mode 0600/0400. "
        "Only use an authorized client identity; do not extract app private keys.\n",
        program);
}

int main(int argc, char **argv) {
    static const char client_identification[] =
        "SSH-2.0-EngineB-XQ-Probe_1.0\r\n";
    uint8_t server_pubkey[32];
    uint8_t client_static_private_key[32] = {0};
    int client_key_loaded = 0;
    int use_kk = 0;
    const char *noise_mode = "nk";
    const char *client_key_file = NULL;
    sd_smux_session *session = NULL;
    sd_smux_stream *stream = NULL;
    char server_identification[256];
    size_t received = 0u;
    ssize_t n;
    unsigned int paths = 8u;
    unsigned int dns_timeout_ms = 3000u;
    unsigned int noise_timeout_ms =
        SD_ENGINEB_NOISE_HANDSHAKE_DEFAULT_TIMEOUT_MS;
    int index = 5;
    int rc = 1;

    if (argc < 5) {
        print_usage(argv[0]);
        return 2;
    }
    if (parse_hex_key(argv[3], server_pubkey) != 0) {
        fprintf(stderr, "Invalid Noise responder public key: expected 64 hex characters\n");
        return 2;
    }

    /* Preserve the original optional positional pair for existing workflows. */
    if (argc >= 7 && argv[5][0] != '-') {
        if (parse_uint_option(argv[5], 1u, 16u, &paths) != 0 ||
            parse_uint_option(argv[6], 250u, 10000u, &dns_timeout_ms) != 0) {
            fprintf(stderr, "Invalid positional paths/DNS timeout values\n");
            return 2;
        }
        index = 7;
    }

    while (index < argc) {
        const char *option = argv[index++];
        const char *value;
        if (index >= argc) {
            fprintf(stderr, "Missing value for option %s\n", option);
            return 2;
        }
        value = argv[index++];

        if (strcmp(option, "--paths") == 0) {
            if (parse_uint_option(value, 1u, 16u, &paths) != 0)
                goto invalid_option;
        } else if (strcmp(option, "--dns-timeout-ms") == 0) {
            if (parse_uint_option(value, 250u, 10000u, &dns_timeout_ms) != 0)
                goto invalid_option;
        } else if (strcmp(option, "--noise-timeout-ms") == 0) {
            if (parse_uint_option(value, 1u,
                    SD_ENGINEB_NOISE_HANDSHAKE_MAX_TIMEOUT_MS,
                    &noise_timeout_ms) != 0)
                goto invalid_option;
        } else if (strcmp(option, "--noise-mode") == 0) {
            if (strcmp(value, "nk") == 0) {
                noise_mode = "nk";
                use_kk = 0;
            } else if (strcmp(value, "kk") == 0) {
                noise_mode = "kk";
                use_kk = 1;
            } else {
                goto invalid_option;
            }
        } else if (strcmp(option, "--client-static-key-file") == 0) {
            client_key_file = value;
        } else {
            fprintf(stderr, "Unknown option: %s\n", option);
            print_usage(argv[0]);
            return 2;
        }
    }

    if ((use_kk && client_key_file == NULL) ||
        (!use_kk && client_key_file != NULL)) {
        fprintf(stderr,
                "KK requires --noise-mode kk and --client-static-key-file; "
                "the key file is not accepted in NK mode.\n");
        return 2;
    }
    if (use_kk) {
        if (read_client_static_key_file(client_key_file,
                                        client_static_private_key) != 0) {
            fprintf(stderr,
                    "Could not read authorized KK key file; require a regular file "
                    "with mode 0600/0400 and 32 raw or 64 hex bytes.\n");
            goto done;
        }
        client_key_loaded = 1;
    }

    if (ensure_device_tag_env() != 0) {
        fprintf(stderr, "Could not generate the Engine B device tag.\\n");
        goto done;
    }

    fprintf(stderr,
            "Opening Engine B DNS/XQ + Noise %s + smux v2 session "
            "(DNS timeout %u ms; Noise handshake deadline %u ms)...\n",
            noise_mode, dns_timeout_ms, noise_timeout_ms);

    if (use_kk) {
        session = sd_engineb_xq_session_open_kk_with_timeout(
            argv[1], argv[2], server_pubkey, client_static_private_key,
            argv[4], paths, dns_timeout_ms, noise_timeout_ms);
    } else {
        session = sd_engineb_xq_session_open_with_timeout(
            argv[1], argv[2], server_pubkey, argv[4],
            paths, dns_timeout_ms, noise_timeout_ms);
    }
    if (session == NULL) {
        fprintf(stderr,
                "Engine B DNS/XQ + Noise %s session did not authenticate; "
                "inspect the DNS/XQ and Noise stage diagnostics above.\n",
                noise_mode);
        goto done;
    }
    fprintf(stderr, "NOISE_%s_AUTHENTICATED; smux v2 session is active.\n",
            use_kk ? "KK" : "NK");

    stream = sd_smux_session_open_stream_ex(session);
    if (stream == NULL) {
        fprintf(stderr, "smux could not open an SSH byte stream: %s\n",
                strerror(errno));
        goto done;
    }

    n = sd_smux_stream_write(stream, client_identification,
                             sizeof(client_identification) - 1u, 5000);
    if (n != (ssize_t)(sizeof(client_identification) - 1u)) {
        fprintf(stderr, "Could not send SSH identification over smux: %s\n",
                strerror(errno));
        goto done;
    }

    while (received < sizeof(server_identification) - 1u) {
        n = sd_smux_stream_read(stream, server_identification + received,
                                sizeof(server_identification) - 1u - received,
                                5000);
        if (n < 0) {
            fprintf(stderr, "Waiting for remote SSH identification failed: %s\n",
                    strerror(errno));
            goto done;
        }
        if (n == 0) {
            fprintf(stderr, "Remote closed the smux stream before SSH identification.\n");
            goto done;
        }
        received += (size_t)n;
        if (memchr(server_identification, '\n', received) != NULL)
            break;
    }
    server_identification[received] = '\0';
    if (strncmp(server_identification, "SSH-2.0-", 8u) != 0 &&
        strncmp(server_identification, "SSH-1.99-", 9u) != 0) {
        fprintf(stderr, "smux stream answered, but not with an SSH identification: %s\n",
                server_identification);
        goto done;
    }

    printf("ENGINEB_XQ_SMUX_SSH_BANNER_OK\n%s", server_identification);
    rc = 0;
    goto done;

invalid_option:
    fprintf(stderr, "Invalid value for option %s\n", argv[index - 2]);
    print_usage(argv[0]);

done:
    if (client_key_loaded || client_static_private_key[0] != 0u)
        OPENSSL_cleanse(client_static_private_key,
                        sizeof(client_static_private_key));
    if (session != NULL)
        sd_smux_session_close(session);
    return rc;
}
