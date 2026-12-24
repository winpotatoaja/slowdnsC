#include "engineb_xq_session.h"
#include "smux_session.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int parse_public_key(const char *hex, uint8_t output[32]) {
    size_t i;
    if (hex == NULL || strlen(hex) != 64u)
        return -1;
    for (i = 0u; i < 32u; ++i) {
        unsigned int value = 0u;
        char pair[3];
        char *end = NULL;
        pair[0] = hex[i * 2u];
        pair[1] = hex[i * 2u + 1u];
        pair[2] = '\0';
        value = (unsigned int)strtoul(pair, &end, 16);
        if (end == pair || *end != '\0' || value > 255u)
            return -1;
        output[i] = (uint8_t)value;
    }
    return 0;
}

int main(int argc, char **argv) {
    static const char client_identification[] =
        "SSH-2.0-EngineB-XQ-Probe_1.0\r\n";
    uint8_t server_pubkey[32];
    sd_smux_session *session = NULL;
    sd_smux_stream *stream = NULL;
    char server_identification[256];
    size_t received = 0u;
    ssize_t n;
    unsigned int paths = 8u;
    unsigned int timeout_ms = 3000u;
    char *end = NULL;
    unsigned long parsed;
    int rc = 1;

    if (argc != 5 && argc != 7) {
        fprintf(stderr,
                "Usage: %s <resolvers-csv> <domain-suffix> <server-pubkey-hex> <EngineB-QTYPE-label> [paths-per-resolver] [dns-timeout-ms]\n",
                argv[0]);
        return 2;
    }
    if (parse_public_key(argv[3], server_pubkey) != 0) {
        fprintf(stderr, "Invalid Noise NK public key: expected 64 hex characters\n");
        return 2;
    }
    if (argc == 7) {
        parsed = strtoul(argv[5], &end, 10);
        if (end == argv[5] || *end != '\0' || parsed == 0u || parsed > 16u) {
            fprintf(stderr, "Invalid paths-per-resolver (1..16)\n");
            return 2;
        }
        paths = (unsigned int)parsed;
        end = NULL;
        parsed = strtoul(argv[6], &end, 10);
        if (end == argv[6] || *end != '\0' || parsed < 250u || parsed > 10000u) {
            fprintf(stderr, "Invalid DNS timeout (250..10000 ms)\n");
            return 2;
        }
        timeout_ms = (unsigned int)parsed;
    }

    fprintf(stderr, "Opening Engine B DNS/XQ + Noise NK + smux v2 session...\n");
    session = sd_engineb_xq_session_open(argv[1], argv[2], server_pubkey,
                                         argv[4], paths, timeout_ms);
    if (session == NULL) {
        fprintf(stderr,
                "Engine B stack open failed (DNS/XQ carrier or authenticated Noise NK handshake).\n");
        goto done;
    }
    fprintf(stderr, "NOISE_NK_AUTHENTICATED; smux v2 session is active.\n");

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

done:
    if (session != NULL)
        sd_smux_session_close(session);
    return rc;
}
