#include "autosc_dns.h"

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>

static uint16_t read_be16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

int main(int argc, char **argv) {
    FILE *file;
    long file_size;
    uint8_t *wire = NULL;
    uint8_t *payload = NULL;
    size_t payload_len = 0;
    uint16_t qtype, flags, answers;
    int rc;

    if (argc != 4) {
        fprintf(stderr, "usage: %s <zone-suffix> <qtype> <dns-response.bin>\n", argv[0]);
        return 2;
    }

    qtype = (uint16_t)strtoul(argv[2], NULL, 10);
    file = fopen(argv[3], "rb");
    if (!file) {
        perror("fopen");
        return 2;
    }
    if (fseek(file, 0, SEEK_END) != 0 ||
        (file_size = ftell(file)) < 12 ||
        fseek(file, 0, SEEK_SET) != 0) {
        fclose(file);
        fprintf(stderr, "invalid DNS response file\n");
        return 2;
    }
    wire = (uint8_t *)malloc((size_t)file_size);
    if (!wire) {
        fclose(file);
        return 2;
    }
    if (fread(wire, 1, (size_t)file_size, file) != (size_t)file_size) {
        fclose(file);
        free(wire);
        fprintf(stderr, "cannot read DNS response\n");
        return 2;
    }
    fclose(file);

    flags = read_be16(wire + 2);
    answers = read_be16(wire + 6);
    if ((flags & 0x8000u) == 0 || (flags & 0x000fu) != 0) {
        printf("DNS_REJECT qtype=%u rcode=%u\n", qtype, flags & 0x000fu);
        free(wire);
        return 0;
    }
    if (answers == 0) {
        printf("NO_ANSWER qtype=%u rcode=NOERROR\n", qtype);
        free(wire);
        return 0;
    }

    rc = autosc_dns_decode_response(wire, (size_t)file_size, argv[1],
                                    qtype, &payload, &payload_len);
    if (rc != 0) {
        printf("DECODE_REJECT qtype=%u answers=%u\n", qtype, answers);
    } else if (payload_len == 0) {
        printf("DECODE_OK_EMPTY qtype=%u answers=%u\n", qtype, answers);
    } else {
        printf("DECODE_OK_DATA qtype=%u answers=%u payload_bytes=%zu\n",
               qtype, answers, payload_len);
    }
    free(payload);
    free(wire);
    return 0;
}
