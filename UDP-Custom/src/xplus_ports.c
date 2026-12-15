#include "udpc_protocol.h"

#include <errno.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct udpc_xplus_ctx {
    EVP_MD_CTX *digest;
};

static int xplus_mask(struct udpc_xplus_ctx *ctx,
                      const uint8_t salt[UDPC_XPLUS_SALT_SIZE],
                      uint8_t mask[32])
{
    unsigned int digest_len = 0;
    const char *secret = UDPC_XPLUS_SECRET;

    if (ctx == NULL || ctx->digest == NULL || salt == NULL || mask == NULL) {
        errno = EINVAL;
        return -1;
    }
    if (EVP_DigestInit_ex(ctx->digest, EVP_sha256(), NULL) != 1 ||
        EVP_DigestUpdate(ctx->digest, secret, strlen(secret)) != 1 ||
        EVP_DigestUpdate(ctx->digest, salt, UDPC_XPLUS_SALT_SIZE) != 1 ||
        EVP_DigestFinal_ex(ctx->digest, mask, &digest_len) != 1 ||
        digest_len != 32) {
        errno = EIO;
        return -1;
    }
    return 0;
}

struct udpc_xplus_ctx *udpc_xplus_ctx_new(void)
{
    struct udpc_xplus_ctx *ctx =
        (struct udpc_xplus_ctx *)calloc(1, sizeof(*ctx));
    if (ctx == NULL) return NULL;
    ctx->digest = EVP_MD_CTX_new();
    if (ctx->digest == NULL) {
        free(ctx);
        errno = ENOMEM;
        return NULL;
    }
    return ctx;
}

void udpc_xplus_ctx_free(struct udpc_xplus_ctx *ctx)
{
    if (ctx == NULL) return;
    EVP_MD_CTX_free(ctx->digest);
    ctx->digest = NULL;
    free(ctx);
}

int udpc_xplus_seal_into(struct udpc_xplus_ctx *ctx,
                         const uint8_t *plain, size_t plain_len,
                         uint8_t *wrapped, size_t wrapped_cap,
                         size_t *wrapped_len)
{
    uint8_t mask[32];
    size_t i;
    size_t required;

    if (wrapped_len != NULL) *wrapped_len = 0;
    if (ctx == NULL || (!plain && plain_len) || wrapped == NULL ||
        wrapped_len == NULL || plain_len > SIZE_MAX - UDPC_XPLUS_SALT_SIZE) {
        errno = EINVAL;
        return -1;
    }
    required = UDPC_XPLUS_SALT_SIZE + plain_len;
    if (wrapped_cap < required) {
        errno = ENOSPC;
        return -1;
    }
    if (RAND_bytes(wrapped, UDPC_XPLUS_SALT_SIZE) != 1) {
        errno = EIO;
        return -1;
    }
    if (xplus_mask(ctx, wrapped, mask) != 0)
        return -1;
    for (i = 0; i < plain_len; i++)
        wrapped[UDPC_XPLUS_SALT_SIZE + i] =
            plain[i] ^ mask[i % sizeof(mask)];
    *wrapped_len = required;
    return 0;
}

int udpc_xplus_open_inplace(struct udpc_xplus_ctx *ctx,
                            uint8_t *buffer, size_t wrapped_len,
                            size_t *plain_len)
{
    uint8_t mask[32];
    size_t i;
    size_t decoded_len;

    if (plain_len != NULL) *plain_len = 0;
    if (ctx == NULL || buffer == NULL || plain_len == NULL ||
        wrapped_len < UDPC_XPLUS_SALT_SIZE) {
        errno = EINVAL;
        return -1;
    }
    if (xplus_mask(ctx, buffer, mask) != 0) return -1;

    decoded_len = wrapped_len - UDPC_XPLUS_SALT_SIZE;
    /*
     * The destination index is always 16 bytes behind the source index, so
     * decrypting in place cannot overwrite ciphertext that has not yet read.
     */
    for (i = 0; i < decoded_len; i++)
        buffer[i] = buffer[UDPC_XPLUS_SALT_SIZE + i] ^
                    mask[i % sizeof(mask)];
    *plain_len = decoded_len;
    return 0;
}

int udpc_xplus_seal(const uint8_t *plain, size_t plain_len,
                    uint8_t **out, size_t *out_len)
{
    struct udpc_xplus_ctx *ctx;
    uint8_t *packet;
    size_t capacity;

    if (out != NULL) *out = NULL;
    if (out_len != NULL) *out_len = 0;
    if ((!plain && plain_len) || out == NULL || out_len == NULL ||
        plain_len > SIZE_MAX - UDPC_XPLUS_SALT_SIZE) {
        errno = EINVAL;
        return -1;
    }
    capacity = UDPC_XPLUS_SALT_SIZE + plain_len;
    packet = (uint8_t *)malloc(capacity ? capacity : 1u);
    if (packet == NULL) return -1;
    ctx = udpc_xplus_ctx_new();
    if (ctx == NULL) {
        free(packet);
        return -1;
    }
    if (udpc_xplus_seal_into(ctx, plain, plain_len, packet,
                             capacity, out_len) != 0) {
        udpc_xplus_ctx_free(ctx);
        free(packet);
        return -1;
    }
    udpc_xplus_ctx_free(ctx);
    *out = packet;
    return 0;
}

int udpc_xplus_open(const uint8_t *wrapped, size_t wrapped_len,
                    uint8_t **out, size_t *out_len)
{
    struct udpc_xplus_ctx *ctx;
    uint8_t *plain;
    size_t decoded_len = 0;

    if (out != NULL) *out = NULL;
    if (out_len != NULL) *out_len = 0;
    if (wrapped == NULL || out == NULL || out_len == NULL ||
        wrapped_len < UDPC_XPLUS_SALT_SIZE) {
        errno = EINVAL;
        return -1;
    }
    plain = (uint8_t *)malloc(wrapped_len);
    if (plain == NULL) return -1;
    memcpy(plain, wrapped, wrapped_len);
    ctx = udpc_xplus_ctx_new();
    if (ctx == NULL) {
        free(plain);
        return -1;
    }
    if (udpc_xplus_open_inplace(ctx, plain, wrapped_len, &decoded_len) != 0) {
        udpc_xplus_ctx_free(ctx);
        free(plain);
        return -1;
    }
    udpc_xplus_ctx_free(ctx);
    *out = plain;
    *out_len = decoded_len;
    return 0;
}

int udpc_parse_port_spec(const char *spec, uint16_t **ports, size_t *count)
{
    size_t cap = 0, n = 0;
    uint16_t *result = NULL;
    const char *p;
    if (!spec || !ports || !count) { errno = EINVAL; return -1; }
    p = spec;
    while (*p) {
        char *endptr;
        unsigned long start, end;
        while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') p++;
        if (!*p) break;
        errno = 0; start = strtoul(p, &endptr, 10);
        if (errno || endptr == p || start < 1 || start > 65535) goto invalid;
        p = endptr;
        while (*p == ' ' || *p == '\t') p++;
        end = start;
        if (*p == '-') {
            p++;
            while (*p == ' ' || *p == '\t') p++;
            errno = 0; end = strtoul(p, &endptr, 10);
            if (errno || endptr == p || end < start || end > 65535) goto invalid;
            p = endptr;
        }
        if (end - start + 1 > 65535u - n) { errno = E2BIG; goto fail; }
        while (start <= end) {
            if (n == cap) {
                size_t new_cap = cap ? cap * 2 : 64;
                uint16_t *tmp;
                if (new_cap > 65535u) new_cap = 65535u;
                tmp = (uint16_t *)realloc(result, new_cap * sizeof(*result));
                if (!tmp) goto fail;
                result = tmp; cap = new_cap;
            }
            result[n++] = (uint16_t)start++;
        }
        while (*p == ' ' || *p == '\t') p++;
        if (*p == ',') {
            p++;
            { const char *q = p; while (*q == ' ' || *q == '\t' || *q == '\n' || *q == '\r') q++; if (*q == '\0') goto invalid; }
        } else if (*p != '\0') goto invalid;
    }
    if (n == 0) goto invalid;
    *ports = result; *count = n;
    return 0;
invalid:
    errno = EINVAL;
fail:
    free(result);
    return -1;
}

void udpc_port_hopper_init(struct udpc_port_hopper *h,
                           uint16_t *owned_ports, size_t count, size_t start_index)
{
    size_t i;

    if (!h) return;
    h->ports = owned_ports;
    h->count = count;
    h->cursor = (count && start_index < count) ? start_index : 0;
    memset(h->port_bitmap, 0, sizeof(h->port_bitmap));
    for (i = 0; owned_ports != NULL && i < count; i++) {
        uint16_t port = owned_ports[i];
        if (port != 0)
            h->port_bitmap[(size_t)port >> 3] |=
                (uint8_t)(1u << (port & 7u));
    }
}

int udpc_port_hopper_next(struct udpc_port_hopper *h, uint16_t *port)
{
    if (!h || !port || !h->ports || h->count == 0) { errno = EINVAL; return -1; }
    *port = h->ports[h->cursor];
    h->cursor = (h->cursor + 1u) % h->count;
    return 0;
}

int udpc_port_hopper_contains(const struct udpc_port_hopper *h, uint16_t port)
{
    if (h == NULL || h->ports == NULL || h->count == 0 || port == 0)
        return 0;
    return (h->port_bitmap[(size_t)port >> 3] &
            (uint8_t)(1u << (port & 7u))) != 0;
}

void udpc_port_hopper_destroy(struct udpc_port_hopper *h)
{
    if (!h) return;
    free(h->ports);
    memset(h, 0, sizeof(*h));
}
