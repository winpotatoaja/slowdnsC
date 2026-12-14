#define _GNU_SOURCE
#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "../udpgw_bridge.c"

/* The bridge object normally links these admission functions from ssh-core.c. */
int ssh_core_reserve_client_slot(int limit)
{
    (void)limit;
    return 1;
}

void ssh_core_release_client_slot(void)
{
}

static struct sockaddr_storage make_ipv4(const char *ip, unsigned short port)
{
    struct sockaddr_storage storage;
    struct sockaddr_in *address = (struct sockaddr_in *)&storage;
    memset(&storage, 0, sizeof(storage));
    address->sin_family = AF_INET;
    address->sin_port = htons(port);
    assert(inet_pton(AF_INET, ip, &address->sin_addr) == 1);
    return storage;
}

static struct sockaddr_storage make_ipv6(const char *ip, unsigned short port,
                                         unsigned int scope_id)
{
    struct sockaddr_storage storage;
    struct sockaddr_in6 *address = (struct sockaddr_in6 *)&storage;
    memset(&storage, 0, sizeof(storage));
    address->sin6_family = AF_INET6;
    address->sin6_port = htons(port);
    address->sin6_scope_id = scope_id;
    assert(inet_pton(AF_INET6, ip, &address->sin6_addr) == 1);
    return storage;
}

int main(void)
{
    struct sockaddr_storage peer4 = make_ipv4("192.0.2.10", 40000);
    struct sockaddr_storage client4_same = make_ipv4("192.0.2.10", 53001);
    struct sockaddr_storage client4_other = make_ipv4("192.0.2.11", 53001);
    struct sockaddr_storage peer6 = make_ipv6("2001:db8::10", 40000, 0);
    struct sockaddr_storage client6_same = make_ipv6("2001:db8::10", 53001, 0);
    struct sockaddr_storage client6_other = make_ipv6("2001:db8::11", 53001, 0);
    struct sockaddr_storage peer6_link = make_ipv6("fe80::1", 40000, 3);
    struct sockaddr_storage client6_scope = make_ipv6("fe80::1", 53001, 4);

    /* A different UDP source port is valid when the source IP matches TCP. */
    assert(same_peer_ip(&peer4, sizeof(struct sockaddr_in),
                        &client4_same, sizeof(struct sockaddr_in)) == 1);
    assert(same_peer_ip(&peer4, sizeof(struct sockaddr_in),
                        &client4_other, sizeof(struct sockaddr_in)) == 0);
    assert(same_peer_ip(&peer4, sizeof(struct sockaddr_in) - 1U,
                        &client4_same, sizeof(struct sockaddr_in)) == 0);
    assert(same_peer_ip(&peer4, sizeof(struct sockaddr_in),
                        &client4_same, sizeof(struct sockaddr_in) - 1U) == 0);

    assert(same_peer_ip(&peer6, sizeof(struct sockaddr_in6),
                        &client6_same, sizeof(struct sockaddr_in6)) == 1);
    assert(same_peer_ip(&peer6, sizeof(struct sockaddr_in6),
                        &client6_other, sizeof(struct sockaddr_in6)) == 0);
    assert(same_peer_ip(&peer6_link, sizeof(struct sockaddr_in6),
                        &client6_scope, sizeof(struct sockaddr_in6)) == 0);
    assert(same_peer_ip(&peer4, sizeof(struct sockaddr_in),
                        &client6_same, sizeof(struct sockaddr_in6)) == 0);

    puts("PASS: UDP ASSOCIATE peer IP validation (IPv4/IPv6)");
    return 0;
}
