#define _POSIX_C_SOURCE 200809L
#include "httpcustom.h"
#include "httpcustom_udp.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static void put_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

int main(int argc, char **argv) {
    const char *test_zone = "ns.test.example.com";
    sd_hc_dns *dns;
    uint8_t packet[35] = {0};
    uint8_t echoed[128];
    size_t echoed_len = 0;
    uint32_t conv = 0x12345678u;
    char udp_endpoint[512];
    sd_hc_dns *ipv6_dns;
    sd_hc_dns *hostname_dns;
    int rc;

    assert(argc == 2);
    assert(strlen(argv[1]) + sizeof("udp://") <= sizeof(udp_endpoint));
    snprintf(udp_endpoint, sizeof(udp_endpoint), "udp://%s", argv[1]);

    /* This Engine A slice supports UDP endpoints only. */
    assert(sd_hc_dns_open_profile("tls://127.0.0.1:853", test_zone,
                                  HC_QTYPE_NS, conv, 1232u, 128u) == NULL);
    assert(sd_hc_dns_open_profile("dot://127.0.0.1:853", test_zone,
                                  HC_QTYPE_NS, conv, 1232u, 128u) == NULL);
    assert(sd_hc_dns_open_profile("https://127.0.0.1:443", test_zone,
                                  HC_QTYPE_NS, conv, 1232u, 128u) == NULL);

    /* IPv6 literal endpoint handling is independent of DNS carrier selection. */
    ipv6_dns = sd_hc_dns_open_profile("udp://[::1]:53", test_zone,
                                      HC_QTYPE_NS, conv, 1232u, 128u);
    assert(ipv6_dns != NULL);
    sd_hc_dns_close(ipv6_dns);

    /* Hostnames use dual-stack lookup; the first system-resolver result wins. */
    hostname_dns = sd_hc_dns_open_profile("udp://localhost:53", test_zone,
                                          HC_QTYPE_NS, conv, 1232u, 128u);
    assert(hostname_dns != NULL);
    sd_hc_dns_close(hostname_dns);
    assert(hc_transport_mtu(test_zone, HC_QTYPE_AUTO) == 130);
    assert(hc_transport_mtu_ex(test_zone, HC_QTYPE_AUTO, 128u) > 0);

    put_le32(packet, conv);
    packet[4] = 81; /* KCP PUSH */
    packet[5] = 0;
    packet[6] = 0x00;
    packet[7] = 0x02;
    put_le32(packet + 8, 1);
    put_le32(packet + 12, 0);
    put_le32(packet + 16, 0);
    put_le32(packet + 20, 11);
    memcpy(packet + 24, "udp-echo!!", 11);
    assert(hc_has_matching_kcp_push(packet, sizeof(packet), conv));

    dns = sd_hc_dns_open_profile(udp_endpoint, test_zone, HC_QTYPE_AUTO, conv,
                                  1232u, 128u);
    assert(dns != NULL);
    assert(sd_hc_dns_set_edns_udp_size(dns, HC_EDNS_DISABLED_UDP_SIZE) == 0);
    assert(sd_hc_dns_set_edns_udp_size(dns, 1232u) == 0);
    assert(sd_hc_dns_set_edns_udp_size(dns, 1400u) == 0);
    assert(sd_hc_dns_set_edns_udp_size(dns, 511u) != 0);
    assert(sd_hc_dns_set_edns_udp_size(dns, 4097u) != 0);
    assert(sd_hc_dns_set_edns_udp_size(dns, 1232u) == 0);
    assert(sd_hc_dns_send(dns, packet, sizeof(packet)) == 0);
    rc = sd_hc_dns_recv(dns, echoed, sizeof(echoed), &echoed_len, 12000);
    if (rc != 1) {
        fprintf(stderr, "DNSTT AUTO UDP receive returned rc=%d len=%zu\n",
                rc, echoed_len);
        sd_hc_dns_close(dns);
        return 1;
    }
    assert(echoed_len == sizeof(packet));
    assert(memcmp(echoed, packet, sizeof(packet)) == 0);
    assert(sd_hc_dns_selected_qtype(dns) == HC_QTYPE_NS);

    /* A 131-byte packet cannot fit the test zone's 130-byte AUTO MTU. */
    assert(sd_hc_dns_send(dns, packet, 131) != 0);
    sd_hc_dns_close(dns);
    puts("DNSTT UDP endpoint parsing, IPv6 literal and AUTO QTYPE interoperability: PASS");
    return 0;
}
