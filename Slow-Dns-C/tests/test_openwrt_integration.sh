#!/bin/sh
set -eu

ROOT="$(CDPATH= cd -- "$(dirname "$0")/../.." && pwd)"
cd "$ROOT"

OPENWRT_PACKAGE="Slow-Dns-C/openwrt/Makefile"

grep -Fq 'PKG_NAME:=slowdns' "$OPENWRT_PACKAGE"
grep -Fq 'define Package/slowdns' "$OPENWRT_PACKAGE"
grep -Fq '$(PKG_BUILD_DIR)/slowdns' "$OPENWRT_PACKAGE"
grep -Fq '$(INSTALL_BIN) $(PKG_BUILD_DIR)/slowdns $(1)/usr/bin/slowdns' "$OPENWRT_PACKAGE"
for source in enginea_selector enginea_resolver enginea_cache enginea_calibration; do
    grep -Fq "\$(PKG_BUILD_DIR)/src/$source.c" "$OPENWRT_PACKAGE"
done
grep -Fq 'PKG_RELEASE:=3' "$OPENWRT_PACKAGE"
test -s 'Slow-Dns-C/tests/run_enginea_resolver_failover.sh'
grep -Fq 'enginea-resolver-failover-test' 'Slow-Dns-C/Makefile'
! grep -Fq 'slowdns-c' "$OPENWRT_PACKAGE"
grep -Fq 'HC_QTYPE_AUTO' 'Slow-Dns-C/include/httpcustom.h'
grep -Fq 'HC_QTYPE_TXT' 'Slow-Dns-C/include/httpcustom.h'
test -s 'Slow-Dns-C/include/carrier_registry.h'
test -s 'Slow-Dns-C/src/carrier_registry.c'
test -s 'Slow-Dns-C/include/autosc_carriers.h'
test -s 'Slow-Dns-C/src/autosc_carriers.c'
test -s 'Slow-Dns-C/tests/test_autosc_carriers.c'
test -s 'Slow-Dns-C/include/autosc_dns.h'
test -s 'Slow-Dns-C/src/autosc_dns.c'
test -s 'Slow-Dns-C/tests/test_autosc_dns.c'
test -s 'Slow-Dns-C/tests/test_autosc_udp_interop.c'
test -s 'Slow-Dns-C/tests/test_autosc_go_udp_client.c'
test -s 'Slow-Dns-C/tests/autosc_reference_server.go'
test -s 'Slow-Dns-C/tests/run_autosc_go_udp_interop.sh'
test -s 'Slow-Dns-C/include/autosc_calibration.h'
test -s 'Slow-Dns-C/src/autosc_calibration.c'
test -s 'Slow-Dns-C/tests/test_autosc_calibration.c'
grep -Fq 'build/test_autosc_calibration' 'Slow-Dns-C/Makefile'
grep -Fq 'autosc_calibration' 'Slow-Dns-C/Makefile'
grep -Fq 'build/test_autosc_go_udp_client' 'Slow-Dns-C/Makefile'
grep -Fq 'build/autosc_reference_server' 'Slow-Dns-C/Makefile'
grep -Fq 'run_autosc_go_udp_interop.sh' 'Slow-Dns-C/Makefile'
grep -Fq 'build/test_autosc_carriers' 'Slow-Dns-C/Makefile'
grep -Fq 'build/test_autosc_dns' 'Slow-Dns-C/Makefile'
grep -Fq 'build/test_autosc_udp_interop' 'Slow-Dns-C/Makefile'
! grep -Fq 'autosc_udp_interop.c' "$OPENWRT_PACKAGE"
! grep -Fq 'autosc_carriers.c' "$OPENWRT_PACKAGE"
! grep -Fq 'autosc_dns.c' "$OPENWRT_PACKAGE"
! sed -n '/^build\/slowdns:/,/^$/p' 'Slow-Dns-C/Makefile' | grep -Eq 'autosc_(carriers|dns)\.c'
! sed -n '/^build\/slowdns:/,/^$/p' 'Slow-Dns-C/Makefile' | grep -Fq 'autosc_reference_server'
! grep -Fq 'autosc_reference_server.go' "$OPENWRT_PACKAGE"
! grep -Fq 'test_autosc_go_udp_client.c' "$OPENWRT_PACKAGE"
! grep -Fq 'autosc_calibration.c' "$OPENWRT_PACKAGE"
! grep -Fq 'autosc_calibration.h' "$OPENWRT_PACKAGE"
! sed -n '/^build\/slowdns:/,/^$/p' 'Slow-Dns-C/Makefile' | grep -Fq 'autosc_calibration.c'
grep -Fq 'src/carrier_registry.c' "$OPENWRT_PACKAGE"
grep -Fq 'carrier_registry.h' 'Slow-Dns-C/Makefile'
grep -Fq 'hc_next_auto_qtype' 'Slow-Dns-C/src/httpcustom.c'
grep -Fq 'sd_hc_dns_open_qtype' 'Slow-Dns-C/src/httpcustom_udp.c'
grep -Fq 'sd_smux_session_open_cancellable_profile' 'Slow-Dns-C/src/main.c'
grep -Fq '$(PKG_BUILD_DIR)/src/blake2s.c' "$OPENWRT_PACKAGE"
! grep -Fq 'EVP_blake2s256' 'Slow-Dns-C/src/noise.c'
FORBIDDEN_TEST_DOMAIN='ns-ten.''duduls.my.id'
! grep -R -Fq "$FORBIDDEN_TEST_DOMAIN" Slow-Dns-C
echo "SlowDNS DNSTT carrier OpenWrt packaging checks: PASS"
