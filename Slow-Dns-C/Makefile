CC ?= cc
CFLAGS ?= -O2 -std=c11 -Wall -Wextra -Wpedantic
CPPFLAGS += -Ivendor/kcp
.PHONY: test clean enginea-test enginea-calibrate engineb-xq-runtime test-engineb-xq-integration enginea-resolver-test enginea-resolver-rank enginea-resolver-failover-test
all: build/test_blake2s build/slowdns build/test_httpcustom build/test_autosc_carriers build/test_autosc_dns build/test_autosc_udp_interop build/test_autosc_go_udp_client build/autosc_reference_server build/test_autosc_calibration build/test_xq_packet build/test_xq_receiver build/test_xq_sender build/test_xq_endpoint build/test_xq_paths build/test_xq_upload_window build/test_xq_record_type build/test_xq_carrier build/test_xq_qname build/test_xq_dns_query build/test_xq_dns_response build/test_xq_runtime_stress build/test_httpcustom_udp build/test_enginea_probe build/test_kcp build/test_kcp_interop build/test_kcp_tunnel build/test_noise_kcp build/test_noise build/test_noise_kk build/test_smux build/test_smux_session build/test_smux_keepalive

test: all
	./build/test_blake2s
	sh ./tests/test_cli.sh
	./build/test_httpcustom
	./build/test_autosc_carriers
	./build/test_autosc_dns
	./build/test_autosc_udp_interop
	./tests/run_autosc_go_udp_interop.sh
	./build/test_autosc_calibration
	./build/test_xq_packet
	./build/test_xq_receiver
	./build/test_xq_sender
	./build/test_xq_endpoint
	./build/test_xq_paths
	./build/test_xq_upload_window
	./build/test_xq_record_type
	./build/test_xq_carrier
	./build/test_xq_qname
	./build/test_xq_dns_query
	./build/test_xq_dns_response
	./build/test_xq_runtime_stress
	./tests/run_httpcustom_udp.sh
	./build/test_kcp
	./tests/run_kcp_interop.sh
	./tests/run_kcp_tunnel_loopback.sh
	./tests/run_noise_kcp_interop.sh
	./tests/run_noise_interop.sh
	./tests/run_noise_kk_interop.sh
	./tests/run_smux_interop.sh
	sh ./tests/run_smux_session_interop.sh
	./build/test_smux_keepalive
	sh ./tests/run_slowdns_cli_interop.sh
	sh ./tests/run_supervisor_retry_test.sh
	sh ./tests/test_openwrt_integration.sh

build:
	mkdir -p build

# Experimental Engine B end-to-end runtime probe. Kept out of all/production slowdns.
engineb-xq-runtime: build/engineb-xq-probe

build/engineb-xq-probe: src/engineb_xq_probe.c src/engineb_xq_session.c src/xq_tunnel.c src/xq_packet.c src/xq_receiver.c src/xq_sender.c src/xq_paths.c src/xq_upload_window.c src/xq_record_type.c src/xq_carrier.c src/xq_qname.c src/xq_dns_query.c src/xq_dns_response.c src/noise.c src/blake2s.c src/smux_session.c src/smux_v2.c src/noise_kcp.c src/kcp_tunnel.c src/httpcustom.c src/carrier_registry.c src/httpcustom_udp.c vendor/kcp/ikcp.c include/engineb_xq_session.h include/xq_tunnel.h include/smux_session.h | build
	$(CC) -Iinclude -Ivendor/kcp $(CFLAGS) -Wno-unused-parameter -Werror src/engineb_xq_probe.c src/engineb_xq_session.c src/xq_tunnel.c src/xq_packet.c src/xq_receiver.c src/xq_sender.c src/xq_paths.c src/xq_upload_window.c src/xq_record_type.c src/xq_carrier.c src/xq_qname.c src/xq_dns_query.c src/xq_dns_response.c src/noise.c src/blake2s.c src/smux_session.c src/smux_v2.c src/noise_kcp.c src/kcp_tunnel.c src/httpcustom.c src/carrier_registry.c src/httpcustom_udp.c vendor/kcp/ikcp.c -lcrypto -lpthread -o $@

# Engine A bounded calibration planner and scorer; host-only, not linked into slowdns.
enginea-test: build/test_enginea_calibration build/test_enginea_cache build/test_enginea_selector build/test_enginea_probe build/test_enginea_probe_positive build/test_enginea_resolver
	./build/test_enginea_calibration
	./build/test_enginea_cache
	./build/test_enginea_selector
	./build/test_enginea_resolver

# Deterministic resolver comparison; only identical per-resolver probe matrices qualify.
enginea-resolver-test: build/test_enginea_resolver
	./build/test_enginea_resolver

build/test_enginea_resolver: src/enginea_resolver.c src/enginea_calibration.c src/httpcustom.c src/carrier_registry.c tests/test_enginea_resolver.c include/enginea_resolver.h include/enginea_calibration.h include/httpcustom.h include/carrier_registry.h | build
	$(CC) -Iinclude $(CFLAGS) -Werror src/enginea_resolver.c src/enginea_calibration.c src/httpcustom.c src/carrier_registry.c tests/test_enginea_resolver.c -o $@

enginea-resolver-rank: build/slowdns-enginea-resolver-rank

# Exercise the production supervisor against one blackhole and one independent NK responder.
enginea-resolver-failover-test: build/slowdns build/test_enginea_cache
	sh ./tests/run_enginea_resolver_failover.sh

build/slowdns-enginea-resolver-rank: src/enginea_resolver_rank_main.c src/enginea_resolver.c src/enginea_cache.c src/enginea_calibration.c src/httpcustom.c src/carrier_registry.c include/enginea_resolver.h include/enginea_cache.h include/enginea_calibration.h include/httpcustom.h include/carrier_registry.h | build
	$(CC) -Iinclude $(CFLAGS) -Werror src/enginea_resolver_rank_main.c src/enginea_resolver.c src/enginea_cache.c src/enginea_calibration.c src/httpcustom.c src/carrier_registry.c -lcrypto -o $@


build/test_enginea_calibration: src/enginea_calibration.c src/httpcustom.c src/carrier_registry.c tests/test_enginea_calibration.c include/enginea_calibration.h include/httpcustom.h include/carrier_registry.h | build
	$(CC) -Iinclude $(CFLAGS) -Werror src/enginea_calibration.c src/httpcustom.c src/carrier_registry.c tests/test_enginea_calibration.c -o $@

# Persistent Engine A calibration cache; independent binary format and atomic writer.
build/test_enginea_cache: src/enginea_cache.c src/enginea_calibration.c src/httpcustom.c src/carrier_registry.c tests/test_enginea_cache.c include/enginea_cache.h include/enginea_calibration.h include/httpcustom.h include/carrier_registry.h | build
	$(CC) -Iinclude $(CFLAGS) -Werror src/enginea_cache.c src/enginea_calibration.c src/httpcustom.c src/carrier_registry.c tests/test_enginea_cache.c -lcrypto -o $@

# Deterministic single-session selector; ranks only authenticated cache rows.
build/test_enginea_selector: src/enginea_selector.c src/enginea_calibration.c src/httpcustom.c src/carrier_registry.c tests/test_enginea_selector.c include/enginea_selector.h include/enginea_calibration.h include/httpcustom.h include/carrier_registry.h | build
	$(CC) -Iinclude $(CFLAGS) -Werror src/enginea_selector.c src/enginea_calibration.c src/httpcustom.c src/carrier_registry.c tests/test_enginea_selector.c -o $@

# Standalone calibration CLI; separate from the normal production slowdns binary.
enginea-calibrate: build/slowdns-enginea-calibrate

build/slowdns-enginea-calibrate: src/enginea_calibrate_main.c src/enginea_probe.c src/enginea_cache.c src/enginea_calibration.c src/httpcustom.c src/carrier_registry.c src/httpcustom_udp.c src/kcp_tunnel.c src/noise_kcp.c src/noise.c src/blake2s.c vendor/kcp/ikcp.c include/enginea_probe.h include/enginea_cache.h include/enginea_calibration.h include/noise_kcp.h include/kcp_tunnel.h include/httpcustom_udp.h vendor/kcp/ikcp.h | build
	$(CC) -Iinclude -Ivendor/kcp $(CFLAGS) -Wno-unused-parameter -Werror src/enginea_calibrate_main.c src/enginea_probe.c src/enginea_cache.c src/enginea_calibration.c src/httpcustom.c src/carrier_registry.c src/httpcustom_udp.c src/kcp_tunnel.c src/noise_kcp.c src/noise.c src/blake2s.c vendor/kcp/ikcp.c -lcrypto -lpthread -o $@

# Positive integration client used with the independent Go KCP/Noise NK responder.
build/test_enginea_probe_positive: src/enginea_probe.c src/enginea_calibration.c src/httpcustom.c src/carrier_registry.c src/httpcustom_udp.c src/kcp_tunnel.c src/noise_kcp.c src/noise.c src/blake2s.c vendor/kcp/ikcp.c tests/test_enginea_probe_positive.c include/enginea_probe.h include/enginea_calibration.h include/noise_kcp.h include/kcp_tunnel.h include/httpcustom_udp.h vendor/kcp/ikcp.h | build
	$(CC) -Iinclude -Ivendor/kcp $(CFLAGS) -Wno-unused-parameter -Werror src/enginea_probe.c src/enginea_calibration.c src/httpcustom.c src/carrier_registry.c src/httpcustom_udp.c src/kcp_tunnel.c src/noise_kcp.c src/noise.c src/blake2s.c vendor/kcp/ikcp.c tests/test_enginea_probe_positive.c -lcrypto -lpthread -o $@

# Real NK handshake probe over the production DNS/KCP path; run by the focused UDP fixture.
build/test_enginea_probe: src/enginea_probe.c src/enginea_calibration.c src/httpcustom.c src/carrier_registry.c src/httpcustom_udp.c src/kcp_tunnel.c src/noise_kcp.c src/noise.c src/blake2s.c vendor/kcp/ikcp.c tests/test_enginea_probe.c include/enginea_probe.h include/enginea_calibration.h include/noise_kcp.h include/kcp_tunnel.h include/httpcustom_udp.h vendor/kcp/ikcp.h | build
	$(CC) -Iinclude -Ivendor/kcp $(CFLAGS) -Wno-unused-parameter -Werror src/enginea_probe.c src/enginea_calibration.c src/httpcustom.c src/carrier_registry.c src/httpcustom_udp.c src/kcp_tunnel.c src/noise_kcp.c src/noise.c src/blake2s.c vendor/kcp/ikcp.c tests/test_enginea_probe.c -lcrypto -lpthread -o $@

build/test_blake2s: src/blake2s.c tests/test_blake2s.c include/blake2s.h | build
	$(CC) -Iinclude $(CFLAGS) -Werror src/blake2s.c tests/test_blake2s.c -o $@

build/slowdns: src/main.c src/enginea_selector.c src/enginea_resolver.c src/enginea_cache.c src/enginea_calibration.c src/httpcustom.c src/carrier_registry.c src/httpcustom_udp.c src/kcp_tunnel.c src/blake2s.c src/noise.c src/noise_kcp.c src/smux_session.c src/smux_v2.c vendor/kcp/ikcp.c include/enginea_selector.h include/enginea_resolver.h include/enginea_cache.h include/enginea_calibration.h include/httpcustom.h include/carrier_registry.h include/httpcustom_udp.h include/kcp_tunnel.h include/blake2s.h include/noise.h include/noise_kcp.h include/smux_session.h include/smux_v2.h vendor/kcp/ikcp.h | build
	$(CC) -Iinclude -Ivendor/kcp $(CFLAGS) -Wno-unused-parameter -Werror src/main.c src/enginea_selector.c src/enginea_resolver.c src/enginea_cache.c src/enginea_calibration.c src/httpcustom.c src/carrier_registry.c src/httpcustom_udp.c src/kcp_tunnel.c src/blake2s.c src/noise.c src/noise_kcp.c src/smux_session.c src/smux_v2.c vendor/kcp/ikcp.c -lcrypto -lpthread -o $@

build/test_httpcustom: src/httpcustom.c src/carrier_registry.c tests/test_httpcustom.c include/httpcustom.h include/carrier_registry.h | build
	$(CC) -Iinclude $(CFLAGS) -Werror src/httpcustom.c src/carrier_registry.c tests/test_httpcustom.c -o $@

# Experimental response-RDATA test only; never link this into build/slowdns or OpenWrt.
build/test_autosc_carriers: src/autosc_carriers.c tests/test_autosc_carriers.c include/autosc_carriers.h | build
	$(CC) -Iinclude $(CFLAGS) -Werror src/autosc_carriers.c tests/test_autosc_carriers.c -o $@

# Experimental AutoSC response and DNS-envelope adapter; host tests only.
build/test_autosc_dns: src/autosc_carriers.c src/autosc_dns.c tests/test_autosc_dns.c include/autosc_carriers.h include/autosc_dns.h | build
	$(CC) -Iinclude $(CFLAGS) -Werror src/autosc_carriers.c src/autosc_dns.c tests/test_autosc_dns.c -o $@

# Loopback mock server verifies real UDP QNAME/frame and answer exchange; host-only.
build/test_autosc_udp_interop: src/autosc_carriers.c src/autosc_dns.c tests/test_autosc_udp_interop.c include/autosc_carriers.h include/autosc_dns.h | build
	$(CC) -Iinclude $(CFLAGS) -Werror src/autosc_carriers.c src/autosc_dns.c tests/test_autosc_udp_interop.c -pthread -o $@

# Independent Go reference server; C client exercises the production DNS/RDATA decoder over UDP.
build/test_autosc_go_udp_client: src/autosc_carriers.c src/autosc_dns.c tests/test_autosc_go_udp_client.c include/autosc_carriers.h include/autosc_dns.h | build
	$(CC) -Iinclude $(CFLAGS) -Werror src/autosc_carriers.c src/autosc_dns.c tests/test_autosc_go_udp_client.c -o $@

build/autosc_reference_server: tests/autosc_reference_server.go | build
	go build -trimpath -o $@ $<

# Experimental adaptive calibration/scoring/cache; host tests only.
build/test_autosc_calibration: src/autosc_calibration.c tests/test_autosc_calibration.c include/autosc_calibration.h | build
	$(CC) -Iinclude $(CFLAGS) -Werror src/autosc_calibration.c tests/test_autosc_calibration.c -o $@

# Experimental Engine B XQ packet codec; host tests only, not linked into slowdns/OpenWrt.
build/test_xq_packet: src/xq_packet.c tests/test_xq_packet.c include/xq_packet.h | build
	$(CC) -Iinclude $(CFLAGS) -Werror src/xq_packet.c tests/test_xq_packet.c -o $@

# Experimental Engine B XQ receiver/reordering/SACK page tests; host-only.
build/test_xq_receiver: src/xq_receiver.c tests/test_xq_receiver.c include/xq_receiver.h | build
	$(CC) -Iinclude $(CFLAGS) -Werror src/xq_receiver.c tests/test_xq_receiver.c -o $@

# Engine B XQ sender reliability tests; native 300ms/3s/1s RTO defaults; host-only.
build/test_xq_sender: src/xq_sender.c tests/test_xq_sender.c include/xq_sender.h | build
	$(CC) -Iinclude $(CFLAGS) -Werror src/xq_sender.c tests/test_xq_sender.c -o $@

# Experimental Engine B XQ endpoint integration; host-only and not linked into slowdns/OpenWrt.
build/test_xq_endpoint: src/xq_packet.c src/xq_receiver.c src/xq_sender.c tests/test_xq_endpoint.c include/xq_packet.h include/xq_receiver.h include/xq_sender.h | build
	$(CC) -Iinclude $(CFLAGS) -Werror src/xq_packet.c src/xq_receiver.c src/xq_sender.c tests/test_xq_endpoint.c -o $@

# Experimental Engine B multi-resolver path selection model; host-only.
build/test_xq_paths: src/xq_paths.c tests/test_xq_paths.c include/xq_paths.h | build
	$(CC) -Iinclude $(CFLAGS) -Werror src/xq_paths.c tests/test_xq_paths.c -o $@

# Engine B adaptive upload-window model; native zero start and reply-256 RTT target, host-only.
build/test_xq_upload_window: src/xq_upload_window.c tests/test_xq_upload_window.c include/xq_upload_window.h | build
	$(CC) -Iinclude $(CFLAGS) -Werror src/xq_upload_window.c tests/test_xq_upload_window.c -o $@

# Experimental Engine B QTYPE/option-label map; host tests only, not linked into slowdns.
build/test_xq_record_type: src/xq_record_type.c tests/test_xq_record_type.c include/xq_record_type.h | build
	$(CC) -Iinclude $(CFLAGS) -Werror src/xq_record_type.c tests/test_xq_record_type.c -o $@

# Experimental Engine B XQ DNS-carrier mask/Base32 codec; host-only, never linked into slowdns.
build/test_xq_carrier: src/xq_carrier.c tests/test_xq_carrier.c include/xq_carrier.h | build
	$(CC) -Iinclude $(CFLAGS) -Werror src/xq_carrier.c tests/test_xq_carrier.c -o $@

# Experimental Engine B Base32-to-DNS-QNAME builder; host-only, not linked into slowdns.
build/test_xq_qname: src/xq_qname.c tests/test_xq_qname.c include/xq_qname.h | build
	$(CC) -Iinclude $(CFLAGS) -Werror src/xq_qname.c tests/test_xq_qname.c -o $@

# Experimental Engine B XQ DNS packet builder; host-only, not linked into slowdns.
build/test_xq_dns_query: src/xq_dns_query.c src/xq_qname.c src/xq_record_type.c tests/test_xq_dns_query.c include/xq_dns_query.h include/xq_qname.h include/xq_record_type.h | build
	$(CC) -Iinclude $(CFLAGS) -Werror src/xq_dns_query.c src/xq_qname.c src/xq_record_type.c tests/test_xq_dns_query.c -o $@

# Experimental Engine B XQ DNS response decoder; host-only, not linked into slowdns.
build/test_xq_dns_response: src/xq_dns_response.c src/xq_record_type.c tests/test_xq_dns_response.c include/xq_dns_response.h include/xq_record_type.h | build
	$(CC) -Iinclude $(CFLAGS) -Werror src/xq_dns_response.c src/xq_record_type.c tests/test_xq_dns_response.c -o $@

# Integrated Engine B runtime stress: multiple UDP paths, timeout/fallback,
# bounded receive-queue backpressure/recovery, and shutdown while producers block.
build/test_xq_runtime_stress: src/xq_tunnel.c src/xq_packet.c src/xq_receiver.c src/xq_sender.c src/xq_paths.c src/xq_upload_window.c src/xq_record_type.c src/xq_carrier.c src/xq_qname.c src/xq_dns_query.c src/xq_dns_response.c src/blake2s.c tests/test_xq_runtime_stress.c include/xq_tunnel.h | build
	$(CC) -Iinclude -Ivendor/kcp $(CFLAGS) -DSD_XQ_TESTING -Wno-unused-parameter -Werror src/xq_tunnel.c src/xq_packet.c src/xq_receiver.c src/xq_sender.c src/xq_paths.c src/xq_upload_window.c src/xq_record_type.c src/xq_carrier.c src/xq_qname.c src/xq_dns_query.c src/xq_dns_response.c src/blake2s.c tests/test_xq_runtime_stress.c -lcrypto -lpthread -o $@

build/test_kcp_interop: vendor/kcp/ikcp.c vendor/kcp/ikcp.h tests/test_kcp_interop.c | build
	$(CC) $(CPPFLAGS) $(CFLAGS) vendor/kcp/ikcp.c tests/test_kcp_interop.c -o $@

build/test_httpcustom_udp: src/httpcustom.c src/carrier_registry.c src/httpcustom_udp.c tests/test_httpcustom_udp.c include/httpcustom.h include/carrier_registry.h include/httpcustom_udp.h | build
	$(CC) -Iinclude $(CFLAGS) -Werror src/httpcustom.c src/carrier_registry.c src/httpcustom_udp.c tests/test_httpcustom_udp.c -lpthread -o $@

build/test_kcp_tunnel: src/httpcustom.c src/carrier_registry.c src/httpcustom_udp.c src/kcp_tunnel.c vendor/kcp/ikcp.c tests/test_kcp_tunnel.c include/httpcustom.h include/carrier_registry.h include/httpcustom_udp.h include/kcp_tunnel.h vendor/kcp/ikcp.h | build
	$(CC) -Iinclude -Ivendor/kcp $(CFLAGS) -Wno-unused-parameter -Werror src/httpcustom.c src/carrier_registry.c src/httpcustom_udp.c src/kcp_tunnel.c vendor/kcp/ikcp.c tests/test_kcp_tunnel.c -lpthread -o $@

build/test_noise_kcp: src/blake2s.c src/httpcustom.c src/carrier_registry.c src/httpcustom_udp.c src/kcp_tunnel.c src/noise.c src/noise_kcp.c vendor/kcp/ikcp.c tests/test_noise_kcp.c include/blake2s.h include/httpcustom.h include/carrier_registry.h include/httpcustom_udp.h include/kcp_tunnel.h include/noise.h include/noise_kcp.h vendor/kcp/ikcp.h | build
	$(CC) -Iinclude -Ivendor/kcp $(CFLAGS) -Wno-unused-parameter -Werror src/httpcustom.c src/carrier_registry.c src/httpcustom_udp.c src/kcp_tunnel.c src/blake2s.c src/noise.c src/noise_kcp.c vendor/kcp/ikcp.c tests/test_noise_kcp.c -lcrypto -lpthread -o $@

build/test_noise: src/blake2s.c src/noise.c tests/test_noise.c include/blake2s.h include/noise.h | build
	$(CC) -Iinclude $(CFLAGS) -Werror src/blake2s.c src/noise.c tests/test_noise.c -lcrypto -lpthread -o $@

# Independent Noise_KK app-lock handshake and encrypted-record interoperability client.
build/test_noise_kk: src/blake2s.c src/noise.c tests/test_noise_kk.c include/blake2s.h include/noise.h | build
	$(CC) -Iinclude $(CFLAGS) -Werror src/blake2s.c src/noise.c tests/test_noise_kk.c -lcrypto -lpthread -o $@

build/test_smux: src/smux_v2.c tests/test_smux_v2.c include/smux_v2.h | build
	$(CC) -Iinclude $(CFLAGS) src/smux_v2.c tests/test_smux_v2.c -lpthread -o $@

build/test_smux_session: src/blake2s.c src/httpcustom.c src/carrier_registry.c src/httpcustom_udp.c src/kcp_tunnel.c src/noise.c src/noise_kcp.c src/smux_session.c src/smux_v2.c vendor/kcp/ikcp.c tests/test_smux_session.c include/blake2s.h include/httpcustom.h include/carrier_registry.h include/httpcustom_udp.h include/kcp_tunnel.h include/noise.h include/noise_kcp.h include/smux_session.h include/smux_v2.h vendor/kcp/ikcp.h | build
	$(CC) -Iinclude -Ivendor/kcp $(CFLAGS) -Wno-unused-parameter -Werror src/httpcustom.c src/carrier_registry.c src/httpcustom_udp.c src/kcp_tunnel.c src/blake2s.c src/noise.c src/noise_kcp.c src/smux_session.c src/smux_v2.c vendor/kcp/ikcp.c tests/test_smux_session.c -lcrypto -lpthread -o $@

build/test_smux_keepalive: src/blake2s.c src/httpcustom.c src/carrier_registry.c src/httpcustom_udp.c src/kcp_tunnel.c src/noise.c src/noise_kcp.c src/smux_session.c src/smux_v2.c vendor/kcp/ikcp.c tests/test_smux_keepalive.c include/blake2s.h include/httpcustom.h include/carrier_registry.h include/httpcustom_udp.h include/kcp_tunnel.h include/noise.h include/noise_kcp.h include/smux_session.h include/smux_v2.h vendor/kcp/ikcp.h | build
	$(CC) -Iinclude -Ivendor/kcp $(CFLAGS) -DSMUX_KEEPALIVE_INTERVAL_MS=40 -DSMUX_KEEPALIVE_TIMEOUT_MS=240 -Wno-unused-parameter -Werror src/httpcustom.c src/carrier_registry.c src/httpcustom_udp.c src/kcp_tunnel.c src/blake2s.c src/noise.c src/noise_kcp.c src/smux_session.c src/smux_v2.c vendor/kcp/ikcp.c tests/test_smux_keepalive.c -lcrypto -lpthread -o $@

build/test_kcp: vendor/kcp/ikcp.c vendor/kcp/ikcp.h tests/test_kcp.c | build
	$(CC) $(CPPFLAGS) $(CFLAGS) vendor/kcp/ikcp.c tests/test_kcp.c -o $@


# Test-only Engine B probe. SD_XQ_TESTING permits a loopback DNS port override;
# it is not used by the production runtime target above.
build/engineb-xq-probe-test: src/engineb_xq_probe.c src/engineb_xq_session.c src/xq_tunnel.c src/xq_packet.c src/xq_receiver.c src/xq_sender.c src/xq_paths.c src/xq_upload_window.c src/xq_record_type.c src/xq_carrier.c src/xq_qname.c src/xq_dns_query.c src/xq_dns_response.c src/noise.c src/blake2s.c src/smux_session.c src/smux_v2.c src/noise_kcp.c src/kcp_tunnel.c src/httpcustom.c src/carrier_registry.c src/httpcustom_udp.c vendor/kcp/ikcp.c include/engineb_xq_session.h include/xq_tunnel.h include/smux_session.h | build
	$(CC) -Iinclude -Ivendor/kcp $(CFLAGS) -DSD_XQ_TESTING -Wno-unused-parameter -Werror src/engineb_xq_probe.c src/engineb_xq_session.c src/xq_tunnel.c src/xq_packet.c src/xq_receiver.c src/xq_sender.c src/xq_paths.c src/xq_upload_window.c src/xq_record_type.c src/xq_carrier.c src/xq_qname.c src/xq_dns_query.c src/xq_dns_response.c src/noise.c src/blake2s.c src/smux_session.c src/smux_v2.c src/noise_kcp.c src/kcp_tunnel.c src/httpcustom.c src/carrier_registry.c src/httpcustom_udp.c vendor/kcp/ikcp.c -lcrypto -lpthread -o $@

# Explicit opt-in end-to-end loopback test; intentionally excluded from all/test.
test-engineb-xq-integration: build/engineb-xq-probe-test
	sh ./tests/run_engineb_xq_dns_smux_interop.sh

clean:
	rm -rf build
