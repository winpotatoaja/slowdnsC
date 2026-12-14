#!/usr/bin/env python3
"""Source-level regression guards for SSH-Core lifecycle and scheduling fixes."""
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
core = (ROOT / "ssh-core.c").read_text()
capacity = (ROOT / "client_capacity.h").read_text()
udpgw = (ROOT / "udpgw_bridge.c").read_text()
production_tests = (ROOT / "tests/run-production-daemon-tests.py").read_text()
capacity_tests = (ROOT / "tests/socks-capacity.sh").read_text()
uci_config = (ROOT.parent / "package/passwall-ssh/files/etc/config/passwall-ssh").read_text()
luci_main = (ROOT.parent / "package/passwall-ssh/files/usr/lib/lua/luci/model/cbi/passwall-ssh/main.lua").read_text()
passwall_package = (ROOT.parent / "package/passwall-ssh/Makefile").read_text()
tls = (ROOT / "tls_engine.c").read_text()
tls_header = (ROOT / "tls_engine.h").read_text()
patch15 = (ROOT / "tools/libssh2/patches/15-channel-window-control.py").read_text()
patch22 = (ROOT / "tools/libssh2/patches/22-session-idle-pump-keepalive-ack.py").read_text()
patch23 = (ROOT / "tools/libssh2/patches/23-pipelined-direct-tcpip-open.py").read_text()
patch18 = (ROOT / "tools/libssh2/patches/18-aes-ctr-bulk-and-transport.py").read_text()
crypto_header = (ROOT / "ssh_crypto_detect.h").read_text()
crypto_test = (ROOT / "tests/test_ssh_crypto_detect.c").read_text()


def require(condition, message):
    if not condition:
        raise SystemExit("FAIL: " + message)


def section(source, start, end):
    begin = source.find(start)
    finish = source.find(end, begin + 1) if begin >= 0 else -1
    require(begin >= 0 and finish > begin,
            "source section missing: " + start)
    return source[begin:finish]


# 1. OPEN timeout states: only the actual send owner can pin the session;
# queued-behind tokens are canceled locally; orphan recovery is capacity-based.
require(re.search(r"g_pending_op\s*==\s*PENDING_OPEN\s*&&\s*g_pending_client\s*==\s*c", core) is not None and
        "|| send_owner" in core,
        "transport-blocked OPEN timeout is not scoped to the exact send owner")
require("libssh2_channel_direct_tcpip_open_is_sent(c->open_request)" in core,
        "remote-target timeout is not gated by SENT state")
require("send_socks_err_and_close(epfd, c, 0x04)" in core,
        "remote target timeout does not fail only its SOCKS request")
require("SSH_OPEN_ORPHAN_MAX_MS" not in core and
        "count_orphan_sent_direct_tcpip_opens()" in core and
        "all direct-tcpip OPEN pipeline slots orphaned" in core and
        "libssh2_session_pending_direct_tcpip_opens(session) >=" in core,
        "orphan recovery is not gated by full pipeline exhaustion and queued demand")
require("libssh2_channel_direct_tcpip_open_is_waiting_send_turn" in core and
        "libssh2_channel_direct_tcpip_open_cancel_queued" in core and
        "SSH_OPEN_SOFT_TO_MS" in core,
        "accepted but unsent queued OPEN tokens lack safe local timeout/cancel")
require("libssh2_channel_direct_tcpip_open_is_send_owner" in core,
        "hard OPEN timeout is not scoped to the actual serialized send owner")
require("SSH_CORE_DIRECT_TCPIP_OPEN_DNS_RESERVED 4U" in core and
        "c->target_port != 53U" in core,
        "DNS OPEN capacity is not reserved against web-target blackholes")
require("#define SSH_CORE_OPEN_TARGET_HASH_CAPACITY 2048U" in core and
        "open_target_hash(" in core and "open_target_slot_for(" in core and
        "g_open_target_slots" in core,
        "OPEN scheduler lacks its worker-local destination index")
require("pending_opens_for_target(" not in core and
        "queued_target_is_oldest(" not in core,
        "quadratic per-candidate OPEN destination scans remain")
start_closing = section(core, "static void start_closing_client",
                        "static int client_read_epoll_allowed")
require("release_client_admission_slot(c);" in start_closing,
        "OPEN orphan does not release local client admission capacity")
require("libssh2_channel_direct_tcpip_open_cancel_queued" in start_closing,
        "closing a queued-behind OPEN does not cancel its unsent token")
require("client_slot_reserved" in core and
        "release_client_admission_slot(c);" in core,
        "global client admission slot can be released more than once")

# 2. Queued OPEN EAGAIN must not inherit a stale session OUTBOUND flag.
pump = section(core, "static int pump_ssh_channels",
               "static int has_readable_relay_channel")
opening = section(pump, "if (c->state == ST_SSH_OPENING)",
                  "} else if (c->state == ST_RELAY)")
require("libssh2_channel_direct_tcpip_open_is_waiting_send_turn" in opening and
        opening.find("is_waiting_send_turn") <
        opening.find("libssh2_session_block_directions(session)"),
        "queued-behind OPEN EAGAIN can still become PENDING_OPEN from stale directions")

opening_wait_turn_start = opening.find(
    "} else if (open_rc == LIBSSH2_ERROR_EAGAIN) {"
)
opening_failure_start = opening.find(
    "} else {\n                    if (g_opening_client == c)",
    opening_wait_turn_start + 1
)
require(opening_wait_turn_start >= 0 and
        opening_failure_start > opening_wait_turn_start and
        "if (!libssh2_channel_direct_tcpip_open_is_waiting_send_turn" in
            opening[opening_wait_turn_start:opening_failure_start] and
        "must not close its SOCKS socket" in
            opening[opening_wait_turn_start:opening_failure_start],
        "queued-behind OPEN EAGAIN can still fall through to the SOCKS failure path")
require("libssh2_channel_direct_tcpip_open_is_waiting_send_turn" in patch23 and
        "libssh2_channel_direct_tcpip_open_is_send_owner" in patch23 and
        "libssh2_channel_direct_tcpip_open_cancel_queued" in patch23,
        "libssh2 OPEN API lacks send-turn ownership and safe cancellation")

# 3. Live round-robin cursor: unlink repairs it before storage can be freed.
unlink = section(core, "static void unlink_client_from_active_list",
                 "static int free_client_storage")
require("g_relay_rr_cursor == c" in unlink and
        "g_relay_rr_cursor = (rr_next == c) ? NULL : rr_next" in unlink,
        "unlink does not repair a cursor pointing at the removed client")
require("client_conn_t *relay_rr_start = g_relay_rr_cursor" in pump and
        "g_relay_rr_cursor = next;" in pump and
        "relay_rr_visited < relay_rr_limit" in pump,
        "relay scheduler does not walk using its live cursor")
require("relay_rr_cursor->client_id == relay_rr_start_id" in pump and
        "g_relay_rr_cursor = g_relay_rr_cursor->next" in pump,
        "a completed round-robin pass does not rotate")
require("relay_rr_clients[" not in pump and
        "g_relay_rr_next_client_id" not in core,
        "stale pointer/old ID snapshot scheduler remains")

# 4. No forced zero-timeout epoll spin while a serialized SSH operation waits.
force_block = section(core, "/* No zero-timeout epoll spin",
                      "uint32_t want_up = upstream_epoll_interest")
require("if (g_pending_op == PENDING_NONE &&" in force_block and
        "force_next_tick = 1;" in force_block,
        "force-next-tick is not gated while a libssh2 operation is pending")

# 5. S2C read quantum is computed once per scheduler pass and tracks S2C only.
require("long long      last_s2c_rx_ms;" in core and
        "#define S2C_ACTIVITY_WINDOW_MS 1000LL" in core,
        "S2C activity timestamp/window is missing")
require("c->last_s2c_rx_ms = c->last_activity_ms;" in pump and
        "c->last_s2c_rx_ms" in core,
        "S2C activity is not recorded when SSH payload arrives")
require("size_t s2c_read_quantum = s2c_read_quantum_for_clients();" in pump and
        pump.count("s2c_read_quantum_for_clients()") == 1 and
        "s2c_read_quantum_for_clients()" not in pump[pump.find("while (c &&"):],
        "S2C quantum is still recomputed inside the relay loop")
require("(c->s2c.used > 0U || recent_s2c_activity)" in core,
        "C2S-only traffic or generic activity still consumes S2C budget")

# 6. Session pump preserves progress on both inbound EAGAIN and no-new-packet
# returns after earlier packets were consumed in the same call.
require(patch22.count("return packets > 0U ? 1 : 0;") == 2,
        "session pump loses progress on one of its drained-input return paths")
pump_start = patch22.find("LIBSSH2_API int\nlibssh2_session_pump")
pump_end = patch22.find("\n'''", pump_start)
require(pump_start >= 0 and pump_end > pump_start and
        "if(rc >= 0)" in patch22[pump_start:pump_end] and
        "if(rc > 0)" not in patch22[pump_start:pump_end],
        "session pump still ignores zero-return packets consumed by transport_read")

# The session-free path must discard an incomplete OPEN transport packet
# before freeing its borrowed request buffer, and close remaining channels
# locally instead of retrying a mismatched partial packet forever.
session_free_patch = section(patch23, "def patch_session_free",
                             "def patch_public_header")
require("session->direct_open_send_pending" in session_free_patch and
        "session->packet.olen = 0;" in session_free_patch and
        "session->packet.odata = NULL;" in session_free_patch and
        "session->packet.osent = 0;" in session_free_patch and
        "session->packet.ototal_num = 0;" in session_free_patch and
        "session->socket_state = LIBSSH2_SOCKET_DISCONNECTED;" in session_free_patch,
        "session-free does not discard a pending OPEN transport buffer before token cleanup")

# 7. Pending direct-tcpip channel teardown removes queued DATA packets and
# rejects malformed OPEN confirmations with a zero remote packet size.
release_channel = section(patch23, "static void direct_open_release_channel",
                          "static void direct_open_release_request")
require("SSH_MSG_CHANNEL_DATA" in release_channel and
        "SSH_MSG_CHANNEL_EXTENDED_DATA" in release_channel and
        "_libssh2_packet_ask" in release_channel,
        "abandoned OPEN channel does not remove queued payload packets")
require("channel->local.close = 1;" in release_channel and
        "channel->remote.close = 1;" in release_channel,
        "abandoned OPEN channel is not marked closed before release")
require("remote_packet_size == 0U" in patch23 and
        "Invalid zero channel packet size" in patch23,
        "OPEN confirmation does not reject zero remote packet size")

# 8. Pipeline bounds and packet window values agree between daemon and patches.
require("#define SSH_CORE_DIRECT_TCPIP_OPEN_MAX 16U" in core and
        "#define SSH_CORE_DIRECT_TCPIP_OPEN_PER_TARGET_MAX 8U" in core,
        "SSH-Core global/per-target OPEN limits are missing")

# This is one C translation unit, so it must contain one OPEN admission
# path. Local FIFO wait is free; the response budget starts only after
# libssh2 has accepted the request token.
open_admission_guard = (
    "if (c->open_request) {\n"
    "            /*\n"
    "             * This request has entered libssh2's OPEN pipeline."
)
require(core.count("c->open_started_ms = now_ms();") == 1 and
        core.count(open_admission_guard) == 1,
        "OPEN timeout starts before a queued request is admitted by libssh2")
require("MAX_INFLIGHT = 16" in patch23 and
        "#define LIBSSH2_DIRECT_TCPIP_OPEN_MAX    16U" in patch23,
        "libssh2 direct-tcpip OPEN limit is not sixteen")
require("WINDOW_BYTES = 2 * 1024 * 1024" in patch15 and
        "initial receive window 2 MiB" in patch15,
        "patch 15 values or diagnostic labels are not synchronized")
require("#define S2C_SSH_WINDOW_INITIAL_SIZE (2U * 1024U * 1024U)" in core and
        "#define S2C_SSH_READ_QUANTUM_MIN_BYTES 8192U" in core and
        "budget += active_relays * S2C_SSH_WINDOW_INITIAL_SIZE;" in core and
        "active_relays * (S2C_SSH_WINDOW_INITIAL_SIZE +" in core,
        "SSH-Core 2 MiB receive-window policy/budget is not synchronized")

# 9. Shutdown does not treat an ordinary ST_CLOSING channel as pinned caller
# memory, and session_free does not wait on a stopped TLS notify fd.
shutdown_guard = section(core, "static int has_pending_libssh2_work_for_shutdown",
                         "/* ============================================================")
require("g_pending_op != PENDING_NONE" in shutdown_guard and
        "c->write_pending && !c->write_waiting_window" in shutdown_guard and
        "c->state == ST_CLOSING" not in shutdown_guard,
        "shutdown skip predicate still treats all closing channels as pinned")
free_helper = section(core, "static int session_free_terminal_transport",
                      "static void on_sig")
require("libssh2_session_free(*session)" in free_helper and
        "wait_upstream_event" not in free_helper and
        "while (" not in free_helper,
        "terminal session_free still waits after TLS owner join")
shutdown_tail = core[core.find("int tls_engine_joined = (uctx.tls == NULL);"):]
order = [
    shutdown_tail.find("tls_engine_stop(uctx.tls"),
    shutdown_tail.find("tls_engine_join(uctx.tls)"),
    shutdown_tail.find("uctx.tx_terminal = 1;"),
    shutdown_tail.find("session_free_terminal_transport(&session)"),
    shutdown_tail.find("tls_engine_destroy(uctx.tls)"),
]
require(all(pos >= 0 for pos in order) and order == sorted(order),
        "TLS/libssh2 shutdown lifetime ordering is unsafe")
require("Local close_notify is sent" in tls,
        "TLS shutdown still waits for peer close_notify")

# 10. Upstream liveness is based on bytes received from the peer, not local TX.
recv_cb = section(core, "static ssize_t ssh_recv_cb_impl",
                  "/* Time the callback")
require("long long last_peer_rx_ms;" in core and
        ".last_peer_rx_ms = now_ms()" in core,
        "peer-RX liveness timestamp is not declared and initialized")
require(recv_cb.count("u->last_peer_rx_ms = received_at;") == 3 and
        recv_cb.count("u->last_activity_ms = received_at;") == 3,
        "one or more successful SSH receive paths do not refresh peer-RX time")
keepalive_scheduler = section(core, "int keepalive_due =",
                              "/* No zero-timeout epoll spin")
require("now_msec - uctx.last_peer_rx_ms" in keepalive_scheduler and
        "last_activity_ms" not in keepalive_scheduler,
        "keepalive scheduling still lets local TX activity postpone peer probes")
drain_helper = section(core, "static int settle_terminal_channel_read",
                       "static long long keepalive_reply_timeout_ms")
require("S2C drain forced: channel EOF" not in drain_helper and
        "upstream_read_stalled = 1;" in drain_helper,
        "per-channel forced-drain log spam remains")
require('log_red("Upstream forced teardown:' in core and
        "stalled_channels" in core and "incomplete_channels" in core,
        "aggregate upstream teardown diagnostics are missing")

# 11. Runtime uses 3-second SSH probes with a bounded 12-second reply timeout.
apply_script = (ROOT.parent / "package/passwall-ssh/files/usr/share/passwall-ssh/passwall-ssh-apply.sh").read_text()
timeout_helper = section(core, "static long long keepalive_reply_timeout_ms",
                         "static void note_keepalive_probe_sent")
require('write_env KEEPALIVE "3"' in apply_script,
        "runtime SSH keepalive interval is not three seconds")
require("interval * 3000LL" in timeout_helper and
        "timeout_ms < 12000LL" in timeout_helper and
        "timeout_ms = 12000LL" in timeout_helper,
        "3-second keepalive reply timeout is not bounded at twelve seconds")

# 12. TLS endpoint fallback covers the address pool with a bounded total budget.
require("#define TCP_CONNECT_MAX_ADDRS 32" in core and
        "#define TLS_CONNECT_MAX_ADDR_ATTEMPTS TCP_CONNECT_MAX_ADDRS" in core,
        "TLS fallback does not cover the full TCP candidate address limit")
require("#define TLS_CONNECT_TOTAL_TIMEOUT_MS 25000" in core and
        "#define TLS_HANDSHAKE_ATTEMPT_TIMEOUT_MS 4000" in core and
        "long long overall_deadline_ms" in core and
        "tls_connect_deadline_ms" in core,
        "TLS fallback lacks a shared deadline and bounded per-address handshake")
require('log_red("[TLS] TLS Engine handshake failed error=' not in core,
        "per-address TLS handshake failure details still flood the main log")

# 13. Raw TLS/no-payload profiles must not advertise HTTP/1.1 ALPN.
# ssh-core.c is one translation unit with one production TLS startup path;
# the payload test must precede TLS setup and gate HTTP ALPN.
payload_detection_positions = [
    match.start() for match in re.finditer(
        r"int payload_starts_http_request =", core
    )
]
alpn_setup_positions = [
    match.start() for match in re.finditer(
        r"static const unsigned char alpn_http11", core
    )
]
require(len(payload_detection_positions) == 1 and
        len(alpn_setup_positions) == 1 and
        all(payload_pos < alpn_pos for payload_pos, alpn_pos in
            zip(payload_detection_positions, alpn_setup_positions)) and
        len(re.findall(
            r"if \(payload_starts_http_request &&\s*"
            r"SSL_CTX_set_alpn_protos\(ssl_ctx, alpn_http11",
            core,
        )) == 1,
        "HTTP payload detection/ALPN gating is not present in the production TLS startup path")

# 14. HEAD payload responses are bodyless even when framing headers exist.
head_helper = section(core, "static int starts_with_head_request",
                      "/* ============================================================")
require('strncasecmp(s, "HEAD ", 5) == 0' in head_helper and
        "uctx.expect_head_response = starts_with_head_request(translated);" in core,
        "HEAD payload is not detected before the split-send path")
http_response = section(core, "static int consume_one_http_response",
                        "static ssize_t mark_upstream_rx_terminal")
head_check = http_response.find("if (u->expect_head_response && code >= 200)")
require(head_check >= 0 and
        head_check < http_response.find("int legacy_200_tunnel") and
        head_check < http_response.find("if(chunked)") and
        "u->expect_head_response = 0;" in http_response,
        "HEAD response framing can still wait for a body or become a false 200 tunnel")

# 15. TLS handshake failures retain OpenSSL's alert/error reason for the log.
require("char startup_error_detail[256];" in tls and
        "ERR_error_string_n(code, openssl_detail" in tls and
        "tls_engine_copy_start_error_detail" in tls_header and
        "tls_engine_copy_start_error_detail(" in core and
        "handshake_detail" in core,
        "TLS handshake failure detail is not preserved from the TLS owner thread")

# 16. HTTP payload detection accepts extension methods such as BMOVE.
http_method_detector = section(core, "static int is_http_token_char",
                               "static int starts_with_head_request")
require("while (is_http_token_char((unsigned char)*p))" in http_method_detector and
        'strncasecmp(p, "HTTP/1.1", 8)' in http_method_detector and
        "BMOVE" in http_method_detector,
        "HTTP payload detection still rejects extension methods such as BMOVE")

# 17. A split payload must send its continuation after HTTP 100 Continue,
# rather than waiting for a final response before sending the body/next segment.
split_continue_loops = re.findall(
    r"\} while \(split_rc == 0 && !uctx\.tunnel_established &&\s*"
    r"uctx\.last_http_code >= 100 && uctx\.last_http_code < 200 &&\s*"
    r"uctx\.last_http_code != 100\);",
    core,
)
require(len(split_continue_loops) == 1,
        "production SSH-Core split path must stop waiting on HTTP 100 Continue")

# 18. HTTP payload detection runs before macro expansion, so [protocol] and
# escaped line-ending delimiters must still identify the initial HTTP request.
http_method_variants = re.findall(
    r"int protocol_macro = strncasecmp\(p, \"\[protocol\]\", 10\) == 0;",
    core,
)
require(len(http_method_variants) == 1 and
        core.count("delimiter == 0x5c") == 1,
        "production SSH-Core payload detection must recognize [protocol] before expansion")

# 19. ssh-core.c must remain one complete translation unit. This catches
# accidental duplicate source appended after the parser-test guard.
source_lines = core.splitlines()
require(core.rstrip().endswith("#endif /* SSH_CORE_PARSER_TEST */") and
        sum(line.startswith("int main(") for line in source_lines) == 1 and
        sum(line.startswith("static int b64_val(") for line in source_lines) == 1 and
        sum(line.startswith("static void perf_log_interval(") for line in source_lines) == 1,
        "ssh-core.c contains a trailing duplicate or partial source block")

# 20. SSH/TLS cipher preference is selected from runtime CPU features,
# AES-256-GCM remains available as an SSH compatibility fallback, and
# non-AES CPUs prefer ChaCha for both TLS 1.2 and TLS 1.3.
require("aes256-gcm@openssh.com" in crypto_header and
        crypto_header.count("aes256-gcm@openssh.com") == 2,
        "SSH cipher preferences do not include AES-256-GCM in both profiles")
require("SSH_CRYPTO_TLS13_SOFTWARE_PREFERENCE" in crypto_header and
        "SSH_CRYPTO_TLS12_SOFTWARE_PREFERENCE" in crypto_header and
        "TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384" in crypto_header and
        "ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:DEFAULT" in crypto_header,
        "runtime TLS 1.2/1.3 software preference lists are incomplete")
tls_cipher_setup = section(core, "if (!ssh_crypto_aes_gcm_accelerated())",
                           "if (cfg.tls_diag)")
require("SSL_CTX_set_ciphersuites(" in tls_cipher_setup and
        "SSH_CRYPTO_TLS13_SOFTWARE_PREFERENCE" in tls_cipher_setup and
        "SSL_CTX_set_cipher_list(" in tls_cipher_setup and
        "SSH_CRYPTO_TLS12_SOFTWARE_PREFERENCE" in tls_cipher_setup and
        "#if defined(SSH_CORE_MIPSEL_24KC)" not in core,
        "TLS cipher selection is not runtime-based for TLS 1.2 and TLS 1.3")
require("SSH_CRYPTO_TLS13_SOFTWARE_PREFERENCE" in crypto_test and
        "SSH_CRYPTO_TLS12_SOFTWARE_PREFERENCE" in crypto_test,
        "TLS software preference strings are not covered by crypto unit tests")

# Missing kernel topology files now fall back to process-visible logical CPUs.
topology = section(core, "static long detect_available_physical_core_count",
                   "/* CPU count selects auxiliary socket-I/O threads")
require("fallback_core_count" in topology and
        topology.count("return fallback_core_count;") == 3 and
        "return unique_cores;" in topology,
        "physical-core detection does not fall back when sysfs topology is incomplete")

# libssh2 1.11.1 AES-GCM length underflow/OOB hardening is backported before
# AES-GCM is offered during SSH negotiation.
require("blocksize < (size_t)(aadlen + authenticationtag)" in patch18 and
        "guard AES-GCM packet lengths before unsigned subtraction" in patch18,
        "libssh2 AES-GCM packet-length security backport is missing")


# 21. A client waiting in the daemon's local OPEN FIFO has an independent
# queue timestamp and timeout; it must not depend on open_started_ms, which
# deliberately starts only after libssh2 accepts a token.
queue_timeout = section(
    core,
    "long long queued_elapsed = now_msec - c->open_queued_at_ms;",
    "} else if (c->state == ST_SSH_OPENING && c->open_started_ms > 0)",
)
require("static long long now_ms(void);" in core and
        core.find("static long long now_ms(void);") < core.find("static void enqueue_open_client(") and
        "long long      open_queued_at_ms;" in core and
        "c->open_queued_at_ms = now_ms();" in core and
        "c->open_queued_at_ms = 0;" in core and
        "queued_elapsed >= SSH_OPEN_SOFT_TO_MS" in queue_timeout and
        "dequeue_open_client(c);" in queue_timeout and
        "send_socks_err_and_close(epfd, c, 0x04);" in queue_timeout,
        "local OPEN FIFO requests can still wait forever without an independent deadline")

# 22. UDP datagram construction failures must release the gateway writer lock,
# and frame allocation must happen before get_flow_id commits an LRU mapping.
udp_dispatch = section(udpgw, "static int process_datagram_now(",
                        "static int read_gateway_frame(")
size_error = udp_dispatch.find("if (frame_len > GW_MAX_FRAME)")
alloc_error = udp_dispatch.find("if (!frame)")
flow_mutation = udp_dispatch.find("get_flow_id(assoc")
require(size_error >= 0 and alloc_error > size_error and
        flow_mutation > alloc_error and
        "if (frame_len > GW_MAX_FRAME) {\n        pthread_mutex_unlock(&g_write_lock);" in udp_dispatch and
        "if (!frame) {\n        pthread_mutex_unlock(&g_write_lock);" in udp_dispatch and
        "free(frame);\n        pthread_mutex_unlock(&g_write_lock);" in udp_dispatch,
        "UDPGW error paths leak the writer mutex or mutate the flow table before frame allocation")


# 23. Stop and reader cleanup use the same gateway descriptor lock order.
# stop() must keep g_write_lock until its shutdown() has acted on the captured
# descriptor, so the reader cannot close it and permit FD-number reuse first.
stop_body = udpgw[udpgw.find("void udpgw_bridge_stop(void)"):]
write_lock = stop_body.find("pthread_mutex_lock(&g_write_lock);")
global_lock = stop_body.find("pthread_mutex_lock(&g_lock);")
gateway_shutdown = stop_body.find("if (gateway_fd >= 0) (void)shutdown(gateway_fd, SHUT_RDWR);")
write_unlock = stop_body.find("pthread_mutex_unlock(&g_write_lock);", gateway_shutdown)
wait_for_workers = stop_body.find("while (g_assoc_count > 0 || g_reader_count > 0)")
require(write_lock >= 0 and global_lock > write_lock and
        gateway_shutdown > global_lock and write_unlock > gateway_shutdown and
        wait_for_workers > write_unlock,
        "UDPGW stop can race reader close and shutdown a reused gateway FD")


# 24. Raw HTTP detection understands leading payload macros before expansion,
# including [method], method rotations/random choices, and line-break macros.
http_detector = section(
    core,
    "static const char *skip_http_leading_line_macros",
    "static int starts_with_connect_request",
)
require("skip_http_leading_line_macros(s)" in http_detector and
        'strncasecmp(p, "[method]", 8)' in http_detector and
        'strncasecmp(p, "[rotate=", 8)' in http_detector and
        'strncasecmp(p, "[random=", 8)' in http_detector and
        'strncasecmp(p, "[crlf]", 6)' in http_detector and
        'strncasecmp(p, "[lf]", 4)' in http_detector and
        'strncasecmp(p, "[cr]", 4)' in http_detector and
        "if (item == end) return 0;" in http_detector,
        "raw HTTP detector does not recognize leading method/line macros or rejects empty method lists")
require("raw_payload && starts_with_http_request(raw_payload)" in core,
        "HTTP ALPN decision no longer uses the macro-aware raw payload detector")

# 25. Backslash-unescape allocation failures must propagate as NULL rather
# than returning silently truncated payload data.
unescape = section(core, "static char *unescape_backslashes",
                   "static int gen_ws_key")
require("if (!src)" in unescape and "if (sb.failed)" in unescape and
        "free(sb.data);" in unescape and "if (!sb.data) {" in unescape and
        "if (!sb.data) return NULL;" in unescape,
        "unescape_backslashes does not propagate input/allocation failure")

# 26. All pointer-valued epoll cookies are written through u64 so 32-bit
# pointer assignments cannot leave stale upper bits that resemble CLIENT_EVENT_TAG.
require("static uint64_t epoll_pointer_token(const void *ptr)" in core and
        "return (uint64_t)(uintptr_t)ptr;" in core and
        ".data.ptr" not in core and
        ".data.u64 = epoll_pointer_token(" in core and
        "ev.data.u64 = epoll_pointer_token(&g_upstream_tag);" in core,
        "epoll pointer sentinels are not explicitly zero-extended into the u64 event field")

# 27. The TLS RX-full wake handshake is sequentially consistent across the
# waiter flag and ring head publication, preventing both threads from seeing
# the old state on weakly ordered architectures.
rx_wait_helper = section(tls, "static int ring_free_after_rx_wait_publish",
                         "/* Nonblocking readiness probe")
rx_waiter = section(tls, "When the RX ring is full, publish the wait state",
                    "poll() reports POLLERR/POLLHUP")
rx_consumer = section(tls, "ssize_t tls_engine_recv",
                      "int tls_engine_notify_fd")
ring_header = (ROOT / "spsc_rb.h").read_text()
ring_read_ordered = section(
    ring_header,
    "static inline int spsc_rb_commit_read_ordered",
    "static inline int spsc_rb_commit_read(",
)
ring_read_commit = section(
    ring_header,
    "static inline int spsc_rb_commit_read_seq_cst",
    "#endif",
)
require("__ATOMIC_SEQ_CST" in rx_wait_helper and
        "__ATOMIC_SEQ_CST" in rx_waiter and
        "ring_free_after_rx_wait_publish(&engine->tls_to_ssh)" in rx_waiter and
        "spsc_rb_commit_read_seq_cst(&engine->tls_to_ssh" in rx_consumer and
        "__ATOMIC_SEQ_CST" in ring_read_ordered and
        "__ATOMIC_RELEASE" in ring_read_ordered and
        "spsc_rb_commit_read_ordered(q, ticket, length, 1)" in ring_read_commit and
        rx_consumer.find("spsc_rb_commit_read_seq_cst(&engine->tls_to_ssh") <
        rx_consumer.find("__atomic_exchange_n(&engine->rx_space_waiting, 0"),
        "TLS RX-space notification can still lose the consumer's wakeup")


# 28. The production daemon test harness must define its log-count waiter
# only once; duplicate definitions silently shadow the first implementation.
require(len(re.findall(r"^def wait_for_log_count\(", production_tests, re.MULTILINE)) == 1,
        "production daemon test harness contains duplicate wait_for_log_count definitions")


# 29. NOFILE admission is a weighted process-wide FD budget: an ordinary
# accepted client owns one slot, while UDP ASSOCIATE reserves a second slot
# for its UDP relay socket and transfers both slots to the bridge worker.
assoc_start = section(udpgw, "int udpgw_bridge_start_association(",
                    "void udpgw_bridge_stop(void)")
assoc_worker_tail = section(udpgw, "static void *association_worker_main",
                            "int udpgw_bridge_init(")
require("SSH_CORE_CLIENT_FD_RESERVE" in capacity and
        "available = nofile_soft_limit > SSH_CORE_CLIENT_FD_RESERVE" in capacity and
        "int ssh_core_reserve_client_slot(int limit)" in core and
        "void ssh_core_release_client_slot(void)" in core and
        assoc_start.find("ssh_core_reserve_client_slot(client_slot_limit)") <
        assoc_start.find("dup(control_fd)") and
        "assoc->admission_slots = 2U;" in assoc_start and
        "while (slots-- > 0U)" in assoc_worker_tail and
        assoc_worker_tail.find("close(udp)") <
        assoc_worker_tail.find("while (slots-- > 0U)") <
        assoc_worker_tail.find("finish_association_worker();") and
        "finish_association_worker();" in assoc_start and
        "while (g_assoc_count > 0 || g_reader_count > 0)" in udpgw and
        "c->client_slot_reserved = 0;" in core and
        "udpgw_bridge_start_association(c->fd, client_slot_limit)" in core,
        "UDP ASSOCIATE sockets are not charged/released through the shared FD budget")

# 30. A failed gateway frame write restores the prior flow slot. Inbound
# replies and association cleanup share g_write_lock so they cannot observe
# the tentative mapping while a send is in flight or being rolled back.
flow_allocator = section(udpgw, "static int get_flow_id(",
                         "static int same_peer_ip(")
udp_send = section(udpgw, "static int process_datagram_now(",
                   "static int read_gateway_frame(")
gateway_reader = section(udpgw, "static void *gateway_reader_main",
                         "/* Called only by the FIFO writer")
assoc_cleanup = section(udpgw, "static void remove_association(",
                        "static void *association_worker_main")
rollback_start = udp_send.find("if (flow_updated) {")
rollback_error = udp_send.find("if (rc < 0) {", rollback_start)
rollback_restore = udp_send.find("g_flows[flow_slot] = previous_flow;", rollback_error)
rollback_unlock = udp_send.find("pthread_mutex_unlock(&g_write_lock);", rollback_restore)
require("*previous_out = g_flows[i];" in flow_allocator and
        flow_allocator.find("*previous_out = g_flows[i];") <
        flow_allocator.find("g_flows[i].used = 1;") and
        "size_t *slot_out, bridge_flow_t *previous_out" in flow_allocator and
        udp_send.find("pthread_mutex_lock(&g_write_lock);") <
        udp_send.find("if (get_flow_id(assoc,") <
        udp_send.find("send_gateway_frame_locked(frame, frame_len)") <
        rollback_start < rollback_error < rollback_restore < rollback_unlock and
        gateway_reader.find("pthread_mutex_lock(&g_write_lock);") <
        gateway_reader.find("dispatch_gateway_frame(frame, length);") and
        assoc_cleanup.find("pthread_mutex_lock(&g_write_lock);") <
        assoc_cleanup.find("pthread_mutex_lock(&g_lock);"),
        "UDPGW failed-send rollback is not serialized against replies and association teardown")

# 31. The UDP ASSOCIATE reply must use a UDP socket bound to the concrete
# local address of the accepted control connection, supporting IPv4 and IPv6.
udp_socket = section(udpgw, "static int create_udp_socket(",
                     "static void remove_association(")
assoc_worker = section(udpgw, "static void *association_worker_main",
                       "int udpgw_bridge_init(")
require("getsockname(control_fd" in udp_socket and
        "socket(local.ss_family, SOCK_DGRAM, 0)" in udp_socket and
        "bind(fd, (struct sockaddr *)&local, local_len)" in udp_socket and
        "INADDR_ANY" in udp_socket and
        "IN6_IS_ADDR_UNSPECIFIED" in udp_socket and
        "reply[3] = 1;" in assoc_worker and
        "reply[3] = 4;" in assoc_worker and
        "reply_len = 22U;" in assoc_worker and
        "127, 0, 0, 1" not in assoc_worker,
        "remote UDP ASSOCIATE can still be given an unreachable loopback relay address")

# 32. The package UCI default, LuCI fallback section and checkbox default
# must agree that SSH host-key TOFU pinning is enabled by default.
require("option hostkey_pin '1'" in uci_config and
        'hostkey_pin = "1"' in luci_main and
        'hostkey_pin.default = "1"' in luci_main and
        "PKG_RELEASE:=2" in passwall_package and
        'hostkey_pin = "0"' not in luci_main and
        'hostkey_pin.default = "0"' not in luci_main,
        "SSH host-key pinning defaults differ between package UCI and LuCI")

# 33. Reopening the SOCKS UDP gateway starts a fresh remote flow table.
# Existing local conids must send REBIND again, and the flag is cleared only
# after the full gateway frame succeeds; send failure restores the prior state.
gateway_start = section(udpgw, "/* Called only by the FIFO writer",
                         "static int process_control_frame_now(")
udp_send_transaction = section(udpgw, "static int process_datagram_now(",
                                "static int read_gateway_frame(")
require("g_flows[i].needs_rebind = 1;" in gateway_start and
        "*rebind = g_flows[i].needs_rebind;" in udpgw and
        "g_flows[flow_slot].needs_rebind = 0;" in udp_send_transaction and
        udp_send_transaction.find("if (rc < 0)") <
        udp_send_transaction.find("g_flows[flow_slot] = previous_flow;") <
        udp_send_transaction.find("g_flows[flow_slot].needs_rebind = 0;"),
        "existing UDP flows do not rebind after gateway reconnection")

# 34. The SOCKS capacity integration harness must compile the same
# integrated UDPGW bridge object used by the OpenWrt package.
capacity_compile = section(capacity_tests, "cc -O2 -std=gnu11 -pthread -Wall -Wextra",
                           "LD_LIBRARY_PATH=")
require("SSH-Core/udpgw_bridge.c" in capacity_compile and
        "SSH-Core/ssh-core.c" in capacity_compile,
        "SOCKS capacity integration harness omits the integrated UDPGW bridge")


# 35. UDP ASSOCIATE relays accept datagrams only from the TCP control peer IP.
# The UDP source port may differ, but IPv4/IPv6 address and IPv6 scope must match.
peer_test = (ROOT / "tests/test-udpgw-peer-validation.c").read_text()
association_worker = section(udpgw, "static void *association_worker_main(",
                             "int udpgw_bridge_init(")
peer_check = section(udpgw, "static int same_peer_ip(",
                     "static int process_datagram_now(")
require("getpeername(control_fd" in udpgw and
        "memcpy(&assoc->peer_addr, &peer_addr, peer_addr_len);" in udpgw and
        "same_peer_ip(&assoc->peer_addr, assoc->peer_addr_len" in association_worker and
        "a->sin_addr.s_addr == b->sin_addr.s_addr" in peer_check and
        "IN6_ARE_ADDR_EQUAL" in peer_check and
        "a->sin6_scope_id == b->sin6_scope_id" in peer_check and
        "client4_other" in peer_test and "client6_other" in peer_test,
        "UDP ASSOCIATE does not enforce the TCP peer IP for IPv4 and IPv6")

# 36. Every gateway write is submitted to one bounded FIFO writer. Connection
# setup is outside g_write_lock and the nonblocking frame write has one deadline.
writer_queue = section(udpgw, "static int submit_write_job(",
                       "static void maybe_send_keepalive(")
queued_send = section(udpgw, "static int send_frame(",
                      "static void *gateway_writer_main(")
require("#define GW_MAX_PENDING_WRITES 256U" in udpgw and
        "g_write_queue_count >= GW_MAX_PENDING_WRITES" in writer_queue and
        "pthread_cond_wait(&g_cond, &g_lock)" in writer_queue and
        "result = process_datagram_now(" in writer_queue and
        "return submit_write_job(job);" in queued_send and
        "GW_WRITE_TIMEOUT_MS 750U" in udpgw and
        "write_full_until(fd, frame, length, deadline_ms)" in udpgw and
        "start_joinable_worker(&g_writer_thread, gateway_writer_main, NULL)" in udpgw and
        "pthread_join(g_writer_thread, NULL)" in udpgw and
        "GW_RECONNECT_BACKOFF_MS 1000U" in udpgw and
        "if (g_gateway_retry_after_ms > now)" in udpgw and
        "g_gateway_retry_after_ms = now_ms() + GW_RECONNECT_BACKOFF_MS;" in udpgw,
        "UDPGW gateway writes are not serialized through a bounded FIFO with shutdown ownership and reconnect backoff")

print("PASS: thirty-six SSH-Core regression guard groups")
