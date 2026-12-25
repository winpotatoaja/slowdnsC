# Engine B XQ Source Parity Audit — M1

**Audit date:** 2026-12-25  
**Repository / branch:** `winpotatoaja/slowdnsC` / `main`  
**Scope:** native C Engine B XQ path only. This is a source audit, not a live interoperability result.

## Executive result

The C source already preserves the most important Noise stream boundaries and has a persistent multi-path UDP runtime. The earlier hypothesis that the two-byte Noise length prefix and the message body are coalesced before XQ sees them is **not supported by the current code**.

The audit also identifies concrete blockers outside that boundary:

1. The runnable probe selects the NK session API only. The inspected 1FTunnel v0.7.26 XQ path selects KK when its app-lock static key is available. C has a KK session API, but the probe does not expose/use it and there is no authorized client identity configured for that CLI path.
2. The synchronous Engine B Noise handshake has no explicit handshake deadline or cancellation parameter. Its read waits on the XQ byte stream until the tunnel stops; after the XQ gate has opened, this can wait without a handshake-specific deadline.
3. The Engine B stack is a separate experimental host target. It is not built by the default `all` target, is not the `build/slowdns` executable, and is not wired into the OpenWrt service package.
4. Correlated DNS responses that fail DNS/RDATA/XQ decoding are silently left pending until request expiry. This is an observability gap: it can hide whether the live endpoint sent SERVFAIL, a malformed reply, a wrong owner/type, or non-XQ content.

None of these observations alone proves the root cause of the earlier live timeout/reject. The live server has not yet authenticated the C client.

## Source parity table

Status meanings:
- **MATCH** — source behavior matches a confirmed Engine B/native contract at the reviewed boundary.
- **MISMATCH** — the current C execution path differs from a confirmed target behavior.
- **NOT IMPLEMENTED** — the required capability is absent from the current Engine B execution path.
- **UNKNOWN** — C behavior is known, but available native evidence is insufficient to assert parity.

| Boundary | Status | C source evidence | Finding / required action |
|---|---|---|---|
| Noise message framing: 2-byte big-endian prefix then body | **MATCH** | `src/noise.c`: `write_msg()`, `sd_noise_write()`, `read_msg()`, `sd_noise_read()` | Handshake and encrypted-record writes issue separate `sd_io.write` calls for prefix and body. Do not rewrite this boundary without contradictory wire evidence. |
| XQ write callback preserves each write's FIFO chunk | **MATCH** | `src/xq_tunnel.c`: `sd_xq_tunnel_write_bytes()`, `sd_xq_tunnel_pump_main()`, `sd_xq_pipeline_fill_outbound()` | Each callback appends a distinct FIFO chunk and waits for a pump pass. The pump consumes the current chunk and creates its own XQ DATA item before advancing to the next chunk; it does not concatenate adjacent chunks into one item. Completion is a pump/scheduling boundary, not a DNS-ACK wait. |
| Stream read and Noise read-exact semantics | **MATCH** | `src/xq_tunnel.c`: `sd_xq_tunnel_read_bytes()`; `src/xq_receiver.c`: `sd_xq_receiver_read()`; `src/noise.c`: `read_all()`, `read_msg()`, `sd_noise_read()` | XQ exposes contiguous reassembled stream bytes; Noise loops until its prefix/body lengths are satisfied. No message-boundary guarantee is assumed from a single read. |
| Persistent UDP path pool | **MATCH** | `src/xq_tunnel.c`: `sd_xq_open_one_path()`, `sd_xq_parse_resolvers()`, `sd_xq_udp_path_reader_main()`, `sd_xq_tunnel_open()` | UDP sockets are opened once and retained. A reader worker is started per configured path; one dispatcher serializes DNS/XQ state and a sender pump schedules outbound traffic. |
| DNS-ID response correlation | **MATCH** | `src/xq_tunnel.c`: `sd_xq_pipeline_send_data()`, `sd_xq_pipeline_send_control()`, `sd_xq_pipeline_handle_rx_locked()` | Requests are tracked by DNS ID and the path(s) on which the query was sent. A response is dispatched only to the matching outstanding request/path. |
| XQ ACK/SACK and inbound DATA handling | **MATCH at source-contract level** | `src/xq_tunnel.c`: `sd_xq_process_answer()`; `src/xq_sender.c`; `src/xq_receiver.c` | The runtime applies cumulative ACK/SACK state, reassembles inbound DATA, emits SACK/control work and keeps DNS-correlation lifetime separate from XQ sequence-slot lifetime. Live Engine B acceptance remains unverified. |
| Counter/replay interpretation | **MATCH** | `src/xq_tunnel.c`: `sd_xq_process_answer()`, `sd_xq_build_control_packet()` | The runtime stores the peer STATE bit and does not use received COUNTER as a packet deduplication/replay gate, matching the recovered native behavior. |
| Noise pattern selected by runnable probe | **MISMATCH** | `src/engineb_xq_probe.c`; `src/engineb_xq_session.c`: `sd_engineb_xq_session_open()` and `sd_engineb_xq_session_open_kk()`; `src/noise.c` | The probe calls the NK session entry point. The inspected 1FTunnel v0.7.26 XQ path enables app-lock and selects KK when its baked client static identity is available. C implements KK only through a separate API requiring a caller-supplied 32-byte client private key. The probe has no supported secure identity source or KK selection. A server may allow NK fallback, but the deployed server's policy is not established by this source audit. |
| Noise IK support | **NOT REQUIRED / NOT IMPLEMENTED** | `src/noise.c`, `include/noise.h`, Engine B app-lock findings | The inspected build's conditional pattern is KK, not IK. Do not spend work implementing IK based on the earlier mistaken label. The target pattern to support is NK plus conditional KK. |
| Noise handshake deadline/cancellation | **NOT IMPLEMENTED** | `src/engineb_xq_session.c`; `src/noise.c`; `src/xq_tunnel.c`: `sd_xq_tunnel_read_bytes()`, lifecycle timer | Session open runs the handshake synchronously without a handshake timeout/cancel input. Reads block until bytes arrive or the XQ tunnel stops. The XQ pre-gate lifecycle timer is not a handshake deadline and does not bound a stalled post-gate handshake. Add an explicit bounded deadline and cancellation path. |
| DNS response failure classification | **UNKNOWN (diagnostic gap confirmed)** | `src/xq_tunnel.c`: `sd_xq_process_answer()`, `sd_xq_pipeline_handle_rx_locked()` | A matching response that fails DNS response decoding, has empty decoded RDATA, or fails XQ packet parsing returns without a reason/counter and its DNS request stays active until timeout. We know this C behavior; equivalent native handling is not fully established. Add bounded reason counters/logging before changing acceptance policy. |
| smux handoff after Noise authentication | **MATCH at composition level** | `src/engineb_xq_session.c`: `sd_engineb_xq_session_open_internal()`; `src/smux_session.c` | The session creates smux only after the Noise handshake succeeds and transports smux frames through the Noise adapter over XQ. The integrated real-server path has not passed. |
| Full local TCP forwarder / production CLI | **NOT IMPLEMENTED** | `src/engineb_xq_probe.c`; `Makefile` | Current executable is an SSH-banner probe: it opens one smux stream, sends a client SSH identification string and checks the returned server identification. It is not a persistent local TCP listener/forwarder carrying a complete SSH client session. Implement the actual service runtime after transport gates. |
| Build/package integration | **NOT IMPLEMENTED** | `Makefile`: `engineb-xq-runtime` / `build/engineb-xq-probe` targets | Engine B sources are only linked by the explicit experimental host target. The target is not in `all`, does not produce the current `build/slowdns` service binary, and is not part of the OpenWrt package. Keep package integration deferred until the real-server gate. |
| Full real Engine B authentication, bidirectional smux and SSH | **UNKNOWN / NOT PASSED** | Live diagnostic Run #1; current probe code | The previous live diagnostic did not receive an authenticated Noise response. The C probe has not yet demonstrated a complete authenticated session and SSH traffic. No root cause is proven. |

## Critical conclusions

### 1. Do not change the length-prefix/body write boundary

The current C path already performs the native two-write sequence:

1. Noise writes the two-byte length prefix.
2. The XQ I/O adapter enqueues that callback as one FIFO chunk and waits for a pump pass.
3. The sender pump consumes that chunk as its own XQ DATA item.
4. Noise then writes the message body using a second callback/chunk.
5. The next pump pass consumes the body chunk independently.

The pump completion does not wait for the DNS ACK, but the FIFO chunk boundary remains preserved. This is not evidence of a coalescing bug. The next investigation should follow the actual payload and XQ response across the wire, not repeatedly alter this already-matched boundary.

### 2. Correct the target Noise identity path without extracting private material

The inspected APK's app-lock mode is **KK**, not IK. The C implementation has the cryptographic KK handshake, but the current probe selects NK and has no configured client identity. Do not extract, reconstruct, or commit the APK's private identity. C may use NK where the server explicitly allows fallback, or a separately authorized client key supplied securely by the operator for a KK server. The server's actual strict/fallback policy must be established from legitimate configuration or an authenticated handshake outcome.

### 3. Improve error observability before another live attempt

When a matching DNS ID arrives, record a bounded failure class for:
- non-NOERROR RCODE (including SERVFAIL/REFUSED/NXDOMAIN);
- truncated DNS response;
- question/owner/type/class mismatch;
- malformed or unsupported RDATA;
- empty carrier decode;
- invalid XQ packet.

Do not log payloads, keys, or high-volume per-packet dumps. A failed decode must remain unacknowledged and must not be treated as a successful XQ response. This change should preserve current acceptance semantics while making timeouts diagnosable.

## Required implementation actions mapped to roadmap

| Priority | Action | Roadmap milestone |
|---|---|---|
| P0 | Add categorized DNS/XQ response-failure telemetry while preserving current protocol behavior. | M1 → M3 |
| P0 | Add explicit Noise handshake deadline and cancellation that shuts down the blocked XQ read safely. | M2 |
| P0 | Decide runtime Noise mode by an explicit supported configuration: NK fallback or KK with an authorized externally supplied key. Do not assume the probe's NK path reproduces the inspected app-lock client. | M2 |
| P1 | Preserve current prefix/body write path; do not refactor it absent new wire evidence. | M2 |
| P1 | Turn the XQ + Noise + smux session API into a persistent local TCP forwarding runtime after the authenticated session gate. | M4 |
| P1 | Add the validated Engine B runtime to the intended service/build only after the real-server SSH acceptance gate. | M6 |

## M1 exit assessment

**Source classification: COMPLETE.** The critical runtime boundaries have been classified and each confirmed gap has a specific implementation action.

**M1 is not a live interoperability milestone.** It does not mark Noise authentication, smux, SSH, or the final Engine B tunnel as working. Those remain open in M2–M5.
