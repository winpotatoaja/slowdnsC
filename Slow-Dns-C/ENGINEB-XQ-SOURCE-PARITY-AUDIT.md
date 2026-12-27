# Engine B XQ Source Parity Audit — M1

**Audit date:** 2026-12-27  
**Repository / branch:** `winpotatoaja/slowdnsC` / `main`  
**Scope:** native C Engine B XQ path only. This is a source audit, not a live interoperability result.

## Executive result

The C source already preserves the most important Noise stream boundaries and has a persistent multi-path UDP runtime. The earlier hypothesis that the two-byte Noise length prefix and the message body are coalesced before XQ sees them is **not supported by the current code**.

The audit also identifies concrete blockers outside that boundary:

1. The runnable probe supports profile-only Noise_NK and a generic optional Noise_KK API. The inspected Android build supplies its KK app identity from the native application build; that identity is not a profile field and is not the `SERVER_PUBKEY` secret. The standalone C client cannot reproduce that app-lock identity from the SSH profile alone. Do not ask for a client-key profile field or make KK the default; compare a successful Android PCAP before changing the C identity path.
2. Engine B Noise handshake now has a bounded timeout (60 seconds by default, maximum 10 minutes). On timeout it shuts down XQ to wake blocked reads/writes and joins the handshake worker before transport cleanup.
3. The Engine B stack remains a separate experimental host target. It is not built by the default `all` target, is not the `build/slowdns` executable, and is not wired into the OpenWrt service package.
4. Correlated DNS/XQ failure telemetry is now counted by category (DNS RCODE, truncation, decode rejection, empty carrier, invalid XQ packet and XQ REJECT) and summarized when the tunnel closes. Existing acceptance/retry semantics are preserved.

None of these observations alone proves the root cause of the earlier live timeout/reject. The live server has not yet authenticated the C client.

## Source parity table

Status meanings:
- **MATCH** — source behavior matches a confirmed Engine B/native contract at the reviewed boundary.
- **MISMATCH** — the current C execution path differs from a confirmed target behavior.
- **NOT IMPLEMENTED** — the required capability is absent from the current Engine B execution path.
- **UNKNOWN** — C behavior is known, but available native evidence is insufficient to assert parity.
- **IMPLEMENTED — LIVE VALIDATION PENDING** — a source correction is present, but the integrated live Engine B path has not yet verified it.

| Boundary | Status | C source evidence | Finding / required action |
|---|---|---|---|
| Noise message framing: 2-byte big-endian prefix then body | **MATCH** | `src/noise.c`: `write_msg()`, `sd_noise_write()`, `read_msg()`, `sd_noise_read()` | Handshake and encrypted-record writes issue separate `sd_io.write` calls for prefix and body. Do not rewrite this boundary without contradictory wire evidence. |
| XQ write callback preserves each write's FIFO chunk | **MATCH** | `src/xq_tunnel.c`: `sd_xq_tunnel_write_bytes()`, `sd_xq_tunnel_pump_main()`, `sd_xq_pipeline_fill_outbound()` | Each callback appends a distinct FIFO chunk and waits for a pump pass. The pump consumes the current chunk and creates its own XQ DATA item before advancing to the next chunk; it does not concatenate adjacent chunks into one item. Completion is a pump/scheduling boundary, not a DNS-ACK wait. |
| Stream read and Noise read-exact semantics | **MATCH** | `src/xq_tunnel.c`: `sd_xq_tunnel_read_bytes()`; `src/xq_receiver.c`: `sd_xq_receiver_read()`; `src/noise.c`: `read_all()`, `read_msg()`, `sd_noise_read()` | XQ exposes contiguous reassembled stream bytes; Noise loops until its prefix/body lengths are satisfied. No message-boundary guarantee is assumed from a single read. |
| Persistent UDP path pool | **MATCH** | `src/xq_tunnel.c`: `sd_xq_open_one_path()`, `sd_xq_parse_resolvers()`, `sd_xq_udp_path_reader_main()`, `sd_xq_tunnel_open()` | UDP sockets are opened once and retained. A reader worker is started per configured path; one dispatcher serializes DNS/XQ state and a sender pump schedules outbound traffic. |
| DNS-ID response correlation | **MATCH** | `src/xq_tunnel.c`: `sd_xq_pipeline_send_data()`, `sd_xq_pipeline_send_control()`, `sd_xq_pipeline_handle_rx_locked()` | Requests are tracked by DNS ID and the path(s) on which the query was sent. A response is dispatched only to the matching outstanding request/path. |
| Initial control-only XQ gate before first DATA | **IMPLEMENTED — LIVE VALIDATION PENDING** | `src/xq_tunnel.c`: `sd_xq_tunnel_pump_main()`, `sd_xq_pipeline_send_control()`, `sd_xq_process_answer()` | The pre-fix pump could drain outbound DATA before its later control-only branch. Run #70's Android PCAP shows the required startup order: COUNTER-only flags `0x10` / counter 1 / ACK 0, then DATA seq=0 with `00 30`. The pump now sends control while the gate is closed, blocks both DATA fill passes until a valid XQ response opens the gate, then wakes the sender. The corrected live order remains to be verified. |
| XQ ACK/SACK and inbound DATA handling | **MATCH at source-contract level** | `src/xq_tunnel.c`: `sd_xq_process_answer()`; `src/xq_sender.c`; `src/xq_receiver.c` | The runtime applies cumulative ACK/SACK state, reassembles inbound DATA, emits SACK/control work and keeps DNS-correlation lifetime separate from XQ sequence-slot lifetime. Live Engine B acceptance remains unverified. |
| Counter/replay interpretation | **MATCH** | `src/xq_tunnel.c`: `sd_xq_process_answer()`, `sd_xq_build_control_packet()` | The runtime stores the peer STATE bit and does not use received COUNTER as a packet deduplication/replay gate, matching the recovered native behavior. |
| Noise pattern selected by runnable probe | **PARTIALLY IMPLEMENTED** | `src/engineb_xq_probe.c`; `src/engineb_xq_session.c`; `src/noise.c`; `ENGINEB-XQ-NOISE-APPLOCK-FINDINGS.md` | The profile-only CLI uses NK with the profile's server public key. The generic C API also exposes KK when a caller already has a separate authorized client static identity, but the inspected Android app's baked app-lock identity is not in the profile and is not `SERVER_PUBKEY`. The exact server strict/fallback policy remains unverified. Keep KK optional and compare a successful Android session capture before changing identity selection. |
| Noise IK support | **NOT REQUIRED / NOT IMPLEMENTED** | `src/noise.c`, `include/noise.h`, Engine B app-lock findings | The inspected build's conditional pattern is KK, not IK. Do not spend work implementing IK based on the earlier mistaken label. The target pattern to support is NK plus conditional KK. |
| Noise handshake deadline/cancellation | **IMPLEMENTED — CI PASS (Run #24)** | `src/engineb_xq_session.c`; `src/xq_tunnel.c`: `sd_xq_tunnel_shutdown()`, `sd_xq_tunnel_read_bytes()` | Handshake runs in a worker with a 60-second default deadline (maximum 10 minutes). Timeout shuts down XQ, broadcasts the read/write conditions, joins the worker, then releases transport and key copies. The worker remains owned until `pthread_join` succeeds. Integrated compile/runtime validation passed in [Run #24](https://github.com/winpotatoaja/slowdnsC/actions/runs/51798284064). |
| DNS response failure classification | **IMPLEMENTED — CI PASS (Run #24)** | `src/xq_tunnel.c`: `sd_xq_process_answer()`, `sd_xq_log_response_diagnostics()` | Correlated responses now increment bounded counters for RCODE, TC, decoder rejection, empty carrier, invalid XQ packet and REJECT, summarized on close. Invalid replies remain unaccepted and pending requests keep existing retry/expiry behavior. Decoder rejection includes name/owner/type/RDATA/envelope issues; QCLASS is intentionally not checked by the native-compatible decoder. CI validation passed in [Run #24](https://github.com/winpotatoaja/slowdnsC/actions/runs/51798284064). |
| SVCB/HTTPS answer extraction for QTYPE 64/65 | **MATCH at observed field-layout level; C live path pending** | `src/xq_dns_response.c`: `sd_xq_decode_svcb_rdata()`, QTYPE 64/65 branch | The C decoder expects an SVCB RDATA with root target name and private SvcParam key 65280, then extracts that parameter's exact value bytes. Run #70's official Android PCAP shows QTYPE64 responses with that same SvcParam key and XQ bytes. This supports the source-level decoder contract; the next C live `1F` run must still prove that the full C response→XQ dispatcher accepts the active server's vectors. |
| AUTO discovery diagnostics | **IMPLEMENTED — INTEGRATED VALIDATION PENDING** | `src/xq_tunnel.c`: `sd_xq_select_auto_qtype()`, `sd_xq_auto_send_probe()`, `sd_xq_log_auto_probe_summary()` | AUTO now reports per-candidate UDP send success/failure, response datagrams and paths, matching/unmatched DNS IDs, RCODE, TC, DNS section counts and decoder rejection. This closes the observability gap where AUTO timed out before the normal XQ receive counters were active. Query bytes and acceptance behavior are unchanged. |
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

The inspected APK's app-lock mode is **KK**, not IK. In the inspected build, the Android app obtains its separate client identity from the native application build; it is not part of the SSH profile and is not `slowdnskey`/`SERVER_PUBKEY`. The C library exposes a generic optional KK entry point for a caller that already has an authorized matching client identity, but a profile-only C run uses NK. Do not request a made-up client-key profile field, copy `SERVER_PUBKEY` into the private-key input, or extract/reconstruct the APK identity. The deployed server's strict/fallback policy remains unknown.

### 3. Send the initial control-only packet before Noise DATA

Run #70's decoded Android PCAP establishes the first transaction as a COUNTER-only XQ packet (flags `0x10`, counter 1, ACK 0), followed by the Noise length-prefix DATA packet (flags `0x11`, counter 2, sequence 0, payload `00 30`). Run #5's C trace showed a REJECT correlated to DATA sequence 0.

Source inspection found that the pre-fix pump could call `sd_xq_pipeline_fill_outbound()` before it considered the control-only packet. The later control branch required no active request and existing sender work, so the initial C transaction could be DATA sequence 0 instead of the Android control preamble. This source-order mismatch is consistent with the observed seq=0 REJECT.

The current source now sends a control-only packet while the gate is closed and stream bytes are queued. Both the normal DATA fill and lower-watermark DATA fill require `gate_open`. A valid decoded XQ response opens the gate and wakes the pump. Expected initial counters are control=1, prefix DATA=2, Noise-body DATA=3. The next one-path live probe must confirm these on-wire; do not mark M2 passed from source inspection alone.

### 4. Improve error observability before another live attempt

Implemented correlated-response counters cover:
- DNS RCODE, including SERVFAIL/REFUSED/NXDOMAIN;
- truncated DNS response;
- DNS decoder rejection (question/name/owner/type/RDATA or malformed envelope; QCLASS remains intentionally unchecked by the native-compatible decoder);
- empty carrier decode;
- invalid XQ packet;
- XQ REJECT.

Counters are summarized at tunnel close. No payload, key or high-volume packet dump is logged. A failed decode remains unaccepted and does not change ACK/DATA semantics.

## Required implementation actions mapped to roadmap

| Priority | Action | Roadmap milestone |
|---|---|---|
| P0 | DNS/XQ response-failure telemetry added; integrated CI compilation still pending. | M2 |
| P0 | Bounded Noise handshake timeout and cancellation added; integrated CI compilation still pending. | M2 |
| P0 | Explicit NK/KK probe mode and protected authorized KK key-file input added; actual server mode/key authorization remains to be confirmed before live test. | M2 |
| P1 | Preserve the already-matching prefix/body write path; do not refactor it absent new wire evidence. | M2 |
| P1 | Turn the XQ + Noise + smux session API into a persistent local TCP forwarding runtime after the authenticated session gate. | M4 |
| P1 | Add the validated Engine B runtime to the intended service/build only after the real-server SSH acceptance gate. | M6 |

## M1 exit assessment

**Source classification: COMPLETE.** The critical runtime boundaries have been classified and each confirmed gap has a specific implementation action.

**M1 is not a live interoperability milestone.** It does not mark Noise authentication, smux, SSH, or the final Engine B tunnel as working. Those remain open in M2–M5.


## M2 implementation update — 2026-12-25

Source changes committed after the M1 audit:

- `include/engineb_xq_session.h` now exposes timeout-aware NK and KK session-open APIs. Legacy entry points remain source-compatible and apply the 60-second default.
- `src/engineb_xq_session.c` runs Noise handshake in a bounded worker. Timeout shuts down XQ, wakes blocked XQ stream operations, joins the worker before freeing the transport, and cleanses copied private-key material. Maximum timeout is 600 seconds.
- `src/engineb_xq_probe.c` accepts explicit `--noise-mode nk|kk`; KK requires `--client-static-key-file` with a regular file that has no group/other permission bits. Key content may be 32 raw bytes or 64 hex characters. Hex parsing accepts hexadecimal characters only.
- `src/xq_tunnel.c` records correlated DNS/XQ error classes and prints a summary at close while retaining existing retry/acceptance behavior.

**Validation status:** integrated host compile, NK/KK oracle, smux keepalive and XQ stress passed in [Run #24](https://github.com/winpotatoaja/slowdnsC/actions/runs/51798284064). The first native C live run [#51798664032](https://github.com/winpotatoaja/slowdnsC/actions/runs/51798664032) built successfully but failed in AUTO before Noise. [Run #51799330268](https://github.com/winpotatoaja/slowdnsC/actions/runs/51799330268) built successfully and proved all 16 UDP paths sent/received datagrams with matching DNS IDs; TXT returned 8 SERVFAIL + 8 NXDOMAIN, NULL returned 10 SERVFAIL + 6 NXDOMAIN, and all responses had ANCOUNT=0. The generic decoder-reject count here is a consequence of nonzero DNS RCODEs, not evidence of malformed successful responses. The result moves the active blocker to DNS zone/delegation or server-side wildcard/service configuration. A DNS suffix NS/A/SOA + `dig +trace` preflight was added to the same live workflow; no QTYPE, decoder, or Noise behavior has been changed. No authenticated Noise, smux or SSH gate is claimed complete.


## M2 live C session handoff — 2026-12-25

The first native C live-session workflow is `.github/workflows/engineb-c-live-smux-probe.yml`. It:
- builds `engineb-xq-runtime`;
- uses the existing GitHub Actions secret `SERVER_PUBKEY` without printing it;
- connects through resolvers `1.1.1.1,8.8.8.8` to `ns-hyper.sunekvpn.cc.cd`;
- selects `AUTO` QTYPE (TXT → NULL) and explicit Noise NK fallback;
- runs the C smux SSH-banner probe with a 60-second Noise handshake deadline and a 120-second outer process cap.

The temporary push event was created at `106e1451babfce9276ac9698f1ccbd34a374627a`; the workflow was restored to `workflow_dispatch` only at `5a82bf3ae9b3002056a764a1e33f0f3c7ce4d067`.

**First live result:** [Run #51798664032](https://github.com/winpotatoaja/slowdnsC/actions/runs/51798664032) — C runtime compiled, then both AUTO candidates (TXT and NULL) timed out. The failure occurred before Noise. The run cannot distinguish no UDP response from unmatched IDs or DNS decode rejection because AUTO had no candidate-level counters. Commit `99a41941cd5aedfc8663c4176327396ba8f25675` adds those counters without changing wire behavior; the next integrated live run must classify the resolver response path.


## M2 live DNS delegation follow-up — 2026-12-25

[Run #51799895958](https://github.com/winpotatoaja/slowdnsC/actions/runs/51799895958) compiled the native C runtime, then failed AUTO before Noise. The preflight established that the parent zone `sunekvpn.cc.cd` has working Cloudflare NS/SOA records and that a child delegation exists from `ns-hyper.sunekvpn.cc.cd` to `hyper.sunekvpn.cc.cd`, reached at `31.58.103.226:53`. However, recursive apex NS/A/SOA queries for the child suffix return NXDOMAIN from both public resolvers. This is not evidence that delegation is absent; the authoritative service response and Engine B handler behavior remain unverified.

The next workflow revision adds direct authoritative NS/A/SOA lookups and probes the same style of AUTO QNAME used by C (one 32-character padded lowercase Base32 label derived from 17 random bytes) for TXT and NULL, comparing the response from `31.58.103.226` with both recursive resolvers. This is a targeted live DNS diagnosis, not a unit-test expansion. No C source, QTYPE selection, response decoder, or Noise behavior is changed.


## M2 authoritative carrier result — 2026-12-25

[Run #51801033979](https://github.com/winpotatoaja/slowdnsC/actions/runs/51801033979) compiles the native C runtime and directly compares the delegated DNS target with both public recursive resolvers. The parent zone `sunekvpn.cc.cd` remains healthy and the delegation trace publishes `ns-hyper.sunekvpn.cc.cd NS hyper.sunekvpn.cc.cd`; the delegated host resolves to `31.58.103.226`. Direct NS and SOA checks for the child suffix at that target return authoritative `NXDOMAIN`; its direct A check times out. Two fresh AUTO-style QNAMEs (each one padded lowercase Base32 label derived from 17 random bytes) return authoritative `NXDOMAIN` for both TXT and NULL. Cloudflare and Google recursive queries for those exact same generated QNAMEs also return `NXDOMAIN`.

**Interpretation:** the active delegation target is not providing the carrier answer required by Engine B AUTO. This is server-side DNS/zone/handler evidence, not a demonstrated C parser or QNAME defect. DNS alone cannot distinguish stale delegation, missing child-zone configuration, disabled Engine B wildcard/handler, expired endpoint/account, or a server-side policy. Keep the C code and confirmed AUTO wire construction unchanged. Resume the live gate only after the operator repairs this DNS service or supplies a verified active Engine B suffix/profile. Avoid repeated probes against the unchanged failing endpoint.


## Alternative DNS endpoint candidate check — 2026-12-25

The current `ns-hyper.sunekvpn.cc.cd` endpoint is not serving Engine B carrier answers; authoritative TXT/NULL AUTO-style queries return NXDOMAIN ([Run #51801033979](https://github.com/winpotatoaja/slowdnsC/actions/runs/51801033979)). A DNS-only candidate-discovery workflow now checks the previously used suffix `ns-sgt.vipreem.my.id` ([Run #51802408343](https://github.com/winpotatoaja/slowdnsC/actions/runs/51802408343)). It traces delegation, discovers nameserver targets and IPv4 addresses, checks apex NS/A/SOA directly, and compares random AUTO-style TXT/NULL queries at direct targets and public recursive resolvers. It does not run the C handshake or change source behavior. The workflow was restored to manual-only after the run was triggered. Treat this only as a historical candidate; no current server/account validity is assumed.


## Historical suffix probe correction — 2026-12-25

[Run #51802408343](https://github.com/winpotatoaja/slowdnsC/actions/runs/51802408343) completed but had a malformed IPv4-address filter. The lookup did discover `sgt.vipreem.my.id A 129.226.95.101`, but the workflow skipped all direct server and carrier TXT/NULL queries. Thus it did not determine whether the conventional peer host still serves the historical suffix.

The workflow was rewritten to use a straightforward IPv4 filter and explicitly query the peer host IP plus any suffix A address. Corrected diagnostic run: [#51805193884](https://github.com/winpotatoaja/slowdnsC/actions/runs/51805193884). It does not run a C handshake and leaves C source behavior unchanged. The workflow is back to manual-only.


## Historical candidate direct-DNS result — 2026-12-25

[Run #51805193884](https://github.com/winpotatoaja/slowdnsC/actions/runs/51805193884) ran the repaired candidate workflow against `ns-sgt.vipreem.my.id`. The parent zone `vipreem.my.id` remains healthy under Cloudflare, and the historical peer host resolves to `129.226.95.101`. The suffix apex returns authoritative `NXDOMAIN` (AA flag) directly from that IP for NS/A/SOA, and fresh AUTO-style TXT and NULL carrier QNAMEs also return authoritative `NXDOMAIN`. Cloudflare and Google recursive resolvers return the same negative results.

Thus `129.226.95.101` is reachable as a DNS responder but is not serving the historical Engine B suffix/carrier data. Along with the direct NXDOMAIN evidence for `ns-hyper.sunekvpn.cc.cd` in [Run #51801033979](https://github.com/winpotatoaja/slowdnsC/actions/runs/51801033979), both known test suffixes are now ruled out for the live AUTO path. Stop probing those endpoints. Wait for a verified active Engine B profile (`slowdns` suffix and matching `slowdnskey`) or a server-side DNS restoration before another native C live attempt. No protocol-layer C change is supported by these failures.

## Independent Gemini audit follow-up — 2026-12-25

A second-source review was supplied and then checked against the current C source and repository research artifacts. The following distinctions are now authoritative for the next implementation stage.

### DNS/AUTO interpretation

- The supplied-profile C run [#51810099393](https://github.com/winpotatoaja/slowdnsC/actions/runs/51810099393) received matching DNS IDs but RCODE=NXDOMAIN and ANCOUNT=0 for both AUTO candidates. The native runtime therefore stopped before opening XQ/Noise. This run does not provide evidence about Noise authentication, smux, or SSH.
- The AUTO chooser order remains TXT then NULL with 17 random bytes, DNS ID from the first two bytes, no ordinary carrier label `0`, and EDNS UDP size 1232. The prior padded-Base32 claim was an unverified static inference and is superseded by the reported active-server A/B result: 28-character lowercase Base32 without padding receives a valid DNS answer, while the padded form receives NXDOMAIN. C now emits the unpadded 28-character label. Android byte-for-byte parity remains pending an application PCAP.
- `research-artifacts/apk-inspection/engine-b/delegation-finding-20261223.md` confirms that a captured parent-zone referral previously delegated `ns-sgt.vipreem.my.id` to `sgt.vipreem.my.id`, with glue `129.226.95.101`. The historical target was therefore not merely inferred from the SSH hostname A record. The current delegation must nevertheless be re-read from the parent authoritative servers; an old referral is not proof of the current target.
- The related `live-noise-all-qtypes-poll-results.md` records 168 earlier polls, with **zero XQ ACKs, zero XQ response DATA packets, and zero authenticated Noise replies**. Its `EMPTY_XQ_PAYLOAD` and `SERVER_SENTINEL_DNSTT_INVALID` classes are not valid XQ replies. Thus prior NOERROR responses do not establish that the historical endpoint was successfully carrying Engine B traffic before the later NXDOMAIN observations.
- Current root cause remains unresolved between live delegation/service state, Android-versus-Actions resolver/network path, source-IP policy, or an as-yet-unobserved packet difference. The user's observation that the Android Engine B client works is important, but the exact resolver and packet path have not yet been captured.

### Source corrections applied after the audit

The following confirmed source defects were fixed on `main`:

| Commit | File | Correction |
|---|---|---|
| `7e49679f25f885ee04c8c01a40961f3c9e3552fd` | `src/smux_v2.c` | `put_le32()` now writes all four little-endian bytes. |
| `2d8b92c7d6798a8b7f51d59de7a80c52dee9cee0` | `src/xq_tunnel.c` | Control/SACK DNS requests now use the configured runtime timeout instead of a hardcoded 150 ms. |
| `1488997c2c5cc1a51b4fd800fa23d83c9cec9bcc` | `src/engineb_xq_probe.c` | The probe generates a process-local random 3-byte `SC_DEVICE_TAG` when the environment does not already provide one, matching the Android launcher shape. |

These fixes address post-AUTO/runtime risks. None can turn an NXDOMAIN/ANCOUNT=0 AUTO response into a carrier answer. The AUTO query builder, official TXT→NULL selection, decoder acceptance, and Noise write boundary were deliberately left unchanged.

### Noise identity caveat

The inspected 1FTunnel v0.7.26 XQ path selects KK when its baked app identity is available; the C probe still defaults to NK and supports KK only when an operator supplies an authorized client identity. The server's strict-versus-fallback policy is not established by the NXDOMAIN run. Do not extract or reconstruct the APK private key, and do not change the C default to KK without an authorized matching key. Revisit this only after a valid AUTO carrier response reaches the XQ/Noise stage.

### Next evidence gate

Do not repeat the 14-QTYPE sweep or rerun the unchanged profile through the same GitHub Actions resolver set. The decisive experiment is a time-correlated packet capture from the Android process `com.oneftunnel.app` while the known-good profile connects, with the exact C probe run through the same network and actual resolver endpoint. Capture the initial AUTO query/response, any DNS bootstrap or DoH/DoT traffic, and the first XQ query/response. Compare QNAME bytes, QTYPE, destination, flags, EDNS, response sections, and the first XQ packet. Do not share the profile password or private keys with the capture.

## AUTO Base32 padding correction — 2026-12-25

The prior source audit repeated the static-findings document's padded-AUTO conclusion. That conclusion came from an interpretation of the encoding path, not a captured Android DNS request, and has now been superseded by the reported live-server A/B differential:

- 28-character lowercase Base32 label without `=`: NOERROR, one TXT answer with RDATA `00`; NULL gives one zero-length answer.
- The same Base32 data with four trailing `=`: NXDOMAIN.
- The differential was reportedly performed against the delegated Engine B target and public recursive resolvers.

The C AUTO builder now emits 28 characters, sets the DNS label-length octet to 28, and appends no padding. The live and DNS-discovery preflights also generate unpadded AUTO names. The exact APK query bytes are still not proven without an Android PCAP, so record this as confirmed server-compatibility behavior and a corrected C implementation—not yet as byte-for-byte APK proof.

The exact C decoder accepts TXT RDATA `00` as a valid zero-length TXT character-string and returns a successful zero-byte decoded result. The AUTO selector checks only successful DNS decoding and therefore correctly treats this as discovery success; the RDATA is not parsed as an XQ packet.

A regression test now verifies the exact 28-character label, QNAME length, first-two-byte transaction ID, TXT and NULL QTYPEs, IN class, and EDNS 1232 envelope. Integrated validation includes this test before the XQ stress and smux interoperability steps.


## Run #70 Android vector comparison — SVCB decoder contract (2026-12-27)

The official Android ARM64 capture in [Run #70](https://github.com/winpotatoaja/slowdnsC/actions/runs/52122773462) provides the first active-profile SVCB vector. The app selected alias `1F` (QTYPE 64). The PCAP contains 78 Engine B QTYPE64 responses, each NOERROR with one SVCB answer. The captured SVCB RDATA uses a root target and private SvcParam key 65280 (`0xff00`) to carry the XQ packet bytes.

The current C `sd_xq_decode_svcb_rdata()` checks the same structural fields:
- RDATA has at least seven bytes;
- the target name is the root octet at offset 2;
- the parameter key at offset 3 is 65280;
- the two-byte parameter length at offset 5 exactly matches the remaining RDATA;
- the value bytes are returned unchanged for XQ packet parsing.

This is a source-to-capture field-layout match, not yet proof that C accepts every Run #70 response end-to-end. The decoder must not be rewritten speculatively. The next integrated live C test must use the same suffix, matching server public key, and `1F` selector. Its runtime counters and XQ trace will identify whether any mismatch occurs in SVCB extraction, carrier unmasking, XQ parsing, ACK/sequence handling, or Noise authentication.

Run #70 also confirms that the server accepted the official app's separate 2-byte prefix and 48-byte Noise body as XQ seq=0 and seq=1, respectively, and sent a 48-byte second Noise flight. The old C REJECT trace used an earlier endpoint/AUTO path and should not be compared as though it were captured against the same active-profile vector.


## Run #6 live C result — initial XQ sequence accepted, Noise body rejected (2026-12-27)

[Run #6](https://github.com/winpotatoaja/slowdnsC/actions/runs/52141846186) used commit `950b7a8beeb274b7aa0584b191eb346da57e17a3`, QTYPE 64/SVCB, resolver `1.1.1.1`, and one persistent UDP path.

The trace now confirms the control-first correction on the wire:

- C sent COUNTER-only control, counter 1 / flags `0x10`; the server returned a valid control response and C opened the gate.
- C sent DATA seq=0, counter 2, payload `00 30`; the server returned ACK=1.
- C sent DATA seq=1, counter 3, with a 48-byte Noise message body.
- No response correlated to the first seq=1 DNS transaction appears in the workflow log. Its retry/tail probe (counter 4, same seq=1) received a successful DNS/SVCB response whose XQ packet carried REJECT `0x04`.

The resulting failure is terminal XQ REJECT while the Noise client waits for its responder message. Noise authentication, smux, and SSH were not reached. Build and preflight succeeded. The prior initial DATA seq=0 ordering defect is therefore no longer the active blocker.

The APK identity audit in [ENGINEB-XQ-NOISE-APPLOCK-FINDINGS.md](ENGINEB-XQ-NOISE-APPLOCK-FINDINGS.md) establishes that the inspected v0.7.26 build enables app-lock on its normal XQ path and selects KK when the baked client identity is present. The C probe used NK and does not have that separate client identity. This is the leading explanation for the server rejecting the Noise body, but the generic XQ REJECT does not identify its cause and the missing first transaction response leaves retry/endpoint behavior as another possible factor. The deployed server's strict-app-lock/fallback setting is not visible from this client trace.

No QTYPE, SVCB decoder, DNS envelope, XQ counter, retry, or Noise framing change is justified by this result alone. The next parity gate is to establish from authorized server-side diagnostics whether anonymous NK fallback is enabled; otherwise a KK test requires a matching client identity obtained through legitimate provisioning. Never substitute the server public key or extract/reconstruct the APK identity.
