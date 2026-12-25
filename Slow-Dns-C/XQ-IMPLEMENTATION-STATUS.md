# Engine B XQ implementation status

## Current snapshot (2026-12-25)

The following experimental host-side pieces are implemented and covered by the complete C regression suite:

- Packet envelope codec: `include/xq_packet.h` / `src/xq_packet.c`.
- Receive reordering, contiguous delivery, and SACK page generation: `include/xq_receiver.h` / `src/xq_receiver.c`.
- Sender cumulative ACK, ACK-edge loss handling, SACK bitmap processing, FIFO loss queue, RTT estimator, delivery watermark, retransmission eligibility, and tail-probe state: `include/xq_sender.h` / `src/xq_sender.c`.
- Deterministic packet/receiver/sender integration harness: `tests/test_xq_endpoint.c`.
- Host-only resolver-path selection model: `include/xq_paths.h` / `src/xq_paths.c`, with `tests/test_xq_paths.c`.
- Host-only adaptive upload-window model: `include/xq_upload_window.h` / `src/xq_upload_window.c`, with `tests/test_xq_upload_window.c`. Run #22 validated the corrected native zero initial allowance and the use of the current RTT EWMA on reply 256.
- Host-only Engine B DNS carrier model: `include/xq_carrier.h` / `src/xq_carrier.c`, with `tests/test_xq_carrier.c`. It models the 8-byte per-tunnel client-ID prefix, low-byte DNS-ID mask seed, SplitMix64 packet mask, and uppercase unpadded Base32 payload.
- Host-only Engine B DNS QNAME builder: `include/xq_qname.h` / `src/xq_qname.c`, with `tests/test_xq_qname.c`. It splits Base32 payloads into 63-octet labels, appends a validated wire-format suffix, and enforces the 255-octet expanded-name limit.
- Host-only Engine B DNS query packet builder: `include/xq_dns_query.h` / `src/xq_dns_query.c`, with `tests/test_xq_dns_query.c`. The normal XQ constructor composes the literal 0 carrier label, suffix, QTYPE/QCLASS, RD header, and 4096-byte EDNS OPT; a separate AUTO constructor now builds the native padded lowercase Base32 discovery QNAME and 1232-byte OPT The AUTO builder is included in the integrated `engineb-xq-runtime` target compiled by Run #4; that validates compilation only, not discovery against a live resolver/server.
- Host-only Engine B DNS response decoder: `include/xq_dns_response.h` / `src/xq_dns_response.c`, with `tests/test_xq_dns_response.c`. It models the native flags/question validation and the TXT/NULL/raw, Base32 name-carrier, SVCB/HTTPS, and indexed A/AAAA response layouts. It now also exposes a separate exact-QNAME mode for AUTO discovery without changing normal XQ suffix matching. CI validation: GitHub Actions Run #34 passed the complete C regression suite and the complete ASan/UBSan suite. Run #35 also passed the malformed-wire and native QCLASS behavior checks in both suites. Run #36 is testing A/AAAA fragment edge cases: identical duplicate indices, index gaps, incorrect and oversized frame lengths, zero-byte payloads, and output-buffer bounds.

Native findings now cover the SACK bitmap/cursor, signed 16-bit sequence arithmetic, ACK-edge loss scheduling, FIFO retransmission candidates, RTO and tail-probe formulas, the delivery watermark, multi-resolver path selection, adaptive upload-window feedback, endpoint REJECT/STATE handling, the outer tunnel failure gates, the XQ-to-DNS carrier transform, the outbound DNS query envelope, and the inbound DNS response record layouts. The carrier begins with an 8-byte per-tunnel client ID, followed by the low byte of the DNS transaction ID as an unmasked seed, then the SplitMix64-masked XQ packet. The carrier bytes are encoded with uppercase Base32 without padding and split into QNAME labels of at most 63 characters. The native constructor adds a one-character 0 label before the configured DNS suffix, then appends the selected QTYPE, QCLASS=IN, and a no-option EDNS OPT record advertising a 4096-byte UDP payload. The XQ entry function accepts QTYPE values 1, 2, 5, 10, 15, 16, 28, 33, 37, 44, 52, 61, 64, and 65. After creating the XQ tunnel, the client requires a 32-byte server public key, completes a Noise_NK_25519_ChaChaPoly_BLAKE2s client handshake, then constructs smux v2 with 10 s keepalive interval, 120 s timeout, 32 KiB max frame, 4 MiB session receive buffer, and 1 MiB per-stream buffer. The Noise stream adapter uses 16-bit big-endian record-length prefixes and the Noise socket writer encrypts plaintext chunks up to 4096 bytes. The client also has distinct outer-tunnel failure gates: three NXDOMAIN answers before gate success or 125 seconds with that gate still closed marks the tunnel unsupported; an oldest outstanding segment older than 60 seconds closes the tunnel. The timer loop polls at 25 ms; read-error retry backoff starts at 100 ms and doubles to 2 seconds on the classified retry branch. These are separate from the sender's native 300 ms–3 s RTO. Resolver paths are preferred only after a response within the preceding 15 seconds. `WriteTo` fans out when no path is currently healthy and on calls 1, 17, 33, ...; otherwise it selects an active path by a rotating index and `writeOne` tries subsequent active paths if a write fails. The implicit ACK-edge rule is deliberately narrower than marking the entire interval up to `SackBase`. The upload-window feedback batches 256 replies, adds/subtracts 256 based on elapsed-time thresholds, and clamps its allowance to 0–1536.

The exact `main.chooseRecordType` AUTO path is now recovered: QTYPE 16 then 10 sequentially; a fresh 17-byte random value per candidate; the first two bytes as big-endian DNS ID; one padded lowercase Base32 QNAME label without the normal `0` label; empty OPT advertising 1232; and a separate five-second candidate timer. Responses that fail native DNS decoding are ignored until the same timer expires. The host-only C implementation was compiled as part of the integrated `engineb-xq-runtime` target in Run #4. That build did not exercise discovery against a live resolver/server.

### Integrated Engine B XQ tunnel-lifetime queue and sender pump (current source)

`src/xq_tunnel.c` stores outbound stream bytes in a tunnel-lifetime FIFO. Each `sd_io.write` callback copies its input into that queue and waits until the sender thread has completed one pump pass for that callback; it does not wait for the DNS transaction to be acknowledged. A persistent transmit-item table retains each active XQ sequence payload and its DNS transaction correlations.

Each persistent UDP resolver socket now has its own reader worker, matching the native `multiUDPConn.readLoop` topology. Workers enqueue raw datagrams and read-error events into a bounded tunnel-wide queue capped at 4 MiB; they do not mutate XQ state. When capacity is exhausted, a reader waits on the queue-space condition before allocating/copying its next event; the byte charge remains until detached/in-flight processing releases the event. This prevents the application from continuing to drain and silently discard replies while its queue is full, although a sustained stall can still fill the kernel socket receive buffer. The tunnel-lifetime pump remains the serialized owner of XQ sender/receiver state and drains that queue to perform DNS correlation, ACK/SACK handling, and inbound DATA delivery. A tunnel-wide pending-DNS table retains independent correlations keyed by DNS ID and tagged with their XQ sequence. Initial sends, retransmissions, and tail probes may all remain outstanding without a fixed per-DATA-sequence cap. A DATA payload may be retired after delivery while its unanswered DNS correlations remain valid until their individual answer or expiry. The smux read callback waits on the tunnel receive condition variable rather than polling the resolver sockets itself.

Sender work is scheduled using the tunnel DNS RTT EWMA: `3*SRTT`, clamped to 500 ms–3 s with a 1 s base before the first DNS RTT sample. New stream writes and actual ACK/SACK/loss-state progress wake the pump early; repeated valid replies with no sender-state change do not force immediate control-query loops. Each reader worker applies the recovered per-path 100 ms–2 s read-error backoff; accepted datagrams update path response freshness for the 15-second active-path policy. The separate 25 ms lifecycle thread enforces the initial 125-second unsupported gate, oldest outstanding slot age above 60 seconds, and pre-gate three-NXDOMAIN unsupported detection.

The receive topology now has the same three roles as the native client: one reader worker per persistent UDP socket, a tunnel-level DNS receive dispatcher corresponding to `xqTunnel.recvLoop`, and the sender scheduler corresponding to `pumpLocked`. Reader workers enqueue raw datagrams/errors; the dispatcher consumes those events, performs DNS-ID correlation, applies ACK/SACK and inbound DATA under `io_lock`, and wakes the sender pump. The Noise adapter also preserves the native two-call framing boundary (two-byte length prefix, then message body); the XQ write callback waits for one sender-pump iteration before returning, so sequential prefix/body writes cannot be merged before the first pump opportunity. This models a per-call pump opportunity only; it does not force each stream `Write` to become exactly one XQ DATA segment, because the native sender may retain queued bytes when its current send budget or window does not permit transmission. Both DATA-bearing and control-only DNS transactions are registered in the same global DNS-ID correlation map; no synchronous runtime `select()/recv()` path remains in the sender pump. The 4 MiB receive-queue limit includes detached events currently being processed. Reader workers wait on a separate capacity condition before copying another datagram, so queue saturation applies backpressure instead of silently draining and discarding resolver replies in userspace; shutdown wakes both the dispatcher and workers waiting for capacity. Readers wait before allocating/copying the next response, so the event queue plus in-flight processing remains within the 4 MiB accounting limit.

A selectively ACKed DATA payload can leave the local correlation table before cumulative ACK retires the corresponding sender sequence slot. The pump remains active while `sender.outstanding_count` is nonzero even if no local DATA item/request remains, and emits an ACK/control query on the next sender tick. It only sleeps on the writer condition when both outbound queue and sender sequence window are empty. Shutdown marks the tunnel stopped and wakes blocked condition waits, joins the sender pump, lifecycle thread, receive dispatcher, and every per-path UDP reader, then closes resolver descriptors and frees queued datagrams plus persistent DATA, DNS-query, and outbound buffers.

The native `pumpLocked` disassembly now establishes that `t+0xf0` is the pending DNS request map: `pumpLocked` compares its length against `SC_XQ_MAXOUT + adaptiveWindow` and `SC_XQ_MAXOUT`, while `handleAnswer` looks up and removes entries by DNS transaction ID. `Endpoint.Build(true)` skips `Receiver.AppendSack`; `Endpoint.Build(false)` may append a SACK page while still carrying DATA. The C source gates request creation using active DNS correlation count, keeps MAXOUT out of sender in-flight byte accounting, and supports DATA-only and DATA+SACK emission modes. The complete native pending-work producer set is now recovered: one credit for every accepted DATA flag, one independently for STATE, and one per expired DNS transaction correlation; `Write`/`queueLocked` does not create credits. Native pass one permits one baseline send plus one send per remaining credit; pass two is credit-only and requires the pending-DNS count below MAXOUT. The C runtime now tracks those credits separately, applies the baseline-plus-credit budget to retransmission/tail-probe/new DATA, and checks MAXOUT during each second-pass send. Credits generated by the independent receive dispatcher are serialized under `io_lock` and consumed by the next sender-pump iteration. The fixed C per-sequence correlation cap is removed by a global DNS-ID table sized to `MAXOUT + 1536`, matching the maximum native pending-DNS watermark. The C runtime now has separate per-path readers and a tunnel-level receive dispatcher, while DATA and control-only DNS transactions use the shared pending-DNS map. Run #17 compiled the independent receive dispatcher and asynchronous control-query path. Run #18 passed the integrated build after the bounded receive-queue backpressure change. The Noise adapter now preserves the native two-call prefix/body framing boundary and waits for one sender-pump pass per write callback; Run #20 passed the integrated build, NK/KK oracle round-trips, and smux keepalive regression with this change present. These results validate the client-side build and oracle paths, not live Engine B server interoperability. Remaining validation is sustained-load behavior with all resolver paths active/failing and the eventual live Engine B server exchange. No live Engine B server exchange is established. See [ENGINEB-XQ-SENDER-PUMP-FINDINGS.md](ENGINEB-XQ-SENDER-PUMP-FINDINGS.md).


The native Noise client has a conditional app-lock branch: its ordinary pattern is NK, but when `scClientStaticKeypair()` returns a valid application static keypair, `noise.NewClient` switches to Noise_KK. This is KK, not IK. Both static keys are pre-messages, so the empty-payload first flight remains 48 bytes; the extra `ss` DH changes the authenticator/key schedule, not the wire length. The inspected v0.7.26 `main.xqDial` call-site enables `SetClientAppLock(true)` before Noise client creation; the inlined gate turns it on when the baked 32-byte app private key is present, so this APK's normal XQ path selects KK. The C code now exposes explicit NK-default and opt-in KK handshake/session APIs; KK takes a caller-supplied 32-byte private key and no app secret is stored in the repo. A full C-to-Go KK responder oracle is now part of the Noise regression workflow. [Run #3](https://github.com/winpotatoaja/slowdnsC/actions/runs/51711138419) **passed**, including NK, KK, encrypted-record round trips, and smux keepalive regression. Details: [ENGINEB-XQ-NOISE-APPLOCK-FINDINGS.md](ENGINEB-XQ-NOISE-APPLOCK-FINDINGS.md).

Endpoint control semantics are now recovered on the client side. The normal `newXqTunnel` path enables the endpoint option that emits a monotonically incremented 16-bit COUNTER and records peer STATE. Incoming COUNTER is parsed but not used for deduplication or replay rejection by this client. STATE overwrites an informational peer-state boolean on every valid packet; no consumer was found in the inspected endpoint path. REJECT is processed before ACK/DATA and closes the enclosing tunnel. The C runtime now exposes its last accepted STATE bit, while keeping the existing terminal REJECT behavior. Server-side counter/replay policy remains unknown.

Validation:
- GitHub Actions Run #19: [complete C regression and sanitizer tests](https://github.com/winpotatoaja/superlite_core/actions/runs/51555193488) — PASS.
- GitHub Actions Run #20: [complete C regression and sanitizer tests, including resolver-path model](https://github.com/winpotatoaja/superlite_core/actions/runs/51559325143) — PASS in normal and ASan/UBSan runs.
- GitHub Actions Run #21: [complete C regression and sanitizer tests, including adaptive upload-window model](https://github.com/winpotatoaja/superlite_core/actions/runs/51561090079) — PASS in normal and ASan/UBSan runs.
- GitHub Actions Run #22: [revised adaptive upload-window model](https://github.com/winpotatoaja/superlite_core/actions/runs/51580035203) — PASS in normal and ASan/UBSan runs, including a test proving that reply 256 uses the current RTT target rather than a target captured at batch start.
- GitHub Actions Run #23: [native RTO defaults and complete XQ regression/sanitizer suite](https://github.com/winpotatoaja/superlite_core/actions/runs/51581437363) — PASS in normal and ASan/UBSan runs; packet, receiver, sender, endpoint, resolver-path, upload-window, and existing regression targets passed.
- GitHub Actions Run #5: [Engine B XQ native static disassembly](https://github.com/winpotatoaja/superlite_core/actions/runs/51574850262) — PASS; the exact APK hash was verified and the ARM64 disassembly/function-map artifact was uploaded.
- GitHub Actions Run #27: [full XQ QNAME regression suite](https://github.com/winpotatoaja/superlite_core/actions/runs/51592988665) — PASS in normal and ASan/UBSan runs; the QNAME fixture correction restored all existing C/XQ tests.
- GitHub Actions Run #29: [Engine B DNS query packet model](https://github.com/winpotatoaja/superlite_core/actions/runs/51596020371) — PASS in normal and ASan/UBSan runs; exact query-byte checks and all existing regression targets passed.
- GitHub Actions Run #34: [Engine B XQ DNS response decoder and complete C regression suite](https://github.com/winpotatoaja/superlite_core/actions/runs/51604812268) — PASS in normal and ASan/UBSan runs; corrected MX/SRV fixtures now assert all three decoded bytes (`01 02 03`).
- `slowdnsC` Noise oracle Run #1: [C Noise NK vs flynn/noise v1.0.0](https://github.com/winpotatoaja/slowdnsC/actions/runs/51635856813) — PASS. The responder authenticated the 48-byte Noise message 1, sent a 48-byte message 2, authenticated an 11-byte client transport record, and completed the bidirectional record round-trip.
- `slowdnsC` Noise and smux regression Run #2: [C Noise NK and smux v2 keepalive regression](https://github.com/winpotatoaja/slowdnsC/actions/runs/51640002948) — PASS. CI confirmed the independent NK handshake/record round-trip and the smux v2 keepalive idle-timeout regression. The keepalive test used shortened compile-time intervals, while production defaults remain 10 s ping and 120 s idle timeout.
- `slowdnsC` Noise NK/KK and smux regression Run #3: [C Noise NK/KK and smux v2 keepalive regression](https://github.com/winpotatoaja/slowdnsC/actions/runs/51711138419) — PASS. The C binaries compiled; both independent Go Noise responder oracles authenticated the 48-byte M1/M2 and completed bidirectional encrypted-record round trips; smux v2 keepalive/idle-timeout regression passed.
- `slowdnsC` integrated Engine B XQ build Run #4: [Noise NK/KK, smux, and Engine B XQ build](https://github.com/winpotatoaja/slowdnsC/actions/runs/51712473295) — **PASS**. The job compiled the complete diagnostic `engineb-xq-runtime` target after NK/KK Go oracle round trips and smux keepalive regression. This proves the integrated experimental C sources compile together; it does not prove live Engine B server interoperability.
- The test workflow is manual-only; the static-disassembly workflow is also restored to manual-only after its scoped artifact run is triggered.

- `slowdnsC` integrated Engine B XQ build Run #10: [Noise NK/KK, smux v2, and Engine B XQ build](https://github.com/winpotatoaja/slowdnsC/actions/runs/51724925989) — **PASS**. Both Noise modes, smux keepalive regression, and integrated XQ runtime compilation passed. This run predates the receiver-output backpressure correction.

- `slowdnsC` integrated Engine B XQ build Run #12: [Noise NK/KK, smux v2, and Engine B XQ build](https://github.com/winpotatoaja/slowdnsC/actions/runs/51746671762) — **PASS**. Noise NK/KK oracle round trips, smux keepalive/idle-timeout regression, and the integrated diagnostic XQ runtime compilation all passed. The later DATA+SACK emission-mode change is newer than this run.

**Scope boundary:** all XQ C modules remain host-test-only. They are not linked into `build/slowdns`, the OpenWrt package, or production workflows. The legacy DNSTT/KCP path is unchanged. These results do not prove live Engine B server interoperability.

## Noise NK interoperability oracle

The isolated test environment in `tests/noise_server.go` and `tests/run_noise_interop.sh` uses `github.com/flynn/noise v1.0.0` only as a host-side reference. The CI log confirms `NOISE_M1`, `NOISE_M2`, `RECORD_TX`, `RECORD_RX`, and `ROUND_TRIP` all passed. The reference server prints only its public key; its private key remains in memory. The test uses a local TCP stream to isolate Noise from DNS/XQ, so its success does not identify why the previous live XQ attempt received REJECT after the final handshake bytes.

## Live XQ Noise key provenance

The exact APK DEX inspection now confirms the complete Android-to-native key path. SSH SlowDNS URI query parameter `slowdnskey` is decoded into `SlowDnsConfig.publicKey`; the field is validated as exactly 64 hexadecimal characters; and `Lw3/k0;->f(SlowDnsConfig, ...)` passes that same property as the value after native argument `-pubkey`. The bundled Go client decodes it to 32 bytes, and `main.xqDial` passes those bytes to `noise.NewClient`.

The related URI parameter `slowdns` maps to `SlowDnsConfig.nameserver`, not to a QTYPE. The model's separate `recordType` property defaults to `AUTO`. The full static trace and method evidence are recorded in `ENGINEB-XQ-PROFILE-AND-AUTO-FINDINGS.md`.

This confirms the key's source field and the format passed to the native client. It does not prove that the value used in an earlier live probe was copied from the exact same exported profile. The live request-capture audit still contains no authenticated Noise NK message 2; therefore the server identity has not been cryptographically confirmed.

The current C probe's 64-hex input format is compatible with the official native argument. It does not parse the full SSH URI, but that is not required when supplying the four low-level runtime inputs directly. Avoid repeating the same live probe until either the key value is tied to the exact profile or new server-side evidence is available.

**AUTO chooser source implementation added:** `sd_xq_tunnel_open()` now permits `AUTO` and runs native TXT-then-NULL discovery before sizing the fixed-QTYPE XQ data transport. Each candidate uses the recovered random label, DNS ID, EDNS size, exact QNAME validation, and independent five-second deadline. This was a source-only change in this phase: no build, CI, sanitizer, or live-server validation was run, so default-profile interoperability remains unproven.

### Remaining reverse-engineering work

1. Establish the server-side meaning of the XQ packet `counter` and whether the server enforces replay/deduplication policy. The client-side construction and receive behavior are now established, but server-side behavior is not.
2. Verify server-side STATE emission and the semantics of the peer-state bit beyond the client-side informational field. Client REJECT handling is recovered: the endpoint counts and returns an error before ACK/DATA, then the enclosing tunnel closes.
3. Native sender RTO defaults are recovered and modeled: minimum 300 ms, maximum 3 s, and 1 s before RTT initialization. The normal loss threshold is `SRTT + 4*RTTVAR` clamped to those bounds. Separately, the tunnel closes when the oldest outstanding slot is older than 60 seconds; this is a tunnel-level age guard, not a retransmission-attempt count. While the initial success gate remains closed, three NXDOMAIN replies or the 125-second gate deadline mark the tunnel unsupported. Complete congestion/window adaptation remains open.
4. Resolver eligibility (15 seconds), periodic fanout (calls 1, 17, 33, ...), rotating active-path start, and write fallback order are statically recovered and modeled host-side. `SC_XQ_WINDOW` is the endpoint sequence-window size (default 2048, range 16–8192); `SC_XQ_MAXOUT` is a pending-DNS transaction concurrency watermark (default 512, range 1–4096), compared with the adaptive upload allowance in the native two-pass `pumpLocked` logic. It is not the sender's in-flight byte window. The runtime retains several DNS request correlations per DATA sequence, invokes the FIFO loss scheduler and native tail-probe path, and has an independent 25 ms lifecycle guard with pre-gate NXDOMAIN accounting. The pending-work producer set is fully recovered: DATA, STATE, and DNS-transaction expiry each contribute one credit, and the C pump now models the free baseline send plus credit-limited subsequent sends and the credit-only lower-watermark pass. Remaining pump gaps are Go's independent receive-worker/channel concurrency and live end-to-end server interoperability; the fixed per-sequence correlation cap has been replaced by a global DNS-ID map.
5. Confirm the target server's app-lock policy: compatibility mode accepts NK as well as KK, while strict mode requires KK. The C API exposes both patterns and both passed the independent oracle. The next substantial validation is a single integrated Engine B runtime build followed by an end-to-end DNS carrier → XQ → Noise → smux exchange.

The remaining reverse-engineering work is server-side COUNTER/replay and STATE semantics, sender slot/congestion behavior under sustained concurrent load, exact receive-worker/channel concurrency, and the Android stream write-boundary. The native pending-work producer set and two-pass send-credit arbitration are now mapped and represented in C; the combined scheduler source still needs integrated build validation. Tail-probe activation is resolved: `nextWithLimit` calls it internally with no separate configuration switch. Client-side NK/KK selection is established for the inspected v0.7.26 APK, and both C handshake modes passed the independent Go oracle. None of the prior host compile/oracle runs is a live Engine B interoperability result.

---

## Engine B DNS QNAME construction model

The new host-only `xq_qname` helper takes the uppercase Base32 carrier payload plus the suffix already encoded as an uncompressed DNS wire name. It emits length-prefixed Base32 labels of at most 63 octets, appends the suffix labels and terminal root byte, and enforces the 255-octet DNS expanded-name limit. It rejects malformed/compressed suffix encodings, invalid Base32 characters, missing root terminators, and insufficient output buffers.

This helper models the normal XQ carrier-name form. The separate `xq_dns_query` module builds its DNS header, question QTYPE/QCLASS, and EDNS OPT record. It also has a dedicated AUTO probe builder because the discovery QNAME uses a padded lowercase random label and omits the normal `0` carrier label.

## Engine B XQ DNS carrier model

The static client disassembly now establishes the carrier payload transform and the C host-test model:

- Eight-byte per-tunnel client ID comes from `crypto/rand.Read`; optional `SC_DEVICE_TAG` of exactly three bytes stamps its first three bytes and the first two bytes of SHA-256(`sc-slowdns-device-v1 || tag`) into positions 3–4.
- Each outbound packet appends the low byte of the incremented DNS transaction ID as an unmasked seed, then XOR-masks only the serialized XQ packet body using SplitMix64.
- It encodes `client_id || seed || masked_packet` with uppercase Base32 without padding, segments the output into QNAME labels no longer than 63 characters, and appends the precomputed profile suffix.
- The host-only `xq_carrier` API models the payload mask and unpadded Base32 stage; `xq_qname` and `xq_dns_query` separately model QNAME and DNS question/OPT assembly.

## Engine B DNS record-type selector

The static client map is a list of Engine B-specific option labels, not conventional DNS RR names:

| Label | QTYPE | RR |
|---|---:|---|
| `1FT5` | 16 | TXT |
| `1FT6` | 10 | NULL |
| `1FT7` | 2 | NS |
| `1FT8` | 5 | CNAME |
| `1FT9` | 15 | MX |
| `1FT10` | 33 | SRV |
| `1FT11` | 1 | A |
| `1FT12` | 28 | AAAA |
| `1F` | 64 | SVCB |
| `1FT2` | 65 | HTTPS |
| `1FT3` | 52 | TLSA |
| `FORCR` | 44 | SSHFP |
| `AMY` | 37 | CERT |
| `1FT4` | 61 | OPENPGPKEY |

`AUTO` is handled separately and probes QTYPE 16 then 10 sequentially. Each candidate uses 17 cryptographically random bytes: the first two bytes are the big-endian DNS ID, while all 17 bytes produce one 32-character padded lowercase Base32 QNAME label directly before the configured suffix (without the normal `0` label). The query uses RD, QCLASS=IN, an empty OPT with UDP size 1232, and a five-second candidate timer. Wrong-ID or undecodable answers are ignored until that timer expires; the first decodable response selects the fixed QTYPE, and timeout advances to the next candidate. AUTO does not sweep the fourteen explicit QTYPEs. The QTYPE numeric whitelist in `scRunXQ` matches those fourteen fixed selectors. Keep the Engine B labels intact when parsing/importing its profile syntax.

## Phase 1: packet framing codec

The experimental C module is kept separate from the existing legacy DNSTT/KCP path:

- `include/xq_packet.h`
- `src/xq_packet.c`
- `tests/test_xq_packet.c`

It implements only the packet envelope recovered from Engine B's native XQ path:

```text
flags:u8
[counter:u16]                       when COUNTER is set
cumulative_ack:u16                  always present
[sack_len:u8, sack_base:u16,
 sack_bitmap:sack_len bytes]        when SACK is set
[data_sequence:u16, data bytes...]  when DATA is set
```

The known flag values are DATA (0x01), SACK (0x02), REJECT (0x04), STATE (0x08), and COUNTER (0x10). Bits 5-7 are rejected as reserved. The recovered initial client packet uses COUNTER|DATA (0x11), counter 1, cumulative ACK 0, and DATA sequence 0.

The packet codec preserves and parses the SACK fields. SACK interpretation, receiver reordering, sender ACK/retransmission behavior, and sequence wrap are implemented in separate host-only modules documented below. Counter/replay semantics, complete congestion/window control, path scheduling, and peer-state transitions remain outside the codec.

## Validation

The host test covers:

- build/parse of the recovered initial XQ DATA layout;
- round-trip preservation of counter, cumulative ACK, SACK fields, DATA sequence, and payload;
- ACK/control-only layouts;
- truncated fields, reserved flags, trailing bytes, invalid field combinations, output bounds, and size overflow.

The module is not linked into `build/slowdns`, the OpenWrt package, or any production workflow. The existing legacy DNSTT/KCP implementation and its carrier bytes remain untouched.

These tests establish codec consistency against the recovered layout; they do not establish live Engine B interoperability or a complete XQ reliability implementation.

## Historical initial phase plan

The initial plan below preceded the subsequent receiver/sender reverse-engineering phases. Its completed items are summarized in the current snapshot above; counter/replay semantics, complete path scheduling, and STATE/REJECT transitions remain open.


## Phase 2: static Engine B disassembly

The exact 1FTunnel 0.7.26 APK and ARM64 `libdnstt.so` were re-downloaded and SHA-256 verified in the static-analysis workflow. The stripped Go ELF still has a readable `.gopclntab`; function names and source line mappings were recovered with `debug/gosym`.

See [ENGINEB-XQ-STATIC-FINDINGS.md](ENGINEB-XQ-STATIC-FINDINGS.md) for verified packet, endpoint, and tunnel findings.

Confirmed from native `Parse` and `Packet.AppendTo`:

- flags byte, optional big-endian counter, mandatory big-endian cumulative ACK;
- optional SACK length/base/bitmap;
- optional DATA sequence followed by payload;
- reserved upper flag bits rejected.

Endpoint disassembly also confirms optional counter and SACK construction, queued DATA extraction, and DATA sequence advancement. Client disassembly confirms a queued stream writer, pump/send path, receive loop, reply handler, and periodic tick function.

Do not implement unverified SACK bitmap semantics, sequence/counter wrap, duplicate suppression, or retransmission timers by assumption. These remain the next reverse-engineering targets. The C codec still is not linked into the production slowdns executable or OpenWrt package.


## Phase 3: receive-side reliability model

The ARM64 receiver disassembly now establishes the receive window and SACK rules. The experimental C implementation is in:

- `include/xq_receiver.h`
- `src/xq_receiver.c`
- `tests/test_xq_receiver.c`

It mirrors signed 16-bit sequence comparisons, geometric ring growth, out-of-order buffering, duplicate/stale rejection, contiguous drain into a stream queue, and LSB-first SACK bitmap pages. The SACK cursor boundary was checked against the native comparison: a cursor equal to `highest_seen + 1` is outside the reusable range and causes the page to restart from `next_expected + 1`.

The sender disassembly and later follow-up work establish cumulative ACK retirement, SACK bitmap handling, the single implicit ACK-edge loss candidate, FIFO loss scheduling, RTT/RTO calculations, the delivery watermark, and tail-probe lifecycle. Counter/replay and path scheduling remain unresolved.

The C receiver is still host-test-only and is not integrated into `build/slowdns` or OpenWrt. It must pass regression and sanitizer tests before further modules are added; these tests still do not prove live server interoperability.


## Phase 4: sender ACK/SACK bookkeeping

The sender-side host module is now present:

- `include/xq_sender.h`
- `src/xq_sender.c`
- `tests/test_xq_sender.c`
- `XQ-SENDER-IMPLEMENTATION.md`

It models a bounded sequence ring, sequential send-slot registration, cumulative ACK retirement up to the exclusive ACK boundary, stale/out-of-window ACK handling, selective ACK marks, loss-candidate marks for SACK zero-bit holes, and 16-bit wrap-safe sequence arithmetic.

The sender module intentionally does not implement retransmission timers, tail probes, pacing, retry limits, or DNS path scheduling. These are separate native behaviors still being reverse-engineered.

### CI validation

GitHub Actions Run #4 passed:

- normal complete C protocol regression suite: success;
- complete C suite with AddressSanitizer and UndefinedBehaviorSanitizer: success;
- explicit XQ packet codec, receiver reliability, and sender ACK/SACK test binaries: PASS in both runs.

Run: https://github.com/winpotatoaja/superlite_core/actions/runs/51539724876

The workflow was restored to `workflow_dispatch` only. All XQ code remains excluded from the production `build/slowdns` target and OpenWrt packaging.


## Phase 5: RTT estimator and adaptive timer interval

Further ARM64 disassembly of `Sender.OnAck`, `Sender.nextWithLimit`, `xqTunnel.tick`, and `xqTunnel.timerLoop` established the RTT calculations:

- first RTT sample: `SRTT = sample`, `RTTVAR = sample/2`;
- sample floor: 1 ms;
- subsequent sample update: `RTTVAR = (3*RTTVAR + abs(sample-SRTT))/4`, `SRTT = (7*SRTT + sample)/8`;
- normal SACK-loss retransmission: `clamp(SRTT + 4*RTTVAR, configured minimum, configured maximum)`, or configured default timeout before RTT initialization;
- tail probe: `SRTT + max(SRTT/4, 2*RTTVAR)`;
- tick interval: `3*SRTT`, clamped to 500 ms–3 s; before the first sample the base defaults to 1 s.

The sender module now exposes explicit RTT sample update, RTO calculation, and tick interval calculation. The caller must still enforce native sample eligibility (the ACK path filters to a one-segment, non-retransmitted sample). Saturating arithmetic is used for large values.

Tests cover initialization, EWMA updates, minimum sample, RTO, tick clamping/default, and arithmetic extremes. These are host tests only.

Still not implemented: per-slot sent-at tracking, retransmission attempt state, exact `nextWithLimit` selection and pacing, tail-probe packet lifecycle, retry limits, and DNS path/resolver scheduling. Do not treat the RTT estimator alone as a complete XQ sender.


## Phase 6: timestamped retransmission and tail-probe model

Additional ARM64 inspection of `xq.(*Sender).tailProbe` and `xq.(*Sender).nextWithLimit` shows that eligibility depends on each outstanding slot's send timestamp as well as its SACK/loss flags. Tail-probe eligibility checks initialized RTT state, no pending probe, remaining outstanding data, sender idle time against the tail threshold, and the newest slot's SACK/timestamp state. The direct call path from `nextWithLimit` proves there is no separate feature/configuration flag.

The host-only C sender now tracks:
- first and most recent send timestamps and transmission count per slot;
- timestamped initial send and retransmission recording;
- per-slot RTO-age selection that excludes SACKed slots;
- RTT sample eligibility only for one-transmission slots;
- tail-probe eligibility and emitted-probe recording;
- a conservative caller/byte-window send cap.

Tests were added for exact RTO boundaries, payload caps, retransmitted-sample suppression, tail-probe idle/new-tail behavior, SACK exclusion, and send-window limits.

The exact native retry ceiling, full retransmission arbitration, and pacing policy are not yet established. The C scheduler is an experimental host-test model only; it is not linked into `build/slowdns` or OpenWrt packaging. No live Engine B interoperability is claimed.


## Phase 7: exact loss-candidate gating and tail-probe pending state

A second pass over `xq.(*Sender).nextWithLimit` clarified two state transitions that were too permissive in the prior C model:

- Timeout alone is not enough to select an arbitrary outstanding segment. The native scheduler consults both per-slot flags: SACKed slots are skipped, and the loss-candidate flag must be set before the normal loss retransmit path considers the slot. It then applies the RTO age check.
- After a loss candidate is emitted, the native path increments the slot transmission count, updates its send timestamp, and clears the loss-candidate flag. Another SACK report is required to mark it missing again.
- Tail probe is a distinct branch reached internally from `nextWithLimit` after no eligible FIFO loss retransmission is selected. It is gated by RTT initialization, no already-pending probe, outstanding sequence data, a sender-level idle timer, newest-slot age/SACK state, and the caller's maximum packet size. The native path sets a pending-probe flag when it emits one. The delivery helper clears that pending flag when a slot is newly delivered.

The host C model now requires the loss-candidate flag before timeout retransmission, clears that flag after retransmission, and tracks the pending tail-probe gate until cumulative or selective delivery. Regression tests cover these transitions.

This is still a host-test model of the recovered control flow. Exact retry ceilings, full congestion/pacing policy, resolver scheduling, and live Engine B interoperability remain unverified.


## Phase 8: native FIFO retransmission queue and slot counter width

The nextWithLimit disassembly shows that the sender does not simply scan the full send window in sequence order. SACK zero-bit holes are appended to a sender-owned queue in the order discovered. On each scheduler call it walks that queue in FIFO order, drops entries that are no longer in the outstanding range or have become SACKed/cleared, retains candidates that have not yet passed the RTO or caller-size checks, and selects at most one eligible candidate. The selected slot has its send timestamp updated, the 16-bit transmission counter incremented, and the loss flag cleared.

The experimental C sender now models this FIFO queue rather than rebuilding candidates by sequence scan. It preserves not-yet-ready entries, drops stale/SACKed entries, and removes the selected sequence when retransmission is recorded. Slot transmission count was narrowed to 16 bits to match the native load/add/store width. The observed scheduler path does not compare this counter to a fixed retry limit; a higher-layer termination policy remains possible and is not disproven.

Tests were added for queue ordering across separate SACK pages, skipping a not-yet-old FIFO head while retaining it, resuming that head after its own RTO, and 16-bit counter wrap. The sender module remains host-test-only and is not linked into the production binary or OpenWrt package.


## Phase 9: split retransmission and tail-probe timers

A more detailed comparison of the ARM64 `nextWithLimit` and `tailProbe` assembly shows that normal SACK-loss retransmission and tail probing use different timeout calculations:

- `nextWithLimit`: `SRTT + 4*RTTVAR`, clamped to sender-configured minimum/maximum timeout values; if RTT has not initialized, use a separate configured default timeout.
- `tailProbe`: `SRTT + max(SRTT/4, 2*RTTVAR)`. `nextWithLimit` invokes it internally when the FIFO loss scheduler has no eligible retransmission; no separate enable flag exists. It requires initialized RTT, no pending probe, outstanding data, sender idle time and newest-slot age beyond the threshold, an unsacked final slot, and payload length within the caller's maximum.
- The native min/max/default timeout values have not yet been recovered from sender construction/configuration. The C module uses a provisional 1 s default and unconstrained bounds for host tests until those values are decoded; it exposes an override API. Do not treat this provisional value as native.

The C sender now exposes separate ordinary retransmission and tail-probe timeout functions, uses the configured ordinary default before RTT is available, and applies the caller's payload-size cap to tail probes. Unit tests exercise the formulas, config clamps/default, and tail-probe size gate.

The module is still host-test-only, not linked into `build/slowdns` or OpenWrt packaging. No live Engine B interoperability has been established.


## Phase 11: multi-resolver path selection model

Static disassembly of `multiUDPConn.ReadFrom`, `WriteTo`, `writeAll`, and `writeOne` recovered the client-side path policy:

- Each persistent UDP path stores the monotonic time of its last received datagram.
- A path is preferred only while a response has been observed within the preceding 15 seconds.
- If no path is healthy, or on the first and every sixteenth WriteTo call (1, 17, 33, ...), the client fans the packet out to all configured paths.
- Other calls select one healthy path using a rotating index. The one-path helper tries subsequent healthy paths if a write fails.

The host-only model in `include/xq_paths.h`, `src/xq_paths.c`, and `tests/test_xq_paths.c` captures the eligibility window, fanout cadence, active-path ordering, rotating start, and retry order. It does not create sockets or reproduce the Go resolver implementation. It is not linked into `build/slowdns` or OpenWrt packaging. CI validation passed in Runs #20 and #23 (normal and ASan/UBSan suites).

Native construction also exposes these environment controls:
- `SC_XQ_SOCKET`: default 8, range 1–16.
- `SC_XQ_WINDOW`: default 2048, range 16–8192.
- `SC_XQ_MAXOUT`: default 512, range 1–4096.
- `SC_XQ_ADDR_NAME_MAX`: A/AAAA default 240, range 64–255; other QTYPEs use 255 in the inspected branch.

The adaptive upload-window helper batches 256 replies and adjusts its internal window in 256-unit steps, clamped to 0–1536. The 256-reply timing predicate, initial zero allowance, and relationship `SC_XQ_MAXOUT + adaptive allowance` in `pumpLocked` are recovered. The separate pending-work counter at tunnel offset `0x100` now has a complete producer map: each successfully handled DATA flag adds one credit, STATE independently adds one, and every expired DNS correlation adds one; stream writes themselves add none. Native pass one permits one baseline send plus each available credit, while pass two consumes only remaining credits below the `MAXOUT` watermark. The C pump now models this budget, with serialized-read event credits deferred to the next iteration.


## Phase 10: ACK delivery watermark for loss retransmission

The sender's `deliver` path maintains three related fields: a timestamp, a 16-bit sequence, and an initialized flag. On each delivered/ACKed slot, it updates this watermark to the lexicographically latest `(slot.lastSentAt, slot.sequence)` pair. The `nextWithLimit` loss-queue scan only considers candidates strictly older than this watermark. If no slot has yet been delivered, SACK loss candidates remain queued and are not retransmitted yet. This check is in addition to SACK/loss flags, FIFO order, RTO age, and caller byte limit.

The host C sender now tracks this delivery watermark, advances it on cumulative retirement and newly SACKed delivery, and requires a loss candidate to be older before selection. Tests cover the no-watermark gate, later anchor initialization, and preservation of a newer anchor when an older delayed SACK arrives.

This is a separate sender guard from the tail-probe-pending flag. The model remains experimental and host-test-only.


The watermark and tail-probe fields were resolved from the sender assembly layout: delivery timestamp at offset `0xe0`, delivery sequence at `0xe8`, watermark-initialized flag at `0xea`, and tail-probe-pending flag at `0x110`. The delivery helper is called for a newly cumulatively delivered unsacked slot or a newly SACK-delivered slot. A slot already marked SACKed is not delivered a second time when the cumulative ACK later advances over it; consequently that retirement must not clear a subsequently pending tail probe or update the watermark again. The C tests cover this distinction.


## Phase 7: endpoint-level host integration harness

A host-only endpoint harness now composes the packet codec, receiver, and sender:

- `tests/test_xq_endpoint.c`
- `build/test_xq_endpoint` (Makefile target)

The integration scenario encodes and parses DATA packets, simulates loss of an intermediate sequence, returns a receiver-generated cumulative ACK/SACK packet, schedules the sender's eligible retransmission, fills the receive gap, drains buffered data in stream order, rejects a duplicate, and retires the sender window. A second scenario exercises sequence wrap across 65535 to 0 through the packet/receiver/sender path.

The new binary is part of the complete `make test` suite, including the CI sanitizer pass. This is a deterministic in-memory transport simulation. It does not yet exercise UDP sockets, DNS QNAME/RDATA framing, Noise handshake, smux, Engine B server code, or live interoperability. The new target is host-test-only and is not linked into `build/slowdns` or OpenWrt.

## Native XQ sender pump and runtime parity

The native sender/pump behavior and C runtime parity boundary are documented in [ENGINEB-XQ-SENDER-PUMP-FINDINGS.md](ENGINEB-XQ-SENDER-PUMP-FINDINGS.md). The current source has a windowed multi-slot writer with a tunnel-wide pending-DNS map keyed by DNS ID, resolver fallback timers, ACK/SACK delivery, FIFO SACK-loss scheduling, native tail-probe emission, and independent DATA-payload versus DNS-correlation lifetimes. It uses one serialized resolver-reader/pump worker rather than the native independent receive-worker topology; live Engine B interoperability remains unverified.

## Engine B XQ runtime integration (first C runtime pass)

The work has moved beyond standalone unit fixtures. The experimental runtime path is now represented by:

- `include/xq_tunnel.h` / `src/xq_tunnel.c`: persistent UDP DNS paths; `sd_xq_tunnel_peer_state()` exposes the last accepted native STATE bit; terminal REJECT handling; Engine B's ClientID/seed/SplitMix64/Base32 carrier; the mandatory literal `0` QNAME label for normal XQ data queries; the separate AUTO discovery query and exact-name response path; DNS query construction and response decode; XQ packet, sender, receiver, ACK/SACK, DNS RTT, path selection, and upload-window state.
- `include/engineb_xq_session.h` / `src/engineb_xq_session.c`: completes the Noise NK handshake over the XQ byte stream and passes the encrypted byte stream into smux v2.
- `include/smux_session.h` / `src/smux_session.c`: smux v2 now accepts generic read/write/shutdown/close transport callbacks. The existing Noise/KCP constructor is retained as an adapter, so legacy entry points continue to use their prior transport.
- `src/engineb_xq_probe.c`: opens an Engine B profile transport, opens a smux stream, sends an SSH identification string, and waits for the remote SSH identification banner.
- `make -C Slow-Dns-C engineb-xq-runtime`: builds the diagnostic runtime separately. It is deliberately not part of `all`, `test`, `build/slowdns`, or the OpenWrt package.

The write side now runs a windowed multi-slot event pump: it fills multiple DATA slots, retains up to four simultaneous DNS transaction correlations per DATA sequence, sends resolver fallbacks on schedule, processes ACK/SACK and peer DATA, uses the FIFO sender loss scheduler, and invokes the native tail-probe path after the loss scheduler has no eligible retransmission. It retains a single serialized state owner rather than introducing background workers, so it does not yet reproduce the native goroutine topology. The read callback still uses short serialized control polls when no writer owns the pump. Resolver error backoff is modeled per path. The AUTO query builder was compiled in the Run #4 runtime target, but neither AUTO nor the current multi-slot/tail-probe pump has been verified against a live Engine B server.

### Live-probe correction

A review of the earlier Python live probes found they encoded Base32 carrier labels directly followed by the zone suffix. The Engine B client instead inserts a literal one-character `0` DNS label between those components. The C query builder had already implemented the label; the earlier Python probes had not. Therefore the prior zero-ACK/empty-payload live reports are not valid evidence that the Engine B server rejected the correct XQ protocol. The shared Python QNAME helper has now been corrected, and the live workflow uses that corrected helper.

### Runtime validation gates

The intended progression is now functional rather than another sequence of small unit suites:

1. Build the isolated C runtime.
2. Confirm an XQ response with DATA and a valid cumulative ACK.
3. Complete and authenticate the Noise NK response against the configured server public key.
4. Establish smux v2 and open a client stream.
5. Receive the remote `SSH-2.0-` or `SSH-1.99-` identification banner through that stream.

A successful Python probe is useful carrier evidence, but does not substitute for the C runtime result. A successful Noise NK handshake does not by itself prove smux or SSH. The runtime is still experimental and remains outside the production executable and package until the end-to-end gate has passed.

