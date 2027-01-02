# Engine A Compatibility Roadmap for Slow-Dns-C

## 1. Objective and scope

Build an Engine A-inspired DNS tunnel in the existing C implementation under `Slow-Dns-C/`, with the first runtime deliberately limited to DNS-over-UDP as in the current `slowdns` client. Reuse the six established carrier formats and current KCP/Noise layers. The initial scope is UDP endpoint handling, EDNS/QNAME calibration, and single-session operation; TLS, DoT, HTTPS/DoH, multi-transport dispatch and unverified private Short-TXT/FF10 framing are out of scope.

This roadmap does **not** assume that the inspected Android package's private record modes are standard DNS QTYPEs. It does not copy APK code, keys, certificates, or proprietary assets. It keeps unrelated experimental protocol tracks out of this implementation.

The APK evidence is static evidence of code paths and exported entry points. It is not, by itself, proof of a complete wire format or successful interoperability with an arbitrary server.

## 2. Existing C foundation (verified in this repository)

### Production path already present

- `src/httpcustom.c` implements the existing legacy DNSTT DNS query frame and response decoder.
- `src/httpcustom_udp.c` implements the UDP DNS transport and legacy AUTO selection. Resolver endpoints accept an explicit `udp://` prefix, raw IPv4/hostname endpoints, and IPv6 literals (bracketed when a port is supplied); existing raw endpoint syntax remains compatible. Hostnames retain the current IPv4-only resolution behavior until the APK's A/AAAA selection path is decoded.
- `src/carrier_registry.c` is the source of truth for the six production carrier codecs: TXT (16), NS (2), CNAME (5), NULL (10), MX (15), and SRV (33).
- The legacy AUTO order is TXT, NS, CNAME, SRV, MX, NULL. It cycles probes and locks only after receiving a matching KCP PUSH for the expected conversation.
- `hc_transport_mtu()` derives the legacy/default payload limit. The new `hc_transport_mtu_ex()` applies a bounded complete-QNAME wire budget, which is propagated into query construction, KCP MTU, Noise NK and SMUX startup.
- KCP, Noise, and SMUX already exist as downstream tunnel layers; calibrated profiles now reach each layer without changing the old API defaults.

### Important EDNS baseline

The production query builder already appends an EDNS OPT record (type 41) and currently advertises UDP payload size **4096**. EDNS is therefore not absent. The Engine A foundation must make the existing value configurable without changing the default packet layout.

### Tests and build

- `tests/test_httpcustom.c` covers the legacy frame, six-carrier registry, QNAME/query generation, MTU and response decoding.
- `tests/test_httpcustom_udp.c` and `tests/run_httpcustom_udp.sh` exercise the real UDP transport against the repository's local echo fixture.
- `make test` runs the C protocol suite, local interoperability fixtures, and integration scripts.
- Sanitizer gate: `make clean test CFLAGS="-O1 -g -std=c11 -Wall -Wextra -Wpedantic -fsanitize=address,undefined -fno-omit-frame-pointer"`.
- `.github/workflows/slowdns-core-openwrt.yml` also cross-compiles the production package for OpenWrt 25.12.5 x86_64.

Existing experimental carrier/calibration modules are separate research tracks, not the Engine A production implementation. Do not link them into the Engine A runtime merely because they contain a calibration model.

## 3. Engine A evidence and limits

Static artifacts under `research-artifacts/apk-inspection/engine-a/` contain symbols for:

- `calibrateLimits`, `calibrationEDNSCandidates`, `improveEDNS`, and `improveQName`;
- `calibrateShortRecordPair`, `shortTXTCalibrationProof`, and `calibrationResponseTier`;
- `writeExtendedSTQuery`, `writeSTWire`, `observeSTQueryReply`, and `startAuthenticatedShortTXTPolling`;
- automatic, resolver-selected, calibrated, limited-session and bonded-session startup entry points;
- a `DNSPacketConn` abstraction and session-pool related symbols.

These establish that the binary contains code paths with those names. They do not disclose all packet layouts, thresholds, cache semantics, or server acceptance requirements.

In particular, the private labels `ST`, `FT`, `RX`, `VX`, `TU`, `HC`, `BX`, and `LC` have **no verified numeric/wire mapping in this repository**. Do not convert them into standard RR codes or expose them as functional choices without request/response vectors and an independently validated compatible server.

## 4. Implementation phases

### EA-0 — Baseline lock

Status: required before changing production behavior.

- Run the existing full host test suite.
- Run ASan/UBSan over the same suite.
- Build the normal production `build/slowdns` target.
- Cross-compile the unchanged OpenWrt package.
- Preserve all six current carrier query/response fixtures, the E3/E8 framing, ClientID placement, Base32/compact-Base64 encoding, TXT chunking, NULL opaque RDATA, and MX/SRV prefixes.

Acceptance: baseline results recorded; no changes to legacy wire bytes when default settings are used.

### EA-1 — EDNS and response-metadata foundation

Status: **PASS** — targeted CI run [#52973131618](https://github.com/winpotatoaja/slowdnsC/actions/runs/52973131618).

Verified:
- Production `build/slowdns` compiled with strict warnings enabled.
- Legacy carrier and EDNS unit tests passed.
- UDP loopback exchanged a KCP PUSH and received the same packet back; AUTO locked to NS only after matching the active KCP conversation.
- The same targeted checks passed again with ASan and UBSan.
- The pre-existing query API continues to advertise EDNS 4096; the extended APIs support disabled EDNS and the bounded 512–4096 range.
- Response metadata parsing reads a valid OPT size and rejects malformed/duplicate OPT records. TC-marked replies are not decoded as complete carrier payloads.
- The fixed profile API preserves the old defaults while allowing a complete QNAME wire cap from 128 through 255 bytes to reach the production DNS builder and KCP MTU calculation.

### EA-2 — Bounded calibration planner, measurement model, and probe executor

Status: **EA-2 planner/scorer, production profile path, real NK probe executor, and persistent cache PASS against the independent local reference responder. EA-3 opt-in single-session cache selector also PASS. External Engine A server compatibility remains pending.**

Validated:
- Planner/scorer strict-build and ASan/UBSan: [Run #52984872010](https://github.com/winpotatoaja/slowdnsC/actions/runs/52984872010).
- Production profile path (EDNS 1232 + QNAME 128), CLI validation, UDP exchange and sanitizer replay: [Run #52987312843](https://github.com/winpotatoaja/slowdnsC/actions/runs/52987312843).
- Real KCP/Noise probe negative control and sanitizer replay: [Run #52989873987](https://github.com/winpotatoaja/slowdnsC/actions/runs/52989873987). The DNS echo fixture reflects the KCP PUSH but is not a Noise responder; the executor correctly records `NOISE_REJECTED` and the scorer refuses to rank it.
- Positive authenticated NK reference interoperability, full focused integration suite and ASan/UBSan: [Run #52992700725](https://github.com/winpotatoaja/slowdnsC/actions/runs/52992700725). The independent Go reference responder and C client both complete the NK handshake; the executor records `MATCHED_KCP_PUSH` and the sample is rank-eligible.
- Persistent cache v3 exact-key/expiry/CLI reuse, full positive/negative probe integrations and ASan/UBSan: [Run #52995177655](https://github.com/winpotatoaja/slowdnsC/actions/runs/52995177655). Cache keys include exact resolver/domain, server public-key fingerprint, explicit client-profile version, KCP window and Noise handshake timeout; candidate entries include QTYPE/EDNS/QNAME. Corrupt, stale, mismatched or incomplete cache matrices are treated as misses. Cache reads do not refresh creation time or extend TTL.

Implemented:
- `include/enginea_calibration.h` and `src/enginea_calibration.c` define a bounded planner over the six production legacy carriers only. The default matrix remains 54 combinations.
- The measurement model distinguishes matching KCP PUSH, KCP ACK-only, empty response, timeout, truncation, malformed response, DNS error, unmatched payload and Noise authentication rejection.
- The production UDP DNS transport collects atomic counters for query/response bytes, decoded payload, matching KCP PUSH/ACK, unmatched payload, empty response, TC, malformed response, DNS errors and queue drops.
- `src/enginea_probe.c` executes a real Noise NK handshake through the existing DNS/KCP transport for one fixed QTYPE + EDNS + QNAME profile. A sample is `MATCHED_KCP_PUSH` only when the Noise handshake authenticates and a KCP PUSH matches the active conversation.
- A decoded KCP PUSH with an unsuccessful Noise handshake is recorded separately as `NOISE_REJECTED`; it cannot contribute to bidirectional reliability or goodput.
- `make enginea-test` builds the planner and probe executor while keeping them out of the normal production executable.
- `make enginea-calibrate` builds a separate `build/slowdns-enginea-calibrate` CLI. The CLI can run repeated samples over selected legacy QTYPE/EDNS/QNAME combinations and prints per-attempt measurements plus eligible rankings. It does not alter or restart a running session.
- The fixed EDNS/QNAME profile is propagated through CLI → DNS UDP → KCP → Noise NK → SMUX. Existing entry points still default to EDNS 4096 and QNAME 255.

Still pending:
- Validate repeated authenticated Noise NK handshakes against a compatible external Engine A server/profile. The local independent reference responder proves client/server framing and cryptographic handshake interoperability, but does not establish compatibility with every remote Engine A deployment.
- Run the full selected candidate matrix against that compatible test server and confirm stable results over repeated samples.
- Persistent cache v3 is implemented with exact resolver/domain matching, server public-key fingerprint, explicit client-profile version, KCP window and handshake-timeout matching; each cached entry is additionally keyed by QTYPE/EDNS/QNAME. TTL, SHA-256 integrity validation, mode-0600 files and atomic replacement are used; a hit must cover the full measurable matrix and does not refresh its original expiry.
- Cache results remain informational by default. The normal `slowdns` runtime only consumes them when the operator explicitly supplies `-adaptive-cache FILE` with `-qtype auto`; the calibration cache must match resolver, domain, server key, profile version, KCP window and exact Noise timeout.
- The opt-in selector ranks only cached candidates that have authenticated Noise NK and matching KCP PUSH evidence. It takes one deterministic winner, applies that QTYPE + EDNS + QNAME profile before starting the supervisor, and therefore does not start the legacy AUTO rotation worker.
- Missing, stale, mismatched, corrupt, or below-threshold cache data deterministically falls back to legacy AUTO with the explicitly configured EDNS/QNAME values (defaults remain EDNS 4096 and QNAME 255). A selected profile stays fixed across reconnect attempts; selection does not run periodically or mutate an active session.

Acceptance: strict and sanitizer builds pass; local reference-server tests confirm both Noise/KCP positive and negative gates; selector tests confirm only measured authenticated profiles are eligible, a cache hit fixes one profile, and invalid/mismatched cache data falls back without overriding manual fixed-QTYPE configuration. Compatibility with an external Engine A server remains a separate requirement before making the selector a default behavior.

### EA-3 — Single-session adaptive selector

Status: **opt-in cache-backed selector PASS in local reference and sanitizer validation. External Engine A server compatibility and default enablement remain pending.**

Validated:
- [Run #52996016026](https://github.com/winpotatoaja/slowdnsC/actions/runs/52996016026): production `slowdns` build with selector/cache; deterministic selector unit tests; runtime cache-hit selection; timeout-key mismatch fallback; rejection of `-adaptive-cache` with a manually fixed QTYPE; full Engine A cache/probe suite; ASan/UBSan replay.

Implemented:
- `src/enginea_selector.c` and `include/enginea_selector.h` select the top-ranked single profile from validated calibration rows. Ranking reuses the EA-2 default acceptance gates and deterministic score tie-break rules.
- Production `slowdns` accepts opt-in `-adaptive-cache FILE`, and only together with `-qtype auto`. The cache must match resolver, tunnel domain, server public-key fingerprint, client-profile version, KCP window and exact Noise handshake timeout.
- On a valid hit, the selector chooses QTYPE + EDNS UDP size + complete QNAME wire budget before opening the supervisor. The chosen QTYPE is fixed, so the AUTO rotation worker is not started.
- The selected fixed profile is reused on reconnect attempts within that supervisor. No timer-based re-ranking, background calibration or active-session mutation occurs.
- Missing, stale, mismatched, corrupt or ineligible cache data falls back to legacy AUTO with configured EDNS/QNAME values. Defaults remain EDNS 4096 and QNAME 255.
- A manually fixed QTYPE cannot be combined with `-adaptive-cache`; the selector will not override an explicit fixed carrier choice.

Still pending:
- Validate the selected profile against an external Engine A server/profile, not only the independent local Noise NK responder.
- Decide whether to expose the opt-in flag in OpenWrt/LuCI only after external compatibility evidence and device-specific cache path/permissions are defined.
- Do not make cache selection the default until external compatibility and operational fallback behavior are accepted.

Acceptance: strict and ASan/UBSan builds pass; the selector only ranks authenticated Noise NK + matching KCP PUSH samples; cache hits pin one session profile; missing or mismatched cache deterministically returns to legacy AUTO; no timer-driven profile rotation or bonded sessions are introduced.

### EA-4 — Short-TXT and extended-ST protocol research

Status: **Client-side 8.1.22 (955) Short-TXT research is complete for the recovered call graph; the EA-4 interoperability/implementation gate remains BLOCKED on independent server-side evidence.** The binary establishes the two query envelopes, FF10 limited short-TXT sender, EDNS/calibration state machine, Noise/KCP/smux layering, sender correlation fields, inbound count-dependent envelope validation, TXT RDATA concatenation, and the pending-reply lifecycle. The caller-options/cache audit shows that measurement-only +0x62 evidence is not restored to the final configured FF10 attempt; the standard +0x62=0 path retains the zero-deadline EDNS bootstrap cycle. The response handler validates the pending three-u16 key and selected EDNS tier, passes accepted packet bodies to KCP framing, and consumes the pending key so a repeated response no longer matches. shortTXTWindow.wait gates sending on pending-map occupancy and timestamps; its comparison uses a fixed threshold of one, not +0x08. The sender loop therefore has at most one outstanding poll in the recovered path; +0x08 is adaptive state, not a hard concurrency limit. The first-response watchdog, 6 s post-Noise attempt-guard refresh, and context cleanup callback are separately documented. No independent client-side ST count/index reassembly routine was found before KCP. This is a version-scoped static client audit, not a complete protocol specification.

Audit record: [ENGINEA-ST-PROTOCOL-EVIDENCE.md](ENGINEA-ST-PROTOCOL-EVIDENCE.md).

Client-side close-out additions (Evidence §§3.38–3.40):
- shortTXTWindow.wait compares the pending map with a constant threshold of 1. A live pending entry makes the next poll wait for a reply or expiry. The observed sendShortTXTLoop therefore serializes polls to at most one outstanding item. The previous hypothesis that +0x08 is a hard outbound cap is withdrawn; wait overwrites that loaded value before the count comparison.
- handleShortTXTReply requires a pending three-u16 key and EDNS-tier match. shortTXTWindow.receive deletes the matched key after validation; later duplicates no longer match. Accepted TXT payload is split into length-prefixed KCP packet bodies, one body per queued packet. No ST count/index assembly buffer was recovered in the client receive chain.
- The lifecycle timers are distinct: the first-qualified-response watchdog (timeout/3, max 2 s), the attempt guard reset to 6 s after Noise, and context-driven cleanup. The cleanup closes QueuePacketConn and invokes a captured cleanup hook; the hook's concrete caller-specific target remains opaque.
- The recovered Library inventory contains no Engine A-specific PCAP, complete response exchange, or golden-vector file. The APKM is client-only. Server-side RDATA semantics, token/correlation validation, integrity/error handling and fragment reassembly/ordering remain the sole blocking protocol evidence; do not mark EA-4 PASS or begin the C ST codec until independent vectors/reference-server interoperability exist.

Directly observed from the original arm64 native library's Go function table and AArch64 disassembly:
- The short-TXT send function has two distinct builder paths: a base path through `buildBaseQuery` → `buildQuery`, and a flag-selected extended path through `writeExtendedSTQuery` → `BuildExtendedQuery` → `writeExtendedQuery`. Both feed a shared `writeSTWire` writer. The receive path is separate and calls `observeSTQueryReply`.
- The extended query is an ordinary DNS TXT question (QTYPE 16, QCLASS IN), not a newly established private QTYPE. `IsExtendedQuery` requires a single question, first QNAME label length 56, and matching tunnel-domain suffix. The builder emits a special first label and lowercase unpadded Base32 QNAME labels; every DNS label remains subject to the 63-octet limit.
- Extended DNS queries optionally include an OPT record when the EDNS parameter is nonzero: root owner, TYPE 41, CLASS equal to the selected UDP size, zero TTL/flags and zero RDLENGTH. EDNS is omitted when the parameter is zero.
- The extended parser accepts Base32-decoded envelopes of 13–158 bytes. It preserves an 8-byte random per-connection identifier, parses a big-endian 16-bit per-send counter at offsets 8–9 and a big-endian per-fragment correlation word at offsets 10–11, splits byte 12 into two mode-dependent nibbles, and treats bytes from offset 13 onward as payload. When high=0, low is an EDNS-tier index (0–3); when high=1–12, high is fragment count and low is the zero-based fragment index. For multi-fragment inbound validation, actual payload length must be ≤ QNAME capacity. Non-final payload length must equal QNAME capacity and be ≥8 bytes; final payload length must equal QNAME capacity and that capacity must be ≤8 bytes. Both paths also apply count-dependent remaining-budget checks; the extended validator receives numeric budget 256. Cross-fragment reassembly semantics remain pending.
- The base short-TXT query parser also requires TXT QTYPE 16, a first QNAME label beginning with ASCII `1`, a matching tunnel suffix, and a complete QNAME wire budget capped at 60 octets. Its Base32 label decoder accepts 1–57 octets and normalizes ASCII uppercase letters before decoding.
- The base short-TXT parser accepts decoded envelopes of 13–35 bytes. It uses the same observable 13-byte field grouping as the extended parser, leaving at most 22 payload bytes in that parser's current bound. Its byte-12 interpretation is the same: high=0 selects the EDNS-tier mode; high=1–12 is fragment count and low is zero-based fragment index. For multi-fragment inbound validation, actual payload length must be ≤ QNAME capacity; non-final payload length must equal QNAME capacity and be ≥8 bytes; final payload length must equal QNAME capacity and that capacity must be ≤8 bytes. The base parser supplies numeric budget 95.
- Sender-side construction is traced: `newLimitedDNSPacketConn` generates an 8-byte per-connection identifier, stores it at `DNSPacketConn+0`, and `newShortTXTQuery` copies it into envelope bytes 0–7. Bytes 8–9 hold the 16-bit counter at `DNSPacketConn+0x38`; `newShortTXTQuery` increments it on every invocation. `sendShortTXT` calls `newShortTXTQuery` once before its fragment loop, so this field is a per-connection **batch serial** reused by every fragment of that upload. Each poll query calls `newShortTXTQuery` independently and receives the next serial. Bytes 10–11 hold the second 16-bit word from a fresh random 4-byte seed plus fragment index; the first word from the same seed is the separate DNS Transaction ID, also plus fragment index. The fragment loop increments those two bases together per fragment while keeping bytes 8–9 fixed. `receiveShortTXT` compares the parsed response token with the receiving `DNSPacketConn+0` before dispatch. Thus the qword binds a response to its connection and the batch serial/random word/DNS ID form a query-fragment correlation tuple; none is cryptographic authentication. The sender computes count as ceil(upload length / per-fragment chunk limit), writes count into the high nibble and zero-based index into the low nibble. The two envelope u16 values are serialized big-endian.
- `fragmentUploadLimits` maps the selected QNAME wire budget to the send-side limits. For `0xFF10`, QNAME budgets ≤60 use `PayloadSizeForQName`; larger budgets use `ExtendedPayloadSize`. Its first return value is the per-fragment capacity; the second is `min(12 × capacity, 95)` for base or `min(12 × capacity, 256)` for extended. The constructor stores them at limits-object offsets `+0x18` and `+0x20`; `sendShortTXT` uses the first for chunking and rejects total upload lengths above the second. This establishes 95/256 as the mode-specific aggregate upload ceilings, also passed to the matching parser validator.
- `writeSTWire` records send evidence when its tracking flag is enabled. The ring's three 16-bit tuple values are now mapped as DNS Transaction ID, envelope bytes 8–9 (per-send counter), and envelope bytes 10–11 (random base plus fragment index). Both base and extended builder call sites pass the serialized DNS-message slice; the recorded 64-bit field is exactly `len(message)-16` (DNS header 12 bytes plus QTYPE/QCLASS 4 bytes removed). The 64-slot send ring only records a new value if it exceeds the current acknowledged high-water mark at evidence offset `+0x410`. `observeSTQueryReply` sums `len+1` for each 24-byte Go slice descriptor in the decoded TXT result and uses that aggregate with the same three 16-bit fields to acknowledge the send entry. An exact match advances the high-water mark and clears the pending slot. This is a maximum query-size/returned-TXT-size calibration measurement, not evidence of an authentication tag.
- `shortTXTCalibrationProof` returns the maximum matched query/TXT-size measure at evidence offset `+0x410` and the stored accepted EDNS candidate at `+0x418` clamped to 512. `setEDNS` writes that second field from the accepted-sample branch of `shortTXTEDNS.observe`. The pair represents the largest query-size measure whose decoded TXT aggregate matched exactly plus the accepted EDNS value (capped at 512); it is calibration output, not a cryptographic proof.
- The authenticated-poll follow-up was performed against a separate HTTP Custom **8.1.22 (955)** APKM. The extracted arm64 `libaio.so` SHA-256 is `83755753ad69c4c2bebef9c8daf532aa9060e0b69523cfd8d771a3a95d49012a`; APKM SHA-256 is `564ac41154414a0124e4add25b3236baac57c9aadc3d123379f3afeeb19db9ad`. The earlier 8.0.22 Patch 2 (934) artifact is a different binary; inline-tree findings from 8.1.22 must not be silently attributed to 8.0.22.
- Keep the `shortTXTProbeEvidence` ring distinct from the `shortTXTWindow` map: both have a 3×u16 plus u64 shape, but the ring's u64 is `len(serialized DNS query)-16`, while the window map's u64 is the selected EDNS UDP payload size (0/768/1024/1232).
- `calibrationResponseTier` is called from `automaticTuningLimits` and `tuneAutomaticChoice`, where a 16-bit TYPE candidate is passed into it. Standard NS/CNAME/MX/SRV and private `0xFF10` use the 512 tier; private `0xFF12` is normalized internally to type 48 and `0xFF0A` to type 10 before both reach the 1232 tier. A separate `attemptCompatibleRecord` helper special-cases `0xFF10` when the QNAME budget exceeds 60 and retries with a 60-octet cap.
- The candidate TYPE flows through `automaticUsable` into `recordTransport`, which calculates transport limits/MTU using `dns.Limits.Domain` and `limitedTransportMTU`, then into `dns.ResponseCapacity`. This is a planning/eligibility calculation; the `recordTransport` body itself does not call a DNS question builder or packet writer.
- `selectCalibratedRecord` branches explicitly on candidate `0xFF10` and calls `selectCalibratedShortTXT`. That dedicated selector builds `shortTXTCalibrationKey`, acquires a per-key calibration gate, checks its own cache, and on miss calls `resolveSTCalibration`; a fallback path calls `fallbackShortTXTCalibration`. `resolveSTCalibration` can first test an existing pair with `testShortRecordPair`, otherwise it invokes `calibrateShortRecordPair`. This proves FF10 has a dedicated calibrated short-TXT selection/cache path, not that FF10 is transmitted as DNS QTYPE.
- `measureSTCalibration` in `slowdns/calibration_st.go` directly calls `attemptRecord` with candidate `0xFF10`, then invokes `shortTXTCalibrationProof`. `attemptCompatibleRecord` also special-cases `0xFF10` for a QNAME>60 compatibility retry, reducing that retry to 60.
- The downstream `attemptRecord` path passes the 16-bit candidate into `newLimitedDNSPacketConn`, where it is stored as connection metadata at offset `+0x20`. That limited constructor creates a limits/config object at `+0x40`; the sender dispatcher selects `sendShortTXTLoop` when this object is present. The loop calls `sendShortTXT` → `writeShortTXTQuery`, whose config byte `+0x11` selects base short-TXT for QNAME budgets up to 60 or extended-ST for budgets above 60. Both query recognizers require TXT QTYPE 16 and QCLASS IN. Therefore, in this limited automatic short-TXT attempt path the private candidate controls profile/limits but is not emitted verbatim as the DNS Question QTYPE.
- The separate ordinary `encodeDNSQuery` path routes stored candidate `0xFF0A` through `compactQuery`; its reachable `0xFF0A` branch maps to standard QTYPE 10 (NULL) before `dns.writeDNSQuestion` serializes the question. The helper contains FF12→48 and FF10→16 translations too, but the only direct static caller located is guarded by the FF0A check, so those other translation branches are not proven reachable.
- `queueShortTXTPackets` repeatedly calls `nextPacket` to extract bodies from the decoded TXT payload. `nextPacket` uses `binary.BigEndian` for its two-byte length prefix; each body is enqueued unchanged as one `QueuePacketConn` packet. `QueuePacketConn.ReadFrom` returns exactly one queued body per call. `UDPSession.defaultReadLoop` therefore presents one extracted body per `packetInput` call, but `KCP.Input` can parse multiple KCP segments inside that one datagram.
- `authenticateAutomatic` calls `configureClientKCP` after `kcp-go.NewConn2`; that function calls `SetStreamMode(true)`. The ordinary `slowdns.run` path also uses `configureClientKCP`. `KCP.Send` reads the stream flag, attempts to append bytes to the last queued send segment when MSS capacity permits, and sets `frg=0` on newly queued segments; non-stream mode instead writes a descending segment-fragment count. The FF10-specific later `SetACKNoDelay(false)` does not turn stream mode off.
- The Noise client wraps the KCP connection in length-prefixed AEAD records. Both Noise handshake helpers and transport records use a two-byte BigEndian length prefix. `noise.(*socket).Write` seals plaintext chunks of at most 16,384 bytes; ciphertext adds a 16-byte AEAD tag, and the two-byte prefix gives 18 bytes of complete record overhead. The receive goroutine reads each complete frame with `io.ReadFull`, calls AEAD `Open`, and writes plaintext to an `io.Pipe`; `noise.(*socket).Read` returns that plaintext as a stream. KCP packet boundaries therefore do not delimit Noise records.
- In the ordinary bit-clear post-authentication branch, `authenticateAutomatic` calls `newClientMultiplexer`, which invokes `smux.Client` with the Noise connection and a smux v2 config. smux therefore frames and multiplexes the decrypted Noise stream. The branch decision reads bit 0 of `automaticSession+0x50` (the same field used to choose the FF10 Noise constructor), not `DNSPacketConn+0x50`. When set, the bit selects `noise.NewShortTXTClient` and takes the separate authenticated/evidence state branch without calling `newClientMultiplexer`. The recovered direct `attemptRecord` callers setting this bit are only the temporary calibration helpers; both obtain measurement results and close `automaticSession`. No retained application consumer for the bit-set branch is demonstrated in the inspected 955 call graph (see Evidence §3.34).
- Inbound grouping is still controlled by the received KCP segment `frg` field, not the local stream-mode flag. `UDPSession.Read` calls `KCP.PeekSize` and `KCP.Recv`: `frg=0` makes one KCP segment the readable unit, while nonzero `frg` causes KCP to wait for the contiguous sequence through a terminal `frg=0` segment and combine those KCP segments. This is KCP's own message-mode grouping, distinct from the ST byte-12 count/index. No client-side ST count/index reassembly was found between `handleShortTXTReply` and the KCP adapter.
- On the ordinary Answer path, `dns.DecodeAnswers` is attempted at every selected EDNS tier and requires exactly one Answer RR whose owner, TYPE and CLASS match the Question. TXT TYPE 16 dispatches to `dns.DecodeRDataTXT`, which strips each one-byte TXT character-string length and concatenates the string bodies in RDATA order into one byte stream; `queueShortTXTPackets` then extracts the independent two-byte BigEndian packet-body frames.
- After parser success, `receiveShortTXT` first compares the decoded envelope's first qword with the receiving `DNSPacketConn+0` value; a mismatch returns before further processing (PC `0x1c9d734`). It then derives the EDNS-tier/fragment mode from byte 12. When high=0, low indexes the table at `0x27dc2a0`: **0, 768, 1024, 1232**. `dns.DecodeAnswers` is attempted on the ordinary-answer branch at all tiers. On successful decode, tier 0 goes through `observeSTQueryReply` and direct `queueShortTXTPackets`; a nonzero tier validates the decoded stream as a complete sequence of two-byte BigEndian length-prefixed segments (each ≥24 bytes and fully contained), then non-blockingly emits a response event on the channel at short-TXT config offset +8. An ordinary-decode-error branch also emits a structured event when tier is nonzero, but does not run the successful-decode segment validator; tier-zero decode failure does not enter either event route. `sendShortTXTLoop` dispatches events to `handleShortTXTReply`, which checks the pending tuple/tier and, on a match, queues packet bodies and directly calls `shortTXTWindow.receive` at PC `0x1c9f520` to refresh the EWMA/deadline. This corrected direct caller supersedes the older no-caller note. The high-nibble-nonzero form is fragment mode: high=count (1–12), low=zero-based index, low<count, index+1=count identifies final. For inbound multi-fragment validation, actual payload length must be ≤ QNAME capacity; non-final length equals capacity and is ≥8; final length equals capacity and is ≤8. Count-dependent remaining-budget checks use 95 for base and 256 for extended; sender-side upload ceilings are separately `min(12 × per-fragment capacity, 95/256)`. These constraints validate fragment envelopes but do not supply client-side ST count/index reassembly before KCP; the server-side assembly/ordering contract remains unknown. Parser choice comes from config byte `+0x11` bit 0: set selects `ParseExtendedQuery`, clear selects `ParseQuery`.
- Directionality caveat: `receiveShortTXT` invokes these parsers on the DNS **response** Question[0].Name. The equal-capacity and final-≤8 rules are proven for the inbound response envelope. Outbound `sendShortTXT` chunks its upload using the separate per-fragment capacity returned by `fragmentUploadLimits`; response matching uses DNS Transaction ID and envelope u16 fields at offsets 8 and 10, and no full request/response QNAME byte-for-byte equality was recovered. The receive validator must not be treated as a substitute for the send-side chunking rules.
- `newLimitedDNSPacketConn` allocates a `calibrationResponseEvidence` observer only when its short-TXT mode flag is set and stores the pointer at `DNSPacketConn+0x48`; the same mode flag is stored at `+0x50` for the short-TXT post-Noise branch. A whole-`.text` direct-call scan found two observer sites: `recvLoop` at PC `0x1c936d0` after `dnsResponsePayloadForType` has decoded a DNS response payload, and `queueShortTXTPackets` at PC `0x1c9db98` for each extracted body before it is queued to KCP. Its `0x51`/24-byte checks update a bounded local accepted count, but no consumer linking that count to `shortTXTCalibrationProof`, `calibrationQuality`, cache or candidate ranking was recovered; unknown indirect consumers are not excluded. It does not define or alter KCP packet framing and is separate from the `shortTXTProbeEvidence` ring.
- In the HTTP Custom 8.1.22 (955) build, `newLimitedDNSPacketConn.func2` starts `sendShortTXTLoop` before `authenticateAutomatic` completes. `startAuthenticatedShortTXTPolling` is inlined into each successful post-Noise branch and only sets the config's atomic `authenticated` flag plus closes the optional `shortTXTProbeEvidence` notification channel; it does not create or start the loop. `pollShortTXT` follows wait → computes `allowEDNS = authenticated && (now.Before(shortTXTWindow+0x38) || shortTXTProbeEvidence != nil)` → `shortTXTEDNS.pollTier` → `newShortTXTQuery` → writer → `shortTXTWindow.sentPoll`. When `allowEDNS` is false, `pollTier` returns tier 0 and the function continues with a tier-0 poll; when true, it may select 0/768/1024/1232. The handler for an accepted nonzero-tier structured reply calls `shortTXTWindow.receive` directly at PC `0x1c9f520`, which refreshes the EWMA and 24-byte deadline at `+0x38..+0x4f`. `sentPoll` clears that full deadline only if the writer returns a non-nil error; `expire` maintains the separate cached map-expiry state at `+0x50..+0x67`. This is not a new DNS QTYPE. The standard `+0x62=0` path's initial nonzero-tier bootstrap remains open.
- `writeShortTXTPoll` uses the base short-TXT `buildQueryWithEDNS` path when the short-TXT config exists and extended flag is clear; this appends an optional OPT TYPE 41 with the configured EDNS size. When the extended flag is set, it calls `writeExtendedSTQuery`. Both are TXT/IN short-TXT query modes; no extra poll QTYPE is established. The function-boundary correction also separates calls correctly: `pollShortTXT` calls `shortTXTWindow.wait`; `wait` calls `expire` and `shortTXTEDNS.probeWait`; `handleShortTXTReply` calls `queueShortTXTPackets` and, after a matched tuple/tier, `shortTXTWindow.receive`.
- The `shortTXTWindow` pending-map key is three 16-bit values; each 56-byte value is now decoded as two `time.Time` values and one qword: send timestamp at offsets 0–23, expiry timestamp at 24–47, and selected EDNS size at 48–55. The expiry timestamp also seeds the next-poll schedule, while receiver `+0x50..+0x67` caches the earliest live map expiry. In the 8.1.22 (955) build, `sendShortTXTLoop` initializes its 0x78-byte local window from rodata VA `0x54e078`: initial adaptive field `+0x08=4`, interval `+0x18=100 ms`, a separate `time.Time` at `+0x20..+0x37` set to `now+100 ms`, and a zero `time.Time` at the EDNS deadline `+0x38..+0x4f`. It patches mode/evidence at `+0x68/+0x70`; standard configured `+0x62=0` leaves evidence nil. `receive` updates the EWMA at `+0x10` as (7×old+new)/8 and writes the temporary eligibility deadline `now + clamp(3×EWMA, 300 ms, 1 s)`. `sentPoll` registers the pending map entry only after a successful writer return; the entry expiry is `now + clamp(4×EWMA, 500 ms, 2 s)`. A writer error clears the EDNS deadline and doubles the `+0x18` pacing interval (cap 2 s). After a successful send, if the EDNS deadline remains in the future, the next poll is scheduled at now+1 ms; otherwise the `+0x18` interval doubles (cap 2 s). `expire` maintains the separate earliest map-expiry cache at `+0x50..+0x67`. Consequently the standard path starts with no deadline and no evidence override, and its successful polls follow the no-deadline backoff branch.
- `handleShortTXTReply` validates the pending-poll correlation tuple and selected tier, then calls `queueShortTXTPackets` and `shortTXTWindow.receive` directly (PC `0x1c9f520`). The receive call updates the EWMA/deadline. The pending-map expiry maintenance is reached separately through `pollShortTXT` → `shortTXTWindow.wait` → `shortTXTWindow.expire`; it is not a handler call. The corrected function map supersedes the former no-caller conclusion in evidence §§3.27–3.28.
- The response/authentication control paths are not interchangeable: config `+0x08` is the nonzero-EDNS reply-event channel; config `+0x28` is the first-qualifying-response watchdog; config `+0x00` is the authenticated flag; and the optional `shortTXTProbeEvidence+0x00` notification channel is present only when caller-options `+0x62=1`. The calibration ring inside that evidence object is separate from the `calibrationResponseEvidence` observer at `DNSPacketConn+0x48`. The tier-0 receive branch goes directly to `observeSTQueryReply` and packet delivery; a matched structured nonzero-tier event goes through `handleShortTXTReply` and `shortTXTWindow.receive`. Since the standard configured `+0x62=0` startup deadline is zero and evidence pointer nil, the inspected state machine has no initial nonzero-tier event to reach that writer: this is the confirmed bootstrap cycle, not merely an unidentified caller.
- `stopUnansweredExtendedST` installs a first-qualifying-response watchdog on the unbuffered channel at short-TXT config `+0x28`. Its `time.AfterFunc` callback performs a non-blocking receive on that channel and cancels the attempt context if it is still open; a qualified ordinary TXT answer closes it through `observeSTQueryReply`. The delay is positive timeout / 3, capped at 2 s (the default 6 s also yields 2 s). `attemptRecord` calls the returned `Timer.Stop` closure immediately after `authenticateAutomatic` returns. This callback does **not** invoke or start `sendShortTXTLoop`; the constructor already launched that loop before authentication.
- The separate `shortTXTEDNS` calibration observer accepts a tier candidate after **two qualifying measurements**: each must match the current candidate, satisfy the two observed status-bit conditions (their semantic names remain unknown), have measured value greater than `min(previous-tier value, 512)`, and no greater than the current candidate. The second qualifying sample stores the accepted EDNS candidate in `shortTXTProbeEvidence`.
- `authenticateAutomatic` normalizes candidate 0 to TXT/16, applies `SetACKNoDelay(false)` for FF10, then opens Noise NK. The direct short-TXT branch invokes the closure at `DNSPacketConn+0x80` only to reset the separate attempt-context watchdog to 6 s; it does not start the poll loop. In the newer 8.1.22 (955) binary, the method name `startAuthenticatedShortTXTPolling` is inlined into `authenticateAutomatic` twice rather than emitted as a standalone function.
- In the FF10 short-TXT attempt, `attemptRecord` installs a function value at `DNSPacketConn+0x80`; its code pointer is `attemptRecord.func1`. After `openNoise` returns, `authenticateAutomatic` invokes it. The closure calls `time.Timer.Reset(6s)` on the watchdog timer created earlier by `attemptRecord`. That watchdog initially uses the supplied positive attempt timeout or a 6 s default; its timer expiry cancels the attempt context, whose separate `context.AfterFunc` handler closes the `QueuePacketConn` and calls the captured cleanup callback. The `+0x80` closure therefore refreshes the attempt guard only; it does not start the send loop or an application multiplexer. The deferred `sendShortTXTLoop` launch via `stopUnansweredExtendedST` remains a separate timer path.
- `automaticSession.openNoise` selects a candidate-specific Noise constructor. For FF10, bit 0 of `automaticSession+0x50` selects `noise.NewShortTXTClient` when set or `noise.NewShortTXTCalibrationClient` when clear. `authenticateAutomatic` reads this **same** bit again after Noise: bit clear builds `newClientMultiplexer`; bit set takes the direct short-TXT state branch. `DNSPacketConn+0x50` is a separate connection-local copy and is not the receiver field read for this branch. The source is `attemptRecord` caller-options byte `+0x62`; calibration measurement helpers explicitly set it, while the inspected standard configured path leaves it zero.
- The normal short-TXT receive path uses `dns.DecodePayload`, whose answer-RDATA dispatcher rejects unrecognized private TYPE values. `0xFF10`, `0xFF12` and `0xFF0A` are not among its recognized answer types, so they are not established as usable answer-RR types in that path.
- The `measureSTCalibration` call path establishes that candidate `0xFF10` selects the special short-TXT/fragment-upload profile while its actual outgoing question remains TXT QTYPE 16. Separately, the reachable ordinary `encodeDNSQuery` branch maps candidate `0xFF0A` to QTYPE 10 (NULL). The FF12→48 and FF10→16 translations inside `compactQuery` have no proven reachable call site, so they remain helper behavior rather than confirmed wire mappings.
- `calibrateShortRecordPair` defaults a zero EDNS input to 4096, invokes a bounded QNAME candidate search, then evaluates candidate pairs. The short-record candidate builder caps its primary QNAME ceiling at 60 octets, searches downward using `PayloadSizeForQName`, and returns nine candidate entries; further hard caps visible in the generated candidate structure include 72, 160, 112, 68 and 64. The precise meaning of each candidate slot remains unknown.
- `searchShortRecordQNames` tests each candidate through measurement callbacks, includes a special branch for response TYPE `0xFF10`, and passes a 512-valued parameter into a later pair test. The tested return value is compared with 80 before the next selection stage. These are observed constants/control-flow facts, not decoded profile names.
- `testShortRecordPair` rejects fewer than two observations and aggregates repeated measurements. `calibrationQuality.add` accumulates sample/byte/duration and min/max derived ratios; `calibrationQuality.improves` requires at least two samples and contains a factor-1.25 comparison. `betterShortRecordPair` compares derived byte/duration ratios and then applies additional tie-break fields. The exact semantic labels/direction of every quality field are not established.
- The 8.1.22 (955) inline tree for `authenticateAutomatic` records two `(*DNSPacketConn).startAuthenticatedShortTXTPolling` entries (parent offsets `0x1ac` and `0x270`; PCs `0x1c8324c` and `0x1c83310`). Both are the same `automaticSession` receiver on mutually exclusive bit-set/bit-clear success branches. The inline body follows `automaticSession+0x10 → DNSPacketConn+0x40`, stores config `authenticated=true`, and closes the optional `shortTXTProbeEvidence+0x00` channel. The `pollShortTXT` EDNS gate described above consumes that state. This inline-body result is confirmed for 8.1.22 (955), not yet for the older 8.0.22 (934) binary.
- The `shortTXTEDNS` state has separate poll-tier, sent, wait, observe and post-acceptance observe methods. `sent` increments a probe counter, sets the outstanding flag, and arms a 20 ms timer when the optional pointer at +0x08 is non-nil or 125 ms when nil. `observe` decrements that counter only on a specific status-bit branch; if it reaches 4 on the non-acceptance branch, the current tier is reduced and probe counters reset. A drop from tier 1 to tier 0 schedules a 4 s cooldown. After a candidate is accepted, `observeAccepted` counts total follow-up attempts and samples carrying one status bit; its completion/evaluation path starts at 3 flagged failures or 32 total attempts—not 3 accepted samples. Flag semantics and the evaluation policy remain unresolved.

Established separately for the conventional DNSTT baseline:
- The public DNSTT protocol description documents QNAME-carried data with a Client ID, lowercase unpadded Base32, DNS label/name limits, TXT queries, EDNS(0), TXT response RDATA, KCP, Noise NK and smux.
- Engine A's native build metadata records a local development replacement for the dnstt module. The public tagged protocol description is not proof of the locally modified Engine A short-TXT/extended envelope.

Still unknown:
- Protocol-level name/function of the random 8-byte per-connection identifier and exact higher-level semantics of the two per-fragment/per-send 16-bit fields remain open; their generation, offsets, counter/random provenance and wire byte order are mapped. The receive-side per-fragment capacity/budget rules are mapped; what these constraints mean for cross-fragment assembly and the mode-specific budgets remains open.
- Full response-side RDATA layout, RR owner/type matching, fragmentation order, duplicate handling, integrity checks, and the exact conditions for `observeSTQueryReply` to acknowledge a sent sample.
- Whether the FF12→48 and FF10→16 helper translations in `compactQuery` have a reachable caller, and how any other automatic sender paths serialize those candidates. Only the FF0A→QTYPE 10 branch is proven reachable from the inspected ordinary `encodeDNSQuery` path; the limited `attemptRecord` path is traced through the short-TXT sender and TXT QTYPE 16.
- The exact wire-level purpose of the authenticated EDNS gate, the semantic meaning of each short-record pair element, and whether calibration chooses between base and extended builder modes remain unproven. The authenticated-state and EDNS-eligibility details are specifically mapped in build 8.1.22 (955). The exact 8.0.22 Patch 2 (934) library has been checked and has no matching named `shortTXT`/`internal/shorttxt` package/function strings in the recovered native string/function tables; do not describe the 955 implementation as version-independent. This bounded result still cannot rule out differently named or inlined behavior in 934.
- Compatibility with an actual Engine A server. No preserved packet capture or independent ST server vector currently proves a third-party client can complete a bidirectional Noise/application exchange using these formats.

Implementation boundary:
- Keep the six tested legacy carriers unchanged.
- Do not add private codes to the QTYPE registry, AUTO order, CLI, LuCI or OpenWrt configuration.
- Do not implement ST response decoding or claim end-to-end compatibility until response semantics and independent vectors are known.
- Do not map `ST`, `FT`, `RX`, `VX`, `TU`, `HC`, `BX` or `LC` to a numeric RR value by guesswork.

Next evidence required:
- The three timer-related `BLR` sites in `sendShortTXTLoop` (PCs `0x1c9ee58`, `0x1c9ee7c`, `0x1c9eea0`) load a cleanup closure for the 100 ms poll timer; they are not calls to `shortTXTWindow.receive`. The receive writer does have a direct caller: after matching the structured reply tuple/tier, `handleShortTXTReply` calls `shortTXTWindow.receive` at PC `0x1c9f520`. The earlier no-caller interpretation is withdrawn. The `+0x62` caller audit and cache payload audit now establish that measurement-only `shortTXTProbeEvidence` is not propagated or reattached by a calibration-cache hit; the standard configured 955 path retains `+0x62=0` and the zero-deadline bootstrap cycle. These are static findings for build 955, not proof about unseen external initialization or build 934.
- Recover/inspect complete request and response exchanges from a controlled Engine A client/server run, or independent server source/vectors.
- Document each field, bound, endianness, fragmentation and authentication coverage, then build independent golden vectors and a clean-room server before any C codec implementation.

Acceptance: a byte-level request **and response** specification, independent golden vectors, malformed/duplicate/reordered/truncated tests, and a successful authenticated bidirectional exchange against an independently implemented compatible reference server.
### EA-5 — Resolver selection (APK call-path alignment)

Status: **BLOCKED for APK alignment. A legacy multi-resolver/cache prototype exists in C, but the current branch has not established that its behavior matches the APK's resolver-selected entrypoint or UDP fallback. Do not mark EA-5 PASS from C-only reference tests.**

What is currently implemented in C:

- `src/enginea_resolver.c` and `src/enginea_resolver_rank_main.c` compare calibration caches generated from the six existing legacy carriers.
- `src/main.c` has an opt-in `-resolver-cache ENDPOINT CACHE_FILE` mode that ranks cached endpoints, performs a Noise NK/KCP preflight, and retries a later resolver on a new connection.
- The production failover fixture exercises this C supervisor against a locally implemented Go DNS/KCP/Noise/smux responder. That validates the C prototype's own contract only; it does not prove that the APK uses the same cache model, ranking weights, reconnect cursor, expiry policy, or session ownership.

What the original HTTP Custom 8.1.22 (955) APK actually shows:

- `StartResolverSelectedSessionsWithSocketProtector` parses and validates a bare resolver-IP argument, then calls `startConfiguredSessionsOptions`; the launched automatic path enters `runAutomatic`, then `selectAuthenticatedRecord` and `acceptLocalStreams`. The recovered chain does not directly enter `runSessionPool`.
- `resolvePublicUDPResolver` resolves a UDP address and applies `isPublicResolverIP`. When the address is within the initialized NAT64 prefix `64:ff9b::/96`, the predicate classifies the embedded final 32 bits as IPv4; otherwise it classifies the original address. Admission requires `Addr.IsGlobalUnicast() && !Addr.IsPrivate()`. Do not replace this with a broad “not RFC1918” or “public IP” heuristic.
- The observed UDP transport can create one primary connection and at most one mapped IPv4 fallback. The fallback mapping is limited to six exact IPv6 literals, preserves the original port (or uses 53 when zero), and can be disabled by a mode bit. The standard resolver-selected startup sets that disable bit, as detailed below.
- When both connections exist, `switchingPacketConn` uses a one-time **1.2 s** timer after the first successful write. A received response cancels it. A timer expiry or UDP timeout switches to the fallback, closes the primary, and clears the fallback slot. This is not resolver ranking, cache rotation, or a list of interchangeable candidates.
- `resolveUDPContext` calls Go `lookupIPAddr(ctx, "ip", host)` for hostnames and constructs its UDP address from only the first returned `net.IPAddr`; it does not try later answers. The underlying Android resolver's exact answer ordering is not established.
- See [ENGINEA-ST-PROTOCOL-EVIDENCE.md](ENGINEA-ST-PROTOCOL-EVIDENCE.md), §§3.20–3.21 and §§3.42–3.43 for the call chain, address admission, exact fallback table, switch state and transport-scheme dispatch.

UDP-only implementation scope for the first slice:

- The production client remains `-udp` only. Both existing raw endpoints and explicit `udp://` endpoints are accepted; `tls://`, `dot://` and `https://` are rejected.
- Literal IPv4 and IPv6 endpoints are connected directly through their address family. IPv6 accepts `[IPv6]:PORT` and bare `IPv6` (default port 53). Hostnames use `getaddrinfo(AF_UNSPEC)` and the first returned address only, reflecting the APK's combined `"ip"` lookup plus first-answer behavior. The host libc's A/AAAA ordering is not claimed to match the APK's Android Go resolver ordering.
- The six existing DNS carrier wire formats, EDNS profile propagation, KCP and Noise layers remain unchanged. This is endpoint/transport scope, not a new carrier protocol.
- The APK's standard `StartResolverSelectedSessionsWithSocketProtector` path passes mode byte `1`; bit 0 disables the IPv6-to-IPv4 fallback helper. Thus this selected UDP path uses only its primary socket. The six-entry mapper and 1.2 s switching wrapper exist in the binary, but are not used on this path; C should not add them to the initial Engine A UDP route. See protocol evidence §3.44.
- TLS/DoT internals are deferred completely; they are not acceptance requirements for this UDP-only slice.

Remaining APK-alignment work before EA-5 can pass:

1. Decode the remaining branch semantics inside `resolverSelection.dialAddress`: String #4 is now mapped to the scheme-bearing endpoint that yields `host:port`, and String #18 is mapped to the separately parsed/admitted `netip.Addr` passed alongside it. Determine exactly how that address constrains literal-IP and hostname resolution before adding resolver-selected API parity in C (Evidence §3.46).
2. Compare the APK's first result from its Android Go resolver with the first `getaddrinfo(AF_UNSPEC)` result on supported C targets; the broad dual-stack/first-answer shape is now mapped, but platform-specific ordering is not claimed equivalent.
3. Keep the standard resolver-selected UDP path on one primary socket, matching the verified fallback-disable bit. Audit any separate startup entrypoint before considering the dormant fallback helper.
4. Preserve the exact public-resolver predicate: NAT64 `64:ff9b::/96` extraction followed by `IsGlobalUnicast() && !IsPrivate()`.
5. Keep the six legacy carrier wire formats unchanged. Keep the private Short-TXT/FF10 codec blocked until an independent response vector or compatible server exists.

The latest harness-only correction is [commit c89e2bfd](https://github.com/winpotatoaja/slowdnsC/commit/c89e2bfd4f598457b3d6d9e5f6fe74a3b566ca9c). It makes the KCP loopback responder expect the caller's explicit EDNS profile (1232 for the UDP-profile test, 4096 for the default KCP wrapper). It changes no production protocol code and is not an APK compatibility result. Its push-triggered CI run [#53289633004](https://github.com/winpotatoaja/slowdnsC/actions/runs/53289633004) was cancelled by the following documentation push; the latest run must be checked separately. No test outcome is claimed.

Acceptance: a source-backed mapping from the APK resolver-selected entrypoint to C runtime behavior; tests for the exact observed address admission, primary/fallback creation and one-time switch lifecycle; and a successful authenticated bidirectional exchange against an independently implemented compatible server. Until those gates are met, EA-5 remains BLOCKED for APK alignment.

### EA-6 — Limited and bonded sessions

- Defer multiple sessions until one calibrated session is stable and bidirectional.
- Define aggregate accounting, per-session limits, fairness, backpressure, shutdown and failure isolation.
- Add limited/bonded operation as explicit modes rather than silently changing a normal single-session profile.

Acceptance: stress tests demonstrate bounded memory/FD use, no session cross-talk, clean cancellation and reproducible aggregate goodput gains.

### EA-7 — Production exposure

- Only expose capabilities that have passed their phase gates.
- Preserve old profile values and default behavior.
- Update CLI, LuCI, UCI validation, service scripts, package metadata, tests and documentation together.
- Keep experimental protocol adapters and unverified record modes out of the production package.

Acceptance: OpenWrt package cross-builds and installed runtime tests pass; existing profiles remain compatible.

## 5. Non-negotiable compatibility and evidence rules

1. Do not change the six existing carrier wire formats while building calibration.
2. Do not infer proprietary/private short-record mappings from symbol names.
3. Do not select on NOERROR, latency alone, or a zero-length poll response.
4. Do not rotate an already locked live session on a periodic timer.
5. Keep experimental research modules out of the production executable until their own acceptance gate passes.
6. Do not claim an Engine A speed advantage without a same-server, same-resolver, same-route, same-payload benchmark.
7. Keep unrelated experimental protocol tracks out of this roadmap and implementation.

## 6. Source-of-truth files

- Production DNS builder/decoder: `src/httpcustom.c`, `include/httpcustom.h`
- UDP runtime and telemetry: `src/httpcustom_udp.c`, `include/httpcustom_udp.h`
- Engine A planner/scorer: `src/enginea_calibration.c`, `include/enginea_calibration.h`
- Engine A live probe executor: `src/enginea_probe.c`, `include/enginea_probe.h`
- Engine A persistent cache: `src/enginea_cache.c`, `include/enginea_cache.h`
- Engine A single-session selector: `src/enginea_selector.c`, `include/enginea_selector.h`
- Engine A resolver comparison: `src/enginea_resolver.c`, `include/enginea_resolver.h`; cache-ranking CLI: `src/enginea_resolver_rank_main.c`; build with `make enginea-resolver-rank`
- KCP/Noise profile and probe path: `src/kcp_tunnel.c`, `src/noise_kcp.c`, `include/kcp_tunnel.h`, `include/noise_kcp.h`
- Standalone calibration CLI: `src/enginea_calibrate_main.c`; build with `make enginea-calibrate`
- Production opt-in selector and resolver failover supervisor: `src/main.c`; single-resolver profile cache uses `-qtype auto -adaptive-cache FILE`, multi-resolver failover uses repeated `-resolver-cache ENDPOINT CACHE_FILE` arguments
- Existing carrier metadata: `src/carrier_registry.c`, `include/carrier_registry.h`
- Compatibility tests: `tests/test_httpcustom.c`, `tests/test_httpcustom_udp.c`, `tests/test_enginea_probe.c`, `tests/test_enginea_cache.c`, `tests/test_enginea_selector.c`, `tests/test_enginea_resolver.c`; run focused comparison checks with `make enginea-resolver-test`
- Runtime integration tests: `tests/run_enginea_cache_cli.sh`, `tests/run_enginea_selector_cli.sh`
- EA-4 ST evidence ledger: `ENGINEA-ST-PROTOCOL-EVIDENCE.md`
- Live UDP reference fixture: `tests/httpcustom_dns_echo_server.go`
- APK evidence: `research-artifacts/apk-inspection/engine-a/`
- Existing architecture/QTYPE context: `RESEARCH-CARRIER-ARCHITECTURE.md`, `QTYPE-IMPLEMENTATION-ROADMAP.md`
