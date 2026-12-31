# Engine A Compatibility Roadmap for Slow-Dns-C

## 1. Objective and scope

Build an Engine A-inspired adaptive DNS tunnel in the existing C implementation under `Slow-Dns-C/`. The target is a clean-room, independently testable implementation of observable capabilities: carrier measurement, EDNS/QNAME calibration, resolver selection, and controlled session orchestration.

This roadmap does **not** assume that the inspected Android package's private record modes are standard DNS QTYPEs. It does not copy APK code, keys, certificates, or proprietary assets. It keeps unrelated experimental protocol tracks out of this implementation.

The APK evidence is static evidence of code paths and exported entry points. It is not, by itself, proof of a complete wire format or successful interoperability with an arbitrary server.

## 2. Existing C foundation (verified in this repository)

### Production path already present

- `src/httpcustom.c` implements the existing legacy DNSTT DNS query frame and response decoder.
- `src/httpcustom_udp.c` implements the UDP DNS transport and legacy AUTO selection.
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

Status: **planner/scorer PASS; production profile plumbing and real NK probe executor PASS against an independent local reference responder. External Engine A server compatibility and persistent cache remain pending.**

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
- Persistent cache is implemented with exact resolver/domain matching, server public-key fingerprint, explicit client-profile version, KCP window and handshake-timeout matching; each cached entry is additionally keyed by QTYPE/EDNS/QNAME. TTL, SHA-256 integrity validation, mode-0600 files and atomic replacement are used; a hit must cover the full measurable matrix and does not refresh its original expiry.
- Keep all measured results informational until the EA-3 single-session selector has its own acceptance gate. The normal `slowdns` runtime does not automatically select or apply a calibrated profile yet.

Acceptance: strict and sanitizer builds pass; the live executor demonstrates repeatable authenticated NK + matching KCP PUSH against a compatible server; cache key/expiry behavior is verified before any result can influence a live session.

### EA-3 — Single-session adaptive selector

Status: **exact-key cache-backed profile selection and process-lifetime pinning PASS on [Run #52996147638](https://github.com/winpotatoaja/slowdnsC/actions/runs/52996147638), including ASan/UBSan. Full remote-session stability and reconnect behavior remain pending.**

Implemented and validated:
- Production CLI accepts optional `-calibration-cache FILE`.
- At process startup, the runtime requires a fresh exact-key cache and complete coverage of every measurable candidate in the requested QTYPE/EDNS/QNAME matrix.
- The runtime applies the same reliability/goodput/latency/integrity score gates as the calibration tool; only profiles containing authenticated Noise NK + matching active-conversation KCP PUSH samples can rank.
- A selected QTYPE + EDNS + QNAME profile is pinned for the entire process lifetime, including reconnect attempts. It is not periodically rotated.
- Missing, stale, corrupt, mismatched, partial or below-threshold cache data falls back to the requested fixed profile or legacy AUTO path.
- Runtime integration verified a complete NS cache selecting a single profile in the production `slowdns` executable; strict build and ASan/UBSan passed.

Remaining:
- Run a full session against an independently compatible external Engine A server and prove stable bidirectional application traffic.
- Verify reconnect after a real session failure continues using the same pinned profile and never re-ranks until process restart.
- Validate cache miss/stale/corrupt fallback at the production runtime boundary, not only in cache unit tests.

- Extend the legacy AUTO state machine to rank only measured, server-compatible candidates.
- Lock on a decoded packet containing a matching KCP PUSH for the expected conversation.
- Preserve the selected QTYPE + EDNS + QNAME budget for the lifetime of the session.
- Do not rotate a working session on a timer. Re-probe only after an explicit failed/restarted session.
- Provide deterministic fallback to the existing safe defaults if calibration is missing or stale.

Acceptance: local reference-server tests and live tests show no cross-session packet acceptance, no uncontrolled QTYPE rotation, and successful bidirectional KCP delivery.

### EA-4 — Short-TXT and extended-ST protocol research

- Reconstruct request and response structures from legitimately available evidence: packet captures, public server code/specifications, or a clean-room server fixture.
- Specify query construction, response matching, fragment layout, authentication/proof requirements, length boundaries, and error behavior before implementation.
- Treat short-TXT calibration, extended-ST and authenticated polling as separate capabilities until evidence proves their exact relationship.
- Keep unknown private labels disabled and out of CLI/LuCI until the full end-to-end gate passes.

Acceptance: documented wire specification, independent golden vectors, malformed/duplicate/reordered/truncated tests, and a compatible reference server.

### EA-5 — Resolver selection

- Start with UDP resolvers and explicit configured endpoints.
- Compare only equivalent probe batches; include reachability, DNS response quality, payload goodput and tail latency.
- Add DNS-over-TLS or DNS-over-HTTPS only when transport requirements, dependencies and test fixtures are established.
- Keep resolver results scoped to the exact domain and protocol profile.

Acceptance: deterministic resolver ranking and fallback; no resolver is selected from a single DNS success.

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
- KCP/Noise profile and probe path: `src/kcp_tunnel.c`, `src/noise_kcp.c`, `include/kcp_tunnel.h`, `include/noise_kcp.h`
- Standalone calibration CLI: `src/enginea_calibrate_main.c`; build with `make enginea-calibrate`
- Existing carrier metadata: `src/carrier_registry.c`, `include/carrier_registry.h`
- Compatibility tests: `tests/test_httpcustom.c`, `tests/test_httpcustom_udp.c`, `tests/test_enginea_probe.c`
- Live UDP reference fixture: `tests/httpcustom_dns_echo_server.go`
- APK evidence: `research-artifacts/apk-inspection/engine-a/`
- Existing architecture/QTYPE context: `RESEARCH-CARRIER-ARCHITECTURE.md`, `QTYPE-IMPLEMENTATION-ROADMAP.md`
