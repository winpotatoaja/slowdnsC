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
- `hc_transport_mtu()` already derives a safe payload limit from the tunnel-zone QNAME budget and the selected query encoding.
- KCP, Noise, and SMUX already exist as downstream tunnel layers.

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
- The pre-existing query API continues to advertise EDNS 4096; the extended API supports disabled EDNS and the bounded 512–4096 range.
- Response metadata parsing reads a valid OPT size and rejects malformed/duplicate OPT records. TC-marked replies are not decoded as complete carrier payloads.

### EA-2 — Bounded calibration planner and measurement model

Status: planner/scorer implementation added on this work branch; targeted host validation is pending. Live network probe execution is deliberately not claimed by this phase yet.

Implemented core:
- `include/enginea_calibration.h` and `src/enginea_calibration.c` define a bounded planner scoped to the six production legacy carriers only.
- The default matrix contains 54 combinations: six QTYPEs, EDNS settings `0`, `1232`, `4096`, and QNAME wire budgets `128`, `192`, `255`.
- The measurement model distinguishes matching KCP PUSH, ACK-only, empty response, timeout, truncation, malformed response, DNS error, and decoded-but-unmatched payload.
- Only a caller-validated KCP PUSH with the expected active conversation contributes to bidirectional success and goodput.
- Ranking is deterministic, applies minimum sample/reliability gates, compares reliability, measured goodput, p95 latency, query/retransmission efficiency and payload integrity, and retains only one best EDNS/QNAME configuration per QTYPE.
- `make enginea-test` runs the dedicated host test without pulling the unrelated experimental protocol suites into the test command.
- The planner is host-only for now and is not linked into the production `slowdns` executable or OpenWrt package.

Still pending for EA-2:
- Run the planner/scorer under strict compiler warnings and ASan/UBSan.
- Add the live probe executor that sends bounded probes through the existing UDP DNS transport.
- Validate live samples against a compatible test server before persisting or applying any selected configuration.
- Cache measurements only after the exact resolver + domain + protocol-profile key and expiry rules are implemented.

Acceptance: the bounded planner and scorer pass strict and sanitizer tests; live execution separately demonstrates repeatable matching-KCP-PUSH evidence before any result can affect a session.

### EA-3 — Single-session adaptive selector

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
- UDP runtime and selector: `src/httpcustom_udp.c`, `include/httpcustom_udp.h`
- Existing carrier metadata: `src/carrier_registry.c`, `include/carrier_registry.h`
- Compatibility tests: `tests/test_httpcustom.c`, `tests/test_httpcustom_udp.c`
- Live UDP reference fixture: `tests/httpcustom_dns_echo_server.go`
- APK evidence: `research-artifacts/apk-inspection/engine-a/`
- Existing architecture/QTYPE context: `RESEARCH-CARRIER-ARCHITECTURE.md`, `QTYPE-IMPLEMENTATION-ROADMAP.md`
