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

Status: implementation added on this work branch; CI validation is pending.

Implemented in this slice: the existing 4096-byte EDNS default is preserved; new opt-in APIs accept disabled EDNS or 512–4096; the DNS response parser exposes OPT UDP-size metadata and rejects TC-marked carrier responses; unit and UDP-loopback coverage has been extended.

- Keep EDNS enabled with the existing advertised size of 4096 by default.
- Add an opt-in query-builder/runtime API to select EDNS UDP payload size, including an explicit EDNS-disabled setting.
- Validate advertised sizes against the current receive-buffer envelope; the initial supported range is disabled (0) or 512–4096 bytes.
- Add a response helper to read the OPT UDP payload size and validate OPT placement, root owner, duplicate OPT records, RDLENGTH and option TLVs.
- Detect the DNS TC bit and never decode a truncated response as a complete carrier payload.
- Keep existing APIs as compatibility wrappers so current CLI, UCI profiles and service startup retain the 4096 default.
- Add unit tests for default wire compatibility, configured sizes, disabled EDNS, invalid sizes, OPT parsing and truncated responses.

Acceptance: strict C tests and sanitizers pass; the existing six-carrier tests remain unchanged; UDP loopback still completes using the new extended API.

### EA-2 — Live calibration planner for the existing legacy profile

- Build a production-independent probe planner for the six known legacy carriers and a bounded set of EDNS and QNAME budgets.
- Measure resolver-specific latency, response size, TC/RCODE, decoder result, decoded payload and matching KCP conversation evidence.
- Use only the current session's ClientID and KCP conversation for active-session validation; do not treat a generic DNS NOERROR or an empty poll as proof that a carrier transports data.
- Record a profile key containing resolver, tunnel domain, protocol profile and client configuration; use bounded, expiring, permission-restricted cache files.
- Keep calibration opt-in until a live endpoint gives repeatable and independently corroborated measurements.

Acceptance: repeatable samples distinguish timeout, truncation, malformed reply, empty response, KCP ACK and matching KCP PUSH; candidate selection is deterministic and bounded.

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
