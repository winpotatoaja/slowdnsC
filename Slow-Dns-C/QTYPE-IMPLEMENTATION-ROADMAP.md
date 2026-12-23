# Slow-Dns-C QTYPE Implementation Roadmap

## Executive decision

Do not append all Engine B RR names to the existing legacy DNSTT carrier QTYPE switch. The current C client implements a specific legacy DNSTT carrier wire protocol. Engine B's 14 selectable record types are exposed by a separate client with AutoSC record extensions. The RR number is only the DNS type field; the payload layout inside RDATA is a separate protocol contract.

The implementation should separate:

1. **Protocol profile** — legacy DNSTT carrier profile versus a separate AutoSC carrier profile.
2. **Carrier/RR type** — the DNS RR identifier selected inside a protocol profile.
3. **Selection strategy** — fixed, AUTO fallback, or calibrated/observed selection.

This allows both research directions to be adapted without breaking current legacy DNSTT carrier servers.

## Stage 1 implementation status

- Added `include/carrier_registry.h` and `src/carrier_registry.c` as the metadata registry for the six existing legacy carriers.
- Routed QTYPE parsing, display names, support checks, AUTO order, MTU encoding selection, and response-decoder selection through the registry.
- Preserved the existing RR numbers, AUTO order, query encoding formats, TXT chunk decoding, NULL opaque RDATA, and MX/SRV prefixes.
- Added registry consistency tests and standalone/OpenWrt build integration checks.
- Updated user-facing CLI, diagnostics, package metadata, tests, and README to use the DNSTT carrier label. Historical internal source identifiers remain unchanged.
- GitHub Actions run [#209](https://github.com/winpotatoaja/superlite_core/actions/runs/51240460375) completed successfully: C protocol tests, ASan/UBSan, OpenWrt 25.12.5 x86_64 cross-compile, and artifact upload all passed.
- The standalone registry strict compile/test also passed.

The audited branch contains an established legacy DNSTT carrier client path:

- `Slow-Dns-C/include/httpcustom.h`
- `Slow-Dns-C/src/httpcustom.c`
- `Slow-Dns-C/src/httpcustom_udp.c`
- `Slow-Dns-C/src/main.c`
- matching Go reference path in `Slow-Dns/slowdns/httpcustom.go`
- regression tests in `Slow-Dns-C/tests/test_httpcustom.c`

The internal AUTO sentinel is `0`; it is not sent as a DNS QTYPE. The currently implemented RR types are:

| RR | Decimal type | Current legacy DNSTT carrier support | Existing RDATA interpretation |
|---|---:|---|---|
| NS | 2 | Yes | Base32 data in target DNS name |
| CNAME | 5 | Yes | Base32 data in target DNS name |
| NULL | 10 | Yes | Custom compact Base64 in opaque RDATA |
| MX | 15 | Yes | 2-byte MX preference followed by Base32 target name |
| TXT | 16 | Yes | Concatenated DNS character-string chunks |
| SRV | 33 | Yes | 6-byte SRV prefix followed by Base32 target name |

The current legacy DNSTT carrier AUTO order is TXT, NS, CNAME, SRV, MX, NULL. It probes every 2 seconds, replays a bounded set of initial KCP PUSH packets while probing, and locks when a matching KCP conversation PUSH is received. The C decoder only accepts these six carriers.

The qtype list is duplicated at several integration boundaries and must be kept synchronized when a carrier is eventually enabled:

- `Slow-Dns-C/include/httpcustom.h` and `src/httpcustom.c`
- `Slow-Dns-C/src/main.c`, CLI help and validation
- `Slow-Dns-C/tests/test_httpcustom.c` and `tests/test_cli.sh`
- Go reference: `Slow-Dns/slowdns/httpcustom.go` and `main.go`
- LuCI CBI: `package/passwall-ssh/files/usr/lib/lua/luci/model/cbi/passwall-ssh/edit.lua`
- Web profile type and controls: `src/types.ts`, `src/components/ProfileModal.tsx`
- profile normalization/API: `server.ts`
- UCI application and service startup: `passwall-ssh-slowdns-apply.sh`, `passwall-ssh-slowdns-supervisor.sh`
- docs and OpenWrt integration checks.

## Findings to adapt from the APK research

### Engine B: wider standard RR choice

The inspected DEX enum exposes AUTO plus these 14 DNS RR choices:

| RR | Decimal type | In current C legacy DNSTT carrier path? |
|---|---:|---|
| A | 1 | No |
| AAAA | 28 | No |
| CERT | 37 | No |
| CNAME | 5 | Yes |
| HTTPS | 65 | No |
| MX | 15 | Yes |
| NS | 2 | Yes |
| NULL | 10 | Yes |
| OPENPGPKEY | 61 | No |
| SRV | 33 | Yes |
| SSHFP | 44 | No |
| SVCB | 64 | No |
| TLSA | 52 | No |
| TXT | 16 | Yes |

This gives eight new candidate RR types beyond the current six. It does **not** provide enough evidence to implement their RDATA payload layout in the current legacy DNSTT carrier protocol. The APK's native symbols identify DNSTT's `dns/sc_records.go` extension path; that is a distinct protocol implementation, not proof that these RR types can carry the existing legacy DNSTT carrier framing unchanged.

### Engine A: adaptive selection and calibration

The inspected native library contains evidence for:

- resolver-selected, calibrated, limited-session, and bonded-session startup paths;
- EDNS and QNAME limit search;
- short-TXT calibration and response-tier checks;
- automatic session orchestration.

The exact numeric/wire mapping of private short-record labels (for example ST, FT, RX, VX, TU, HC, BX, LC) has not been established. These names must not be treated as standard RR values or enabled as user-facing choices until request construction, response parsing, and server requirements are independently verified.

The safely reusable idea is the **strategy**: probe a candidate, validate a response against the active session, measure reliability, and only then select it. Do not copy implementation code or assume undocumented private mappings.

## Recommended architecture

### 1. Carrier registry

Introduce a central, protocol-scoped registry. Conceptual fields:

- stable internal ID, e.g. `hc_txt`, `autosc_aaaa`;
- protocol profile, e.g. `dnstt_legacy` or `autosc`;
- standard DNS RR code and display name;
- encoder and decoder implementation status;
- fixed RDATA prefix/format metadata where applicable;
- maximum safe payload calculation;
- whether the carrier is eligible for AUTO;
- compatibility/test-vector status.

The registry must not equate a DNS RR number with a proprietary carrier encoding.

### 2. Preserve the current legacy DNSTT carrier adapter

Keep the six current carriers byte-for-byte compatible first. Refactor their selection metadata only after the existing tests pass unchanged. Do not alter the E3/E8 frame, ClientID, Base32/compact-Base64 rules, KCP packet framing, or Noise/smux layers while introducing the registry.

### 3. Add AutoSC as a separate adapter

Create a separate protocol adapter for Engine B-style record extensions only after the corresponding server-side wire format is known and available for tests. A clean separation could look like:

- `carrier/registry.c`
- `carrier/dnstt_legacy.c`
- `carrier/autosc.c`
- `carrier/dns_name.c`
- `carrier/dns_rdata.c`
- `carrier/calibration.c`
- `carrier/session.c`

These are proposed neutral module names, not a requirement to create all files in one commit.

The AutoSC adapter must define how each RR's RDATA transports bytes, how fragments are sequenced, how truncation and duplicate records are handled, and how the server recognizes and responds. The client and server need matching independent implementations and fixtures.

### 4. Adaptive AUTO selector

Use a bounded state machine:

1. Load the explicit protocol and allowed carrier set.
2. Probe only carriers advertised/supported by the selected server profile.
3. Keep a unique active session/conversation identifier.
4. Validate returned DNS question/answer types, owner-name suffix, class, response code, payload framing, and the matching KCP PUSH/session marker.
5. Record probe outcome, latency, response bytes, decoded bytes, truncation, timeout, and malformed response.
6. Lock to a working carrier for the lifetime of the session. Do not rotate a live session based only on a periodic timer.
7. Permit controlled re-probing only after a failed or deliberately restarted session.

This retains the existing KCP-session validation and adopts Engine A's evidence-driven selection approach.

### 5. Calibration

Calibrate independently per resolver + domain + protocol + carrier tuple. Candidate measurements:

- QNAME wire length and per-label size (DNS limits remain hard constraints);
- EDNS advertised UDP payload size and whether responses are truncated;
- successful response rate and usable payload bytes;
- median/p95 response latency;
- sustained goodput and retransmission rate.

Do not assume that the largest EDNS size is the best. Keep conservative fallbacks and cache only measured results with an expiry. A carrier should not be selected on latency alone if its decoded goodput/reliability is worse.

### 6. UI and configuration

Do not expose unimplemented RR options yet. After the backend and server tests pass, add a protocol-profile choice if both legacy DNSTT carrier and AutoSC are supported. Then expose only the carriers supported by that profile. Keep old UCI values valid and map old profiles to legacy DNSTT carrier by default so existing profiles continue working.

Update LuCI, web profile types, API normalization, apply script, supervisor, CLI parser/help, Go reference client, tests, and README together.

## Implementation phases and acceptance gates

### Phase 0 — Baseline lock (first code change)

- Build and run the existing `Slow-Dns-C` unit and interoperability test suite unchanged.
- Capture golden query/response fixtures for the six existing carriers.
- Verify the C client and Go reference agree on QTYPE parsing, QNAME construction, RDATA decoding, and MTU calculation.
- Record current binary outputs/checksums for regression comparison.

**Gate:** all existing tests pass with no change in wire bytes for the six legacy carriers.

### Phase 1 — Registry refactor (no new carrier) — implementation committed

- Introduce the protocol-scoped carrier registry.
- Move QTYPE name/code/eligibility metadata to one place.
- Keep current legacy DNSTT carrier encoder/decoder behavior intact.
- Add registry consistency tests across supported types and AUTO order.

**Gate:** existing six-carrier compatibility tests passed in GitHub Actions run [#209](https://github.com/winpotatoaja/superlite_core/actions/runs/51240460375), including the C protocol suite and ASan/UBSan. The OpenWrt 25.12.5 x86_64 cross-compile and artifact upload also completed successfully for the Stage 1 source revision. This run predates the new isolated Phase 2 codec, so it does not validate that experimental target.

### Phase 2 — New RR wire-format investigation and server fixtures

- Establish independent AutoSC wire-format specifications from standards and permitted interoperability tests.
- Inspect the corresponding server implementation or build a clean-room local test server.
- Create golden vectors for each proposed RR type.
- Test ordinary resolvers for whether they preserve/return the necessary records and RDATA.

**Gate:** every proposed RR has a documented request/response layout and passing client/server fixtures. No UI exposure before this gate.

### Phase 2 — Interim response-RDATA and request-frame status (partial)

A first, deliberately isolated AutoSC response codec has now been added:

- `include/autosc_carriers.h`, `src/autosc_carriers.c`, and `tests/test_autosc_carriers.c` describe only response RDATA. They are not linked into the production `slowdns` executable or the OpenWrt package.
- A/AAAA use indexed fixed-width multi-answer fragments with a two-byte big-endian original payload length.
- CERT, SSHFP, TLSA, and OPENPGPKEY carry opaque RDATA bytes in one answer.
- SVCB/HTTPS use priority 1, root target name, private SvcParam key 65280, a two-byte value length, and the payload.
- Deterministic response-RDATA vectors cover the eight types, fragment ordering/duplicates, malformed RDATA, empty input, and format capacity boundaries.
- The upstream DNSTT query frame was verified against the published client source: 8-byte ClientID, E3 + 3-byte padding + one-byte packet length + data for data packets; E8 + 8-byte padding for polls; unpadded lowercase Base32 QNAME labels up to 63 bytes.
- Full DNS request/response packet construction and parsing are now implemented in the separate Phase 3 adapter, with an upstream QNAME golden vector. Query QTYPE changes do not change the encoded QNAME frame.
- Local strict C11 compilation (`-Wall -Wextra -Wpedantic -Werror`) and ASan/UBSan validation both passed for the response codec and DNS adapter.

This is **not the Phase 2 end-to-end acceptance gate**. Resolver compatibility and clean-room server/client interoperability remain unverified. Do not expose these types in the legacy AUTO selector, CLI, LuCI, or production package.

### Phase 3 — AutoSC adapter — implementation in progress

The first complete DNS-message adapter is now present on the research branch:

- `include/autosc_dns.h` and `src/autosc_dns.c` build the standard DNSTT-style QNAME for the eight additional RR types and parse full DNS responses.
- The uplink query frame uses an 8-byte ClientID; data packets use E3 + 3 bytes of padding + one-byte length + data; empty polls use E8 + 8 bytes of padding.
- All eight AutoSC query QTYPEs use the same unpadded lowercase Base32 QNAME encoding; the QTYPE is carried in the DNS Question.
- The response parser validates QR/opcode/RCODE/TC, question count and class, selected QTYPE, tunnel-zone suffix, answer owner/type/class, compressed names, RDLENGTH bounds and OPT records before invoking the RDATA codec.
- The DNS transaction ID is intentionally not used to correlate tunnel packets, matching the upstream DNSTT client behavior.
- `tests/test_autosc_dns.c` checks the exact upstream QNAME golden vector, all eight query QTYPEs, complete DNS response round trips, fragmented A/AAAA answers, resolver ID rewriting, malformed records and invalid DNS envelopes.
- `tests/test_autosc_udp_interop.c` adds a real UDP loopback exchange with an independent local reference server. The server has its own Base32 QNAME/E3/E8 parser, validates ClientID/data or polling bytes, serializes complete DNS responses, and independently emits A/AAAA fragments, opaque CERT/SSHFP/TLSA/OPENPGPKEY RDATA, and SVCB/HTTPS parameters. It does not call the production `autosc_carrier_encode_answers()` or `autosc_carrier_free_records()`; the client-side production DNS/RDATA decoder consumes the independently generated wire response.
- `tests/autosc_reference_server.go` and `tests/test_autosc_go_udp_client.c` add a cross-language integration fixture. A separate Go process parses the C client's UDP DNS queries, verifies the Base32 QNAME and E3/E8 framing, independently serializes every candidate RDATA layout, deliberately rewrites the DNS transaction ID, and responds over a real loopback UDP socket. The C client uses the production DNS/RDATA decoder to validate all eight QTYPEs plus an HTTPS poll. The Go server does not import the C codec or reuse its encoder.
- The AutoSC source and test targets are included in the host `make test` suite only. They remain excluded from `build/slowdns`, the OpenWrt package, legacy registry, CLI and LuCI.

Local validation for the new adapter:
- strict C11 build with `-Wall -Wextra -Wpedantic -Werror`: PASS
- AddressSanitizer + UndefinedBehaviorSanitizer with leak detection: PASS
- UDP loopback data exchange for all eight QTYPEs and an empty HTTPS poll against the independent C fixture server: PASS
- Cross-language C client <-> Go reference server UDP exchange for all eight QTYPEs and an empty HTTPS poll: PASS in GitHub Actions run #214 (C protocol test job). ASan/UBSan job also passed; the separate OpenWrt package job is still in progress.

**Gate still pending:** the loopback fixture is now an independent, project-defined reference server and no longer shares the production response-RDATA encoder. It validates the documented candidate wire format end to end over UDP, but it is not the actual AutoSC server and cannot establish compatibility with an external AutoSC implementation. Interoperability against an authorized AutoSC server (or independently published server vectors), plus resolver-specific filtering/truncation/size measurements, remain necessary before production integration.

### Phase 4 — Adaptive calibration and session selection — experimental core implemented

A host-only calibration engine has been added as an isolated module:

- `include/autosc_calibration.h` and `src/autosc_calibration.c` define bounded probe planning across an explicit QTYPE allowlist, EDNS payload sizes and full QNAME wire-length budgets. The plan is capped at 64 probe points; QTYPEs are restricted to the eight experimental AutoSC types.
- Candidate samples record attempts, successes, timeouts, truncations, malformed replies, response size, decoded bytes, transfer duration, latency samples and retransmissions. Per-candidate samples are capped at 64.
- The scorer reports p50/p95 latency and measured goodput. It applies minimum sample/reliability gates and rejects QNAME values above 255, response sizes above the advertised EDNS size, excessive truncation or malformed responses, and candidates that decode no usable payload.
- Candidate scoring is weighted: reliability 35%, measured goodput 40%, p95 latency 15%, retransmission efficiency 5% and response integrity 5%. Throughput is normalized against the fastest eligible candidate in the same calibration batch; latency alone cannot select a carrier. Several EDNS/QNAME configurations may be measured for one QTYPE, but ranking retains only that QTYPE's best-scoring configuration. The selector preserves the chosen QTYPE + EDNS + QNAME tuple for the entire session.
- The bounded selector consumes ranked/allowed candidates, validates a caller-confirmed matching KCP PUSH and exact conversation ID before locking, and does not rotate while locked. It advances to the next ranked candidate only after an explicit session-failed transition. It does not create multiple sessions.
- The profile cache stores ranked measurements under an exact profile ID + resolver + domain + protocol key. It has a versioned/checksummed format, an explicit expiry, a 16 KiB file-size bound, atomic temporary-file rename and mode 0600. Expired, mismatched or missing profiles are cache misses. Cache results are reduced to one best measured EDNS/QNAME envelope per QTYPE; the checksum is for corruption detection, not authentication.
- `tests/test_autosc_calibration.c` covers probe-plan bounds, allowlist enforcement, throughput-vs-latency scoring, reliability/truncation gates, p50/p95, KCP-conversation lock checks, no timer-based rotation, session-failure re-probing, cache key isolation, expiry, permissions and checksum corruption.

The module and test target are included only in the host `make test` suite. They are explicitly excluded from `build/slowdns` and the OpenWrt package. No production configuration, LuCI control, legacy AUTO behavior or service startup path is changed.

- GitHub Actions run [#215](https://github.com/winpotatoaja/superlite_core/actions/runs/51250738024) passed: complete C protocol suite (including the Phase 4 calibration tests), ASan/UBSan, OpenWrt 25.12.5 x86_64 cross-compile/package inspection, and artifact upload.

**Phase 4 status:** the bounded calibration/scoring/cache core is implemented. Actual live DNS resolver probes, resolver-specific calibration on an authorized AutoSC endpoint, persistence-path policy on OpenWrt, and end-to-end goodput/retransmission measurements remain pending. Limited/bonded sessions remain deferred until single-session AutoSC correctness and accounting are independently validated.

**Live resolver and KCP carrier probe (2026-12-23):**

A bounded probe used the tunnel-zone suffix `ns-sgt.vipreem.my.id` through `1.1.1.1:53/UDP`. It generated the normal DNSTT-shaped QNAME and sent one syntactically valid KCP PUSH segment with a small non-production marker payload per QTYPE, followed by up to two empty E8 polls. Each carrier used a fresh ClientID and KCP conversation ID.

- GitHub Actions run [#51264576278](https://github.com/winpotatoaja/superlite_core/actions/runs/51264576278) passed the test harness build and bounded live probe.
- Legacy DNSTT: TXT, NS, CNAME and MX returned a KCP ACK whose conversation ID matched the test packet. NS required a follow-up poll. SRV produced SERVFAIL during the trial; NULL produced NXDOMAIN.
- Experimental AutoSC candidates: none returned a matching KCP ACK. A, HTTPS, SSHFP and SVCB trials encountered DNS RCODE failures; AAAA, CERT, OPENPGPKEY and TLSA produced responses that either failed the candidate decoder or decoded to bytes that were not valid KCP segments.
- No server-to-client KCP PUSH payload was observed. The four legacy successes prove KCP-level packet acceptance/acknowledgement only; they do not prove a Noise handshake or application tunnel.
- The prior empty E8 poll's `DECODE_OK_EMPTY` outcome is not an AutoSC acceptance result. Empty placeholder RDATA can decode as a zero-length carrier payload without demonstrating that the server transports KCP data.

**Phase 4 live status:** the tested endpoint currently has live KCP acknowledgement evidence for four legacy carriers. There is no live data-path evidence for the eight experimental AutoSC QTYPEs, so keep them experimental and excluded from production, CLI, LuCI and legacy AUTO. Full Noise handshake, bidirectional payload exchange, throughput, retransmission and resolver-size calibration remain unverified.

**Acceptance gate still pending:** repeatable tests must show improved reliability or goodput without increasing corruption, memory growth, or uncontrolled query volume.

### Phase 5 — Expose tested choices

- Update LuCI and web profile dropdowns from the shared supported list.
- Update UCI validation, service scripts, CLI, Go reference, tests, and docs in the same change set.
- Keep unsupported types hidden or reject them clearly at validation time.

**Gate:** profile creation, save/reload, CLI start, service restart, and actual tunnel traffic all use the same selected protocol and QTYPE.

## Test matrix

Every implemented carrier should be tested for:

- empty poll and data frame;
- payload sizes around each calculated MTU boundary;
- multiple RRs and multiple TXT chunks;
- compressed and uncompressed names where allowed;
- MX/SRV fixed-prefix preservation;
- response QTYPE mismatch;
- owner name outside configured zone;
- NXDOMAIN, SERVFAIL, REFUSED, TC/truncation, empty answers;
- malformed RDLENGTH and malformed RDATA;
- duplicate, missing, reordered, and fragmented payload pieces;
- KCP retransmission and matching-session validation;
- IPv4 resolver path, resolver timeout, and resolver-specific record rewriting.

Runtime comparison must use the same server, resolver, domain, network route, KCP settings, test duration, and payload sizes. Report median/p95 latency, goodput, retransmissions, DNS query rate, CPU, and memory. Static APK inspection cannot establish which engine is faster.

## Naming and compatibility policy

Use neutral implementation names. Standard DNS RR names such as A, AAAA, CERT, HTTPS, OPENPGPKEY, SSHFP, SVCB, and TLSA remain protocol identifiers. Private labels from either application must not be copied as UI options until their wire semantics are verified.

Do not remove or reinterpret the existing AUTO/NS/CNAME/NULL/MX/TXT/SRV profile values. Existing users must retain the current legacy DNSTT carrier behavior unless they explicitly select a separately implemented protocol profile.
