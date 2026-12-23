# AutoSC Phase 4 calibration core

## Scope and status

This is a host-only, protocol-isolated calibration engine for the experimental AutoSC carrier adapter. It does not modify the legacy DNSTT AUTO selector, production \`slowdns\`, OpenWrt packaging, CLI, LuCI or service startup.

Implemented files:

- \`include/autosc_calibration.h\`
- \`src/autosc_calibration.c\`
- \`tests/test_autosc_calibration.c\`

The module plans bounded probe parameter combinations, aggregates externally supplied measurements, scores candidate carrier configurations, controls a single-session lock/re-probe state machine, and saves per-profile capability results. **It does not yet send DNS probes to a live resolver itself.** A caller must execute the generated probe specifications through an authorized server/resolver path and provide validated results.

## Probe plan

A probe point is a tuple:

\`(profile, resolver, domain, protocol, QTYPE, EDNS UDP size, QNAME wire length)\`

- QTYPE must be one of the eight separately implemented experimental AutoSC values: A, AAAA, CERT, SSHFP, TLSA, OPENPGPKEY, SVCB or HTTPS.
- EDNS is bounded to 512–4096 bytes by this host-only planner.
- QNAME wire length is bounded to 1–255 bytes, including label-length octets and the root terminator.
- The generated Cartesian probe matrix is capped at 64 points. Duplicate QTYPEs, duplicate/non-increasing EDNS sizes, and duplicate/non-increasing QNAME sizes are rejected.
- The caller can execute repeat samples for a point, but the aggregator accepts at most 64 observations per candidate.

The plan is deterministic. It does not assume that the largest EDNS size or QNAME is best, and the probe planner does not silently expand beyond its caller-supplied cap.

## Measurement contract

Each candidate observation is recorded as one of:

- success: must include nonzero DNS response size, decoded payload bytes, transfer duration, latency and packet accounting;
- timeout;
- truncated;
- malformed or rejected response.

The aggregated record tracks attempt counts, successful decodes, timeout/truncation/malformed counts, maximum response size, decoded bytes, elapsed transfer time, latency samples, retransmissions, packets sent and measurement time.

A candidate is not eligible unless all of the following hold:

- at least 3 attempts and at least 3 successful decodes;
- success ratio at least 800‰ (80%);
- truncation ratio at most 250‰ (25%);
- malformed ratio at most 50‰ (5%);
- QNAME is no longer than 255 bytes;
- EDNS is within the planner's 512–4096-byte range;
- maximum observed response size does not exceed the advertised EDNS size;
- decoded payload bytes, elapsed transfer time and packet accounting are nonzero.

These are conservative default gates, not claims about any resolver's capabilities. The policy structure can be adjusted by a host-side caller while preserving the 10,000-point weight sum.

## Ranking formula

The scorer computes:

- reliability = successful attempts / total attempts;
- goodput = total decoded payload bytes × 1000 / successful transfer milliseconds;
- p50 and p95 latency using nearest-rank percentiles over successful observations;
- retransmission efficiency = (sent packets − retransmissions) / sent packets;
- response integrity = (attempts − malformed responses) / attempts.

The default score is a 0–10,000 basis-point weighted sum:

| Component | Weight |
|---|---:|
| Reliability | 35% |
| Measured goodput | 40% |
| p95 latency | 15% |
| Retransmission efficiency | 5% |
| Response integrity | 5% |

Goodput is normalized against the fastest eligible configuration in the same calibration batch. Latency is normalized against a default 250 ms p95 target. The scorer never makes a carrier win based on latency alone.

When several EDNS/QNAME envelopes exist for one QTYPE, the output retains that QTYPE's highest-scoring configuration. This gives the selector one recommended envelope per QTYPE while keeping the measurement inputs separate.

## Single-session selection and lock

The selector consumes the ranked QTYPE configurations and deduplicates QTYPEs while retaining their selected EDNS/QNAME envelope.

It moves through these states:

1. **Probing:** return the next ranked QTYPE + EDNS + QNAME tuple, once.
2. **Locked:** lock only after the caller confirms a valid DNS response, payload framing, matching KCP PUSH and exact expected KCP conversation ID.
3. **Session failed:** only an explicit session-failed notification releases the current lock and permits the next ranked candidate.
4. **Exhausted:** no further candidate is returned after the bounded list is consumed.

A timer cannot rotate a live session. A different QTYPE cannot replace an active lock. The caller is responsible for validating the packet before passing the \`packet_validated\` flag; the calibration module does not parse or authenticate KCP datagrams itself.

No limited-session or bonded-session support is implemented. That work remains deferred until a real single-session AutoSC server exchange and traffic accounting have been validated.

## Per-profile capability cache

Each cache file is bound to the exact tuple:

- profile ID;
- resolver address/port;
- tunnel domain;
- protocol ID.

The version-1 text format stores up to eight ranked QTYPE configurations, including the chosen EDNS/QNAME envelope, score, p50/p95 latency, goodput, sample counts, response size and measurement time.

Safety properties:

- explicit caller-supplied creation time and TTL;
- missing, expired, future-dated or key-mismatched records return a cache miss;
- input file bounded to 16 KiB and at most eight results;
- strict field/range validation;
- FNV-1a 64-bit checksum for accidental corruption detection (not cryptographic authentication);
- atomic temporary-file write + rename;
- resulting file mode 0600;
- cache loads validate into a bounded scratch array and publish results only after the entire file is accepted, so failed loads cannot partially mutate the caller's result array.

The caller controls the cache path and expiry duration. No persistent path is wired into OpenWrt service startup in this phase.

## Validation and remaining work

The host test target covers probe-matrix bounds, invalid QTYPE/EDNS/QNAME combinations, allowlist enforcement, reliability/truncation/malformed/response-size gates, throughput-vs-latency ranking, p50/p95 calculations, selector lock and session-failure behavior, per-profile cache isolation, expiry, file permissions and checksum corruption. It also verifies that rejected observations leave all counters and totals unchanged, retransmissions never exceed sent-packet accounting (including failed probes), extreme latency values cannot overflow the ranking score, inconsistent aggregate counters are rejected before latency-array access (including 32-bit counter-sum overflow and oversized latency counts), cache files containing embedded NUL bytes are rejected rather than parsed as a valid prefix, and failed cache loads leave the caller's result array unchanged.

GitHub Actions run [#215](https://github.com/winpotatoaja/superlite_core/actions/runs/51250738024) passed the full C protocol suite and ASan/UBSan. The same run also cross-compiled and inspected the OpenWrt 25.12.5 x86_64 SlowDNS package and uploaded the `slowdns-openwrt-25.12.5-x86_64` artifact.

Still pending:

1. Execute the plan as real DNS queries through an authorized AutoSC server and the resolver under test.
2. Measure resolver-specific EDNS behavior, maximum usable QNAME length, record filtering/rewriting, truncation and timeout rates.
3. Repeat traffic tests with identical route, server, domain, KCP settings and payload sizes; compare goodput, p95 latency, retransmissions, DNS query rate, CPU and memory.
4. Verify single-session accounting and session recovery before considering limited or bonded sessions.
5. Integrate the module into a service only after Phase 3 external interoperability and the Phase 4 acceptance gate pass.

The code is a testable calibration core, not a production AUTO selector and not evidence that any public resolver supports these experimental QTYPEs.

