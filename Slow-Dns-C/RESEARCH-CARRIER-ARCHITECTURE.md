# SlowDNS Carrier Architecture Investigation

## Scope

This note records a clean-room inspection of two user-supplied Android packages. The packages are referred to only as **Engine A** and **Engine B**. No application branding, proprietary source code, or embedded binary payload is copied into this repository.

The goal is interoperability research for `Slow-Dns-C`: identify carrier families, observable selection strategies, and optimization opportunities. APK strings and symbols are treated as evidence of code paths, not proof that every advertised mode works against every server.

## Findings

### Engine A: adaptive session and calibration design

Observed in the package:

- A Go native library built with Go 1.26.8.
- A SlowDNS-facing Java/Kotlin bridge and a native DNS packet connection.
- Exported native entry points for automatic startup, configured startup, resolver-selected startup, calibrated startup, limited-session startup, and bonded-session startup.
- Symbols and diagnostic strings for short-TXT calibration, extended-ST query handling, response-tier evidence, EDNS/QNAME limit search, calibration caching, and automatic-session management.
- Go dependencies include DNS, KCP, SMUX, Noise, and Reed-Solomon components.

Interpretation:

- The implementation is not limited to a static QTYPE dropdown. It contains a calibration and session-orchestration layer.
- The binary exposes evidence of adaptive EDNS and QNAME limit selection, as well as multiple session strategies.
- The exact private mapping for every short-record mode is not fully recoverable from the inspected public symbols and strings alone. Do not assume that labels such as `ST`, `FT`, `RX`, `VX`, `TU`, `HC`, `BX`, and `LC` map one-to-one to standard DNS RR numbers.

### Engine B: broad DNS RR carrier set

Observed in the package:

- A native Go client binary built with Go 1.27.3 from a DNSTT client module.
- A serialized record-type enum with these entries:

  `AUTO, A, AAAA, CERT, CNAME, HTTPS, MX, NS, NULL, OPENPGPKEY, SRV, SSHFP, SVCB, TLSA, TXT`

- Native symbols referencing a record-selection function and a shared DNS record-extension module.
- Application log patterns indicate automatic selection and fallback attempts between record types.
- Resolver configuration accepts an automatic/device resolver path and configurable resolver endpoints; strings also indicate DNS-over-TLS and DNS-over-HTTPS resolver schemes.

Interpretation:

- This engine exposes a wider set of standard DNS RR names in its client configuration.
- The enum confirms the selectable values in the APK, while the native symbols confirm that record selection and extended DNS-record code are present. Exact per-record interoperability still requires test vectors and a compatible server.
- The presence of an enum alone does not prove all carriers are accepted by every recursive resolver or every server implementation.

## Comparison

| Capability | Engine A | Engine B |
| --- | --- | --- |
| Standard DNS RR breadth | Several DNS RR implementations are present in the native library; exact selected set needs further tracing | 14 non-AUTO RR choices are explicitly enumerated |
| Automatic selection | Automatic startup and automatic-session symbols | AUTO enum and selection/fallback log paths |
| Resolver adaptation | Resolver-selected startup and calibration symbols | Device/automatic resolver and custom resolver schemes |
| EDNS/QNAME calibration | Explicit calibration, response-tier, and limit-search symbols | Not established to the same depth from the inspected APK |
| Multi-session strategy | Configured, limited, calibrated, resolver-selected, and bonded session entry points | Not established to the same depth from the inspected APK |
| Performance conclusion | Stronger observable adaptive/session orchestration | Broader explicitly exposed standard RR choice |
| Runtime speed conclusion | Not benchmarked | Not benchmarked |

Neither engine can be called categorically faster from static APK inspection. A fair comparison needs the same server, resolver, domain, network path, MTU limits, and test duration.

## Recommended neutral architecture for Slow-Dns-C

1. **Carrier registry** — separate carrier identifiers from DNS RR wire numbers.
2. **Carrier encoders/decoders** — one tested encoder and decoder per carrier.
3. **AUTO selector** — choose only carriers supported by both client and server; record success/failure evidence.
4. **Resolver probe layer** — test UDP DNS first and allow explicitly configured resolver transports where supported.
5. **Calibration layer** — measure response reliability and goodput while searching safe EDNS and QNAME limits.
6. **Session coordinator** — add bounded parallel or bonded sessions only after single-session correctness is established.
7. **Compatibility profile** — preserve the current TXT/NULL/NS/CNAME/MX/SRV behavior and add new formats behind explicit capability checks.

## Important compatibility constraints

- The existing C implementation supports `AUTO`, `NS`, `CNAME`, `NULL`, `MX`, `TXT`, and `SRV`. Its current encoder/decoder must not be changed until golden tests preserve these formats.
- Standard RR labels such as `A`, `AAAA`, `CERT`, `HTTPS`, `SVCB`, `TLSA`, and `OPENPGPKEY` are DNS record names, not application brands.
- Short-record mode labels are application-level names. They must not be exposed as functional choices until their wire encoding, response decoding, and server requirements are verified.
- Do not bypass application-specific authentication or server-side access controls. Interoperability work should use documented/open wire formats and servers that permit third-party clients.
- Do not copy code, keys, certificates, or proprietary assets from either APK.

## Next validation work

- Recover exact DEX enum order and any numeric identifiers, where available.
- Trace client-side record selection and response parsing far enough to identify wire layouts without copying implementation code.
- Build independent golden DNS query/response vectors for every selected RR type.
- Test compression pointers, multi-answer ordering, duplicate and missing fragments, malformed RDATA, EDNS truncation, and QNAME limits.
- Add a local test server and run integration tests before enabling new modes in the LuCI/profile interface.
- Benchmark latency, sustained goodput, retransmissions, CPU, and memory across multiple resolver paths.

## Naming policy

Use neutral internal module and symbol names such as `carrier_registry`, `carrier_a`, `carrier_b`, `resolver_probe`, `dns_calibration`, and `session_coordinator`. Standard DNS RR names may remain as protocol identifiers. Do not use application brand names in source identifiers, UI labels, build artifacts, or documentation titles.
