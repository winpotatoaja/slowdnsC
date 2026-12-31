# Engine A short-TXT and extended-ST protocol evidence

Status: **research only — no private ST wire format is implemented or enabled.**

This document separates evidence extracted from the supplied Engine A package from the public, conventional DNSTT protocol. It is deliberately not a speculative protocol specification.

## 1. Evidence sources preserved in this repository

The persistent inspection archive is:

- `research-artifacts/apk-inspection/engine-a/dex-inspection.txt`
- `research-artifacts/apk-inspection/engine-a/native-symbol-evidence.txt`
- `research-artifacts/apk-inspection/engine-a/go-build-info.txt`
- `research-artifacts/apk-inspection/engine-a/extracted-file-inventory.txt`
- `research-artifacts/apk-inspection/engine-a/oss-notices-manifest.txt`

The archive README states that the original APKM, DEX binaries, native shared libraries and other binary payloads were not committed; it preserves derived text metadata only. Consequently, the files above do not permit instruction-level reconstruction of the Go native functions.

## 2. Directly observed Engine A facts

### DEX and native entry-point evidence

The DEX metadata for `base/classes4.dex` contains strings/types for:

- `dev/epro/slowdns/DNSPacketConn`
- `dev/epro/slowdns/HTTPPacketConn`
- `dev/epro/slowdns/TLSPacketConn`
- `isCalibrationPending`
- `startCalibratedLimitedSessionsWithSocketProtector`
- `startCalibratedSessionsWithSocketProtector`

The same DEX metadata lists native bridge methods on `dev/epro/slowdns/Slowdns` including:

- `startAutomaticWithSocketProtector`
- `startBondedSessionsWithSocketProtector`
- `startCalibratedLimitedSessionsWithSocketProtector`
- `startCalibratedSessionsWithSocketProtector`
- `startConfiguredSessionsWithSocketProtector`
- `startLimitedSessionsWithSocketProtector`
- `startResolverSelectedSessionsWithSocketProtector`

These are method names and signatures present in DEX metadata. They show that corresponding bridge entry points are compiled into this package; they do **not** prove the exact runtime behavior, acceptance criteria, or server compatibility of each entry point.

### Native symbols and diagnostic strings

The extracted native symbol/string report contains these names:

- `calibrateLimits`
- `calibrateShortRecordPair`
- `calibrationEDNSCandidates`
- `calibrationQuality.goodput`
- `calibrationQuality.improves`
- `calibrationQuality.stable`
- `calibrationResponseTier`
- `improveEDNS`
- `improveQName`
- `shortTXTCalibrationProof`
- `startAuthenticatedShortTXTPolling`
- `writeExtendedSTQuery`
- `writeSTWire`
- `observeSTQueryReply`
- `unverifiedExtendedSTError`

The report also contains the Go package path `www.bamsoftware.com/git/dnstt.git/slowdns` and types/symbols for `DNSPacketConn`, `HTTPPacketConn`, `TLSPacketConn`, `automaticSession`, and `sessionPool`.

This is evidence that names associated with calibration, short-TXT handling and ST query handling exist in the compiled native binary. A printable symbol does not reveal its function body, parameter values, call order, byte layout, RR numeric type, or whether a code path was reached in a successful session.

### Go build metadata

The preserved build report for the relevant arm64 native library records Go 1.26.8. It records the dnstt module path as a local development replacement (`www.bamsoftware.com/git/dnstt.git (devel)`), not as a public tagged release. The report also records dependency versions including `github.com/flynn/noise`, `github.com/xtaci/kcp-go/v5`, `github.com/xtaci/smux`, and `github.com/miekg/dns`.

This supports the conclusion that the native implementation is based on a dnstt-style stack with additional local changes. It does not identify which changes implement short-TXT or ST.

## 3. Conventional DNSTT baseline — known separately from Engine A extensions

The public DNSTT protocol description documents a conventional carrier with these properties:

- DNS queries carry bytes in the encoded QNAME and include a 64-bit Client ID.
- The conventional query encoding uses a length/padding prefix, the Client ID, lowercase unpadded Base32, labels no longer than 63 octets, and a tunnel-zone suffix.
- The conventional query uses QTYPE TXT, QCLASS IN and an EDNS(0) OPT record.
- The conventional response uses TXT RDATA. Downstream packets are length-prefixed; the TXT encoding splits data into character-strings of at most 255 octets.
- The conventional stack uses KCP, Noise NK and smux above the DNS message transport.

Sources:
- David Fifield, [dnstt protocol description](https://www.bamsoftware.com/software/dnstt/protocol.html), last updated 2020-05-04.
- [RFC 1035](https://www.rfc-editor.org/rfc/rfc1035), particularly the DNS name encoding and RR-format constraints (labels up to 63 octets; full names up to 255 octets).

The public protocol description is a reference for the conventional DNSTT baseline only. Engine A's Go build metadata says its dnstt module was locally replaced with a development version. Therefore, the public description must not be used as proof that Engine A's short-TXT or extended-ST extension uses the same fields or framing.

## 4. What is not established

The current artifacts do not establish any of the following:

| Unknown | What the current evidence does not tell us |
|---|---|
| Meaning of “ST” | Whether ST denotes a DNS RR type, an application record mode, a query encoding, a response encoding, or a paired request/response profile. |
| Numeric RR/QTYPE | No verified DNS TYPE code or mapping for ST is present in the preserved evidence. |
| `writeSTWire` | No argument/body bytes, field order, length prefix, endianness, padding, authentication tag or return conditions. |
| `writeExtendedSTQuery` | No query envelope, QTYPE, owner-name rule, OPT behavior, EDNS size, or difference from the conventional TXT query. |
| `observeSTQueryReply` | No exact response validation, transaction correlation, tier classification, or acceptance rule. |
| `shortTXTCalibrationProof` | No proof format, challenge/response sequence, cryptographic input, or definition of “proof”. |
| `startAuthenticatedShortTXTPolling` | No polling payload, authentication field, interval, retry policy, or rule for when this mode begins. |
| `calibrateShortRecordPair` | No definition of the “pair”, candidate space, or how its result is applied to a session. |
| `unverifiedExtendedSTError` | The error symbol exists; the cause, state transition and recovery behavior are unknown. |
| Interoperability | No preserved independent ST server vector or packet capture proves that a third-party client can exchange ST traffic with the Engine A server. |

The strings `ST`, `FT`, `RX`, `VX`, `TU`, `HC`, `BX`, and `LC` must not be converted into standard DNS QTYPE values by guesswork.

## 5. Current implementation boundary

The production C path retains the six tested conventional carriers: TXT, NS, CNAME, SRV, MX and NULL. EA-2 calibration and EA-3 cache-backed selection operate only over those six.

The following are intentionally out of scope until their wire contract is verified:

- an ST QTYPE or private record-type registry entry;
- short-TXT calibration/proof generation;
- extended-ST query construction;
- authenticated short-TXT polling;
- a fallback or negotiation state machine for unverified ST;
- CLI, LuCI, UCI or OpenWrt exposure for these modes.

No code path should report ST as supported based solely on the symbol names above.

## 6. Evidence needed before implementation

A defensible ST specification needs evidence from at least one of these sources:

1. A legitimately obtained native library/DEX binary from the exact Engine A build, so the relevant function bodies and call sites can be inspected rather than inferred from strings.
2. A packet capture from a controlled Engine A client/server exchange that includes the DNS question, complete response RDATA and relevant polling/handshake exchanges, with the test profile and server version known.
3. Public server-side source code or independently published golden request/response vectors that define the exact ST contract.
4. A clean-room reference server written from that specification, plus independent golden vectors and malformed-input tests.

For each discovered wire field, the record should include byte offset, width, endianness, allowed values, length bounds, authentication coverage, fragmentation/reassembly behavior and error handling. Query construction and response decoding should be independently tested.

## 7. Next research tasks

- Recover the original Engine A native library and relevant DEX bodies from the exact inspected package; the current repository contains only derived metadata.
- Trace call sites around `writeExtendedSTQuery`, `writeSTWire`, `observeSTQueryReply`, `shortTXTCalibrationProof` and `startAuthenticatedShortTXTPolling`.
- Identify whether short-TXT calibration and extended-ST are independent or sequential capabilities; do not assume they are the same mode.
- Compare the observed conventional DNS baseline with Engine A's actual query and response bytes before defining any extension.
- Write a versioned protocol note and golden vectors before adding production C code.

**EA-4 gate:** no ST encoder/decoder or UI option is accepted until the exact request/response format and an independent interoperability fixture are documented and tested.
