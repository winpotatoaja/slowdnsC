# AutoSC extended RR response-carrier format

## Scope

This document covers only the response-side DNS RDATA layout for eight Engine B record choices. It does **not** specify query-side QNAME encoding, the session frame, DNS packet construction, or end-to-end AutoSC compatibility.

The implementation is intentionally isolated in:
- `include/autosc_carriers.h`
- `src/autosc_carriers.c`
- `tests/test_autosc_carriers.c`

It is not part of the production `slowdns` binary, OpenWrt package, legacy carrier registry, legacy AUTO order, CLI, or LuCI.

## Evidence

The inspected `Engine-B.apk` and `1FTunnel-v0.7.26-build152.apk` are byte-identical (SHA-256 `518d5ff51d47542d7cb7f44f6ba9426aafcddcfb858ebb7954eec5c227214819`). The arm64 `libdnstt.so` reports Go 1.27.3 and module `www.bamsoftware.com/git/dnstt.git/dnstt-client`, revision `4fb2bfdd89836f31a70e4fa2c85c1afa905ace19`, modified build. Its Go pclntab includes `dns.DecodeTunnelResponse`; native disassembly shows dispatch for A, AAAA, CERT, SSHFP, TLSA, OPENPGPKEY and a separate SVCB/HTTPS path. The binary also contains `dns.decodeSVCBPayload`. The DEX enum exposes the same eight additional RR choices: A, AAAA, CERT, HTTPS, OPENPGPKEY, SSHFP, SVCB and TLSA.

Server-side format details were cross-checked against the pinned research/reconstruction reference:
- [REPORT.md](https://github.com/BeatricKiersten/slow/blob/b1d0604eddaaf8c112af214d0c836a8f79e19414/REPORT.md)
- [tools/patch_dnstt.py](https://github.com/BeatricKiersten/slow/blob/b1d0604eddaaf8c112af214d0c836a8f79e19414/tools/patch_dnstt.py)

The reference contains a patch sequence for a DNSTT server fork and embeds the reconstructed `dns/sc_records.go` implementation. It is treated as research evidence only; no source code from it was copied into this repository. The inspected reference repository had no root license file.

## Response RDATA formats

All answer records use the requested RR type and class IN. Before calling this codec, the DNS-message layer must validate the DNS header, response code, transaction ID, question, owner names and zone, answer count policy, and TC/truncation bit.

### A (1) and AAAA (28)

These are multi-answer carriers. Each RDATA is fixed-width and begins with a one-byte fragment index:
- A: 4-byte RDATA = index + 3 data bytes.
- AAAA: 16-byte RDATA = index + 15 data bytes.

The byte stream is a two-byte big-endian payload length followed by the payload. It is split into fixed-width chunks; the final RDATA is zero-padded. Indices start at zero and must form a contiguous sequence. The decoder accepts out-of-order records and identical duplicate fragments, but rejects conflicting duplicates, missing indexes, incorrect RDLENGTH, class/type mismatch, and inconsistent payload length.

The 256-record format limit gives payload ceilings of 766 bytes for A and 3,838 bytes for AAAA. These are format limits, not practical UDP response MTUs; EDNS and resolver truncation limits are separate.

### CERT (37), SSHFP (44), TLSA (52), OPENPGPKEY (61)

Each is one answer RR. RDATA is the tunnel payload copied unchanged, with no carrier prefix, text conversion, or fragment index. The wire RDLENGTH ceiling is 65,535 bytes; usable transport size will be much lower.

### SVCB (64) and HTTPS (65)

Each is one answer RR with this RDATA layout:

| Offset | Length | Field |
|---:|---:|---|
| 0 | 2 | SvcPriority = 1 (big-endian) |
| 2 | 1 | TargetName = root (`00`) |
| 3 | 2 | SvcParamKey = 65280 (`FF00`, private-use key) |
| 5 | 2 | SvcParamValue length (big-endian) |
| 7 | variable | Payload bytes |

The decoder requires exactly this parameter and validates the priority, root target, key and exact value length. Maximum payload from the RDATA length field is 65,528 bytes, before DNS message and resolver constraints.

This private-use SvcParam layout is specific to this tunnel carrier; it is not general SVCB/HTTPS service metadata.

## Implementation and tests

The experimental C codec supports exactly these eight types and deliberately does not include the six legacy values. The normal host test target compiles and runs it, but the production executable and OpenWrt package do not link it.

The deterministic test fixture uses payload `DNSTT` and asserts literal A fragments, AAAA RDATA, opaque RDATA, and SVCB/HTTPS header bytes. It also checks fragment reordering, exact duplicates, conflicting duplicates, missing fragments, wrong RDLENGTH/class, invalid SVCB fields, empty payloads, and the 256-fragment limits.

Local validation:
- strict C11 build with `-Wall -Wextra -Wpedantic -Werror`: PASS
- AddressSanitizer + UndefinedBehaviorSanitizer with leak detection: PASS

These are spec-derived vectors, not packet captures from a live AutoSC server.

## Still unverified

1. Query-side QNAME and session framing, including whether any part of the legacy E3/E8 frame is reused. No such reuse is assumed.
2. Request-side negotiation and full DNS packet encode/decode.
3. A clean-room local server/client round-trip using complete DNS messages.
4. Resolver handling, filtering, record rewriting, response size and truncation for each RR.
5. KCP/Noise end-to-end interoperability with a server the user owns or is authorized to test.

The proprietary application-lock/host-authentication mechanism is outside this carrier-format task and is not bypassed.

## Status

The response-RDATA format is documented and implemented as an isolated experiment. **Phase 2 is not complete** until query-side framing, whole-message fixtures, local server/client interoperability, and resolver compatibility have been demonstrated. No new RR is enabled in the production legacy DNSTT path.
