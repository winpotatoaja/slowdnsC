# Engine B profile-to-native key flow and AUTO record selection

**Binary:** 1FTunnel v0.7.26 build 152  
**APK SHA-256:** `518d5ff51d47542d7cb7f44f6ba9426aafcddcfb858ebb7954eec5c227214819`  
**Native library:** ARM64 `libdnstt.so`, SHA-256 `d4159e146a04cf8a9f1efa06efdcb41b6194effa30b1c8ecfb0e0db62c6c6527`

This note records static findings from the APK's DEX code and its bundled native Go client. It does not expose or reconstruct private key material and does not claim live Engine B server interoperability.

## 1. SSH SlowDNS URI field mapping

The Android parser `Lp3/w;->p(String)` recognizes the SSH SlowDNS URI query keys:

| URI query key | `SlowDnsConfig` property | Meaning |
|---|---|---|
| `slowdns` | `nameserver` | DNS tunnel nameserver / zone |
| `slowdnskey` | `publicKey` | Engine B server Noise public key, as hexadecimal text |

The parser URL-decodes query values, normalizes the key names, and validates the resulting values. The public-key validator `Lp3/w;->K(String)` uses the full-match pattern `[0-9a-fA-F]{64}`. Therefore the profile key is 64 hexadecimal characters. It is not Base32 or Base64.

**Important distinction:** `slowdns` is the nameserver field, not a DNS record type or QTYPE selector. The record selector is a separate `SlowDnsConfig.recordType` property.

The `SlowDnsConfig` model has four serialized properties: `resolver`, `nameserver`, `publicKey`, and `recordType`. The default constructor sets `resolver = "auto"` and `recordType = AUTO` when those optional values are absent.

## 2. Confirmed profile-to-native public-key path

The DEX method `Lw3/k0;->f(SlowDnsConfig, ...)` validates the configuration and constructs the native process argument list. The disassembly shows the following relevant sequence:

1. Add `-type`, followed by `TunnelConfigKt.uiLabel(recordType)`.
2. Add Engine B mode flag `-e2`.
3. Add `-pubkey`, followed directly by `SlowDnsConfig.getPublicKey()`.
4. Add `SlowDnsConfig.getNameserver()` with a trailing dot for the native domain argument.
5. Supply the local stream endpoint `127.0.0.1:0`.

The bundled native client then parses `-pubkey` as the server key. Its key decoder requires exactly 32 decoded bytes; the corresponding text representation is 64 hexadecimal digits. The `main.xqDial` function checks the 32-byte length and passes those bytes to `noise.NewClient`.

The confirmed chain is:

```text
SSH URI ?slowdnskey=<64 hex>
    -> SlowDnsConfig.publicKey
    -> native argv: -pubkey <64 hex>
    -> native hex decoder: 32 bytes
    -> main.xqDial
    -> Noise NK responder static-key input
```

This confirms that the current C probe's 64-hex CLI key input uses the same text encoding as the official Android-to-native path. The C probe does not need to parse the whole SSH URI merely to consume the public key. It still needs the exact key value from the same profile to reproduce a particular live session; this static trace does not prove that a previously supplied diagnostic key value matched that profile.

## 3. Resolver and nameserver arguments

The Android model defaults `resolver` to `auto`. The runtime path handles this as a device-DNS selection mode before assembling native UDP resolver arguments. This is separate from the nameserver field:

- `resolver`: where the client sends its DNS queries (or the device-DNS auto mode).
- `nameserver`: the DNS zone suffix used as the tunnel domain.
- `publicKey`: the 32-byte Noise responder static key, represented in profile text as 64 hex digits.

The C host probe currently accepts the resolver list, domain suffix, public key, and record selector as separate CLI arguments. This is a valid low-level interface, but it is not an Android profile importer.

## 4. AUTO is the official model default

When a profile omits `recordType`, `SlowDnsConfig` defaults it to `SlowDnsRecordType.AUTO`. The Android `uiLabel` conversion preserves that enum as the literal native argument `-type AUTO`.

Static disassembly of `main.chooseRecordType`, its helper goroutines, `dns.Message.WireFormat`, `dns.DecodeTunnelResponse`, and the caller establishes the complete chooser policy:

1. Candidate QTYPEs are attempted **sequentially**, in this exact order: 16 (TXT), then 10 (NULL). It is not a parallel race and does not probe all fourteen explicit QTYPEs.
2. Each candidate starts with a fresh 17-byte value from `crypto/rand.Read`. The first two bytes form the big-endian DNS transaction ID.
3. The original static reconstruction inferred padded Base32 and a 32-octet label from the encoding path, but this was not backed by an Android packet capture. That inference is superseded for the active server behavior by a direct padded/unpadded DNS A/B result reported on 2026-12-25: the 28-character lowercase Base32 label without `=` receives NOERROR with one answer, while appending four `=` produces NXDOMAIN. The operational AUTO QNAME used by the C client must therefore be 28 Base32 data characters with no padding. The exact APK call-site configuration remains pending byte-for-byte Android capture.
4. The probe QNAME is that randomized label followed directly by the configured nameserver suffix. **There is no normal XQ carrier label `0` in this discovery QNAME.**
5. The query sets RD, one question, candidate QTYPE, QCLASS=IN, and one empty EDNS OPT RR with advertised UDP payload size 1232.
6. A five-second timer is used for each candidate. A response is accepted only when native `dns.DecodeTunnelResponse` can decode it: a non-truncated NOERROR response, one matching question/QTYPE/name, and exactly one answer with matching owner, RR type, and IN class. TXT RDATA is decoded as TXT strings; NULL RDATA is consumed raw.
7. A response with the wrong transaction ID or any response that fails decoding is ignored while the same candidate's original timer continues. A valid decode selects that candidate immediately. If its timer expires, the chooser advances to the next QTYPE. If both candidate windows expire, AUTO selection fails.

The result of discovery is a fixed QTYPE passed into normal XQ tunnel creation. The normal XQ data QNAME is different: it uses the carrier payload plus the literal `0` label and the configured suffix, with its regular 4096-byte EDNS advertisement.

The literal Engine B labels remain separate from DNS RR names: `1FT5` maps to QTYPE 16 and `1FT6` maps to QTYPE 10, while `AUTO` is the discovery mode.

## 5. C implementation status

The host-only C runtime accepts `AUTO` in `sd_xq_tunnel_open()`. Its current implementation builds an unpadded 28-character lowercase Base32 label from 17 random bytes, derives the DNS ID from the first two random bytes, omits the normal `0` carrier label, emits the empty OPT with UDP size 1232, and probes QTYPE 16 then 10 with a five-second deadline per candidate. This wire shape follows the reported active-server A/B result; exact APK byte parity still requires a packet capture.

The selector sends the discovery query over the currently initialized resolver paths and ignores responses with a different transaction ID or a DNS decode failure. A separate exact-question decoder mode validates the complete randomized QNAME; it does not change the suffix-matching mode used by ordinary XQ carrier responses. A successfully decoded AUTO probe is treated as QTYPE discovery only: its RDATA is not parsed as an XQ packet. The selected QTYPE is then used by the existing normal XQ query path.

This is a source-level implementation of the recovered client behavior. It has **not** been rebuilt, run through regression/sanitizer CI, or confirmed against a live Engine B server in this phase. It must not be treated as proof of interoperability. The C implementation applies the recovered 1-based resolver-path planner: the first write fans out while no path is known healthy, then subsequent writes use recently responsive paths with ordered fallback. Any received datagram updates path health even when DNS decoding rejects it. Full native per-path error classification/cooldown behavior remains a separate parity item.

Do not replace this chooser with a fixed TXT choice, a full QTYPE sweep, or a generic fallback policy.

## 6. Operational AUTO encoding correction — 2026-12-25

A live-server differential result reported by Grok compared the same 17-byte Base32 input in two QNAME forms against the delegated Engine B DNS service:

- 28 lowercase Base32 characters without padding: NOERROR with exactly one TXT answer whose RDATA is `00`; the corresponding NULL query returns NOERROR with one zero-length RDATA.
- The same 28 data characters followed by four `=`: NXDOMAIN.
- A 32-character Base32 form without `=` also reportedly receives NOERROR.

This directly contradicts the earlier padded-AUTO assumption and explains the C probe's matching-ID NXDOMAIN responses. The C code has now been changed to 28 unpadded characters. The report is a server-side A/B observation, not yet an Android app PCAP; the exact APK implementation path remains an evidence gap.

The C exact-question decoder accepts a valid TXT character-string RDATA of one zero-length string (`00`) and yields a zero-byte decoded payload. AUTO selection treats successful DNS decoding as discovery only and intentionally does not parse that payload as an XQ packet. An empty decoded payload is therefore a valid AUTO discovery result, not a failed XQ response.

## 6. Evidence boundary

- DEX evidence confirms the URI field mapping and the Android-to-native `-pubkey` argument path.
- Native Go disassembly confirms the 64-hex to 32-byte key representation and the Noise NK handoff.
- Native disassembly confirms the two AUTO candidates and 17-byte randomized probe material.
- The previous live XQ captures still contain no authenticated Noise NK message 2. They do not confirm the actual responder public key or successful server interoperability.
- No production DNSTT/KCP code, OpenWrt package, or release workflow is changed by these static findings.
