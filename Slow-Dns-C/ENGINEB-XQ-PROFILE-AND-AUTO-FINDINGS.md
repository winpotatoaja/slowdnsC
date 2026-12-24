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

The native `main.chooseRecordType` has a dedicated `AUTO` branch. Static disassembly establishes these facts:

- It creates exactly two candidate QTYPE values, in this order: **16 (TXT), then 10 (NULL)**.
- For each candidate it generates **17 cryptographically random bytes** and encodes the challenge material with Base32 before constructing the candidate probe.
- The branch uses channel-based asynchronous coordination around candidate probing.
- The recovered disassembly does not yet justify assuming strict serial fallback, nor does it establish which candidate always wins when both produce acceptable responses. Completion and selection behavior must not be replaced by an assumed TXT-first/NULL-second fallback.

The literal Engine B labels remain separate from DNS RR names. `1FT5` maps to QTYPE 16 and `1FT6` maps to QTYPE 10, while `AUTO` is a mode that probes both candidates.

## 5. Current C compatibility gap

The C parser already recognizes `AUTO` and exposes the native candidate list `[16, 10]` through `sd_xq_record_type_auto_candidates()`. However, `sd_xq_tunnel_open()` currently rejects `selection.is_auto` and only opens a tunnel after it receives one fixed QTYPE label.

That means the current XQ runtime can be directed to one of the fourteen explicit Engine B selectors, but it cannot yet follow the official Android profile default when `recordType` is omitted and becomes `AUTO`.

Do not fix this by blindly selecting TXT, by probing all fourteen QTYPEs, or by implementing a serial fallback. The implementation needs to recover and reproduce the native two-candidate AUTO request, response validation, channel coordination, winner selection, and transition into the fixed-QTYPE XQ tunnel.

## 6. Evidence boundary

- DEX evidence confirms the URI field mapping and the Android-to-native `-pubkey` argument path.
- Native Go disassembly confirms the 64-hex to 32-byte key representation and the Noise NK handoff.
- Native disassembly confirms the two AUTO candidates and 17-byte randomized probe material.
- The previous live XQ captures still contain no authenticated Noise NK message 2. They do not confirm the actual responder public key or successful server interoperability.
- No production DNSTT/KCP code, OpenWrt package, or release workflow is changed by these static findings.
