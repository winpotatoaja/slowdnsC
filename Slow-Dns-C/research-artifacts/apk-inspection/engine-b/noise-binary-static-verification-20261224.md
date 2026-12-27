# Engine B Noise configuration — binary verification

**APK:** 1FTunnel v0.7.26 build 152  
**APK SHA-256:** `518d5ff51d47542d7cb7f44f6ba9426aafcddcfb858ebb7954eec5c227214819`  
**ARM64 `libdnstt.so` SHA-256:** `d4159e146a04cf8a9f1efa06efdcb41b6194effa30b1c8ecfb0e0db62c6c6527`  
**Disassembly run:** [GitHub Actions #51632454486](https://github.com/winpotatoaja/slowdnsC/actions/runs/51632454486)  
**Artifact:** [engineb-xq-static-disassembly](https://github.com/winpotatoaja/slowdnsC/actions/runs/51632454486/artifacts/17787362065)

This note records a focused review of the generated ARM64 disassembly and the matching Go PC-to-source-line map. The APK checksum matched the expected inspected build. No reconstructed private key, key-reconstruction material, or private-key bytes are included.

## 1. Prologue is confirmed in the binary

The exact 16-byte literal is present at virtual address `0x00ee950`:

```text
dnstt 2020-04-13
```

In the `noise.NewClient` code range (`0x6e8650–0x6e8ac0`), the instructions at approximately `0x6e87b0–0x6e87d4` allocate a 16-byte buffer, load the 16-byte value from `0x00ee950`, and copy it into that buffer. The PC-to-source-line map associates this initialization with the `newConfig` prologue assignment in `noise/noise.go`.

Therefore, for this exact APK build, the probe's prologue `dnstt 2020-04-13` is correct. A different/custom Noise prologue is not a supported explanation for the NK/IK failures observed against the two tested endpoints, unless the server is configured with a different prologue from this client binary.

## 2. Noise pattern selection is conditional

The binary's `noise.NewClient` calls `noise.scClientStaticKeypair` (function range `0x6e8e50–0x6e9000`; call site near `0x6e8888`).

The result is tested near `0x6e88b8`:

- When the availability bit is false, control skips the alternate static-key configuration and continues with the default config.
- When true, the function copies an alternate config and the returned local static keypair into the handshake configuration before creating the Noise handshake state.

The default `newConfig` configuration is HandshakeNK. **Superseded correction (2026-12-28):** the earlier interpretation that this alternate branch was IK-capable was incorrect. The focused source-line/disassembly review recorded in [ENGINEB-XQ-NOISE-APPLOCK-FINDINGS.md](../../../../ENGINEB-XQ-NOISE-APPLOCK-FINDINGS.md), cross-checked against the companion implementation, establishes that the client static-key branch selects **Noise_KK**, not IK, when the app-lock client keypair is available. The ordinary fallback remains NK. This is a runtime gate, not a QTYPE selection. Do not use the previous IK label from this section.

The bundled build metadata identifies `github.com/flynn/noise v1.0.0`. The source-line mapping places the default cipher-suite and pattern/prologue initialization in `noise.NewClient`'s `newConfig` setup. The checked source config defines DH25519, ChaChaPoly, BLAKE2s, and default HandshakeNK.

## 3. Static-keypair storage gate includes an explicit /mnt/expand prefix

Function ranges recovered from the PC-to-source-line map:

- `noise.scClientStaticKeypair`: `0x6e8e50–0x6e9000`
- `noise.scOwnApkPath`: `0x6e93e0–0x6e9440`
- `noise.scOwnApkPathFromExe`: `0x6e9440–0x6e9aa0`
- `noise.scOwnsSandbox`: `0x6ea680–0x6ea8e0`

Within `scOwnsSandbox`:

1. A system UID check rejects values below `10000` (compare near `0x6ea6b8–0x6ea6c0`).
2. The APK-path helper is called near `0x6ea6c8`.
3. The path length must exceed 12 bytes.
4. The first 12 bytes are compared to the literal prefix `/mnt/expand/` (checks near `0x6ea6d4–0x6ea700`).
5. Further path-structure/ownership validation follows; this prefix and UID check alone do not prove that the complete static-keypair gate succeeds.

The APK-path helper also verifies that the executable-derived path corresponds to `libdnstt.so` before deriving the owning APK path.

Consequences:

- An ordinary `/data/app/` installation does not satisfy the explicit `/mnt/expand/` prefix check and therefore does not take the static-keypair path; NK remains the default.
- An installation under `/mnt/expand/` is only a candidate for IK. Path structure, ownership, accepted signer, and successful 32-byte key reconstruction must all pass.
- This static inspection cannot establish the actual installation path or runtime-selected pattern on a particular Android device.

## 4. Updated interpretation of the live probes and DEX profile trace

Run #7 showed that both the NK 48-byte first flight and a separately constructed random-static-key IK 96-byte first flight were delivered by XQ in fragments, then followed by a terminal REJECT after the final fragment.

The DEX code from the same APK now resolves the key-provenance uncertainty:

- SSH SlowDNS URI key `slowdnskey` is read into `SlowDnsConfig.publicKey`.
- `Lw3/k0;->f(SlowDnsConfig, ...)` validates the config and appends the exact `getPublicKey()` value after native argument `-pubkey`.
- The nameserver URI key `slowdns` maps to `SlowDnsConfig.nameserver`; it is not a record-type or QTYPE value.
- The model's `recordType` field is separate and defaults to `SlowDnsRecordType.AUTO`.

Thus the public-key source-to-native-argument chain is confirmed. What remains unknown is whether the key value passed to the earlier diagnostic probe was copied from the exact same profile. The live captures still contain no authenticated Noise NK message 2, so the deployed server key has not yet been cryptographically confirmed. A client-side key mapping is not proof that the configured server has the matching private key or accepts the connection.

The random-static-key IK diagnostic was not a full test of the official Engine B IK identity. It must not be used to conclude that IK is unsupported.

## 5. Server public-key input path and file encoding

The successful static-disassembly artifact for this exact APK (Run #5, APK SHA-256 `518d5ff51d47542d7cb7f44f6ba9426aafcddcfb858ebb7954eec5c227214819`) confirms the bundled native key decoder:

- The ELF contains the client usage options `-pubkey` and `-pubkey-file`, and a message says the two options are mutually exclusive.
- The function map contains `main.readKeyFromFile`, `noise.ReadKey`, `noise.DecodeKey`, and `main.xqDial`.
- The ARM64 `readKeyFromFile` body calls `noise.ReadKey`. The reader removes one trailing LF if present before calling `noise.DecodeKey`.
- `noise.DecodeKey` hex-decodes the text and requires exactly 32 output bytes. The standalone native key-file representation is therefore 64 hexadecimal digits, optionally followed by one newline.
- In `main.xqDial` (function-map range `0x719260–0x719690`; the disassembly view uses the corresponding +0x100 text-address offset), the configured key byte slice is checked for a 32-byte length before it is passed to `noise.NewClient`.

The Android app path discovered in DEX uses `-pubkey <hex>`, not `-pubkey-file`. The 64-hex `SlowDnsConfig.publicKey` value is passed directly as the CLI argument. This matches the current C probe's 64-character hex input. The complete SSH URI and the standalone native key file are different representations, even though they contain the same public-key hex value.

No private key was extracted or needed.

## 6. Engine B AUTO record selection is the Android default

The DEX model's synthetic default constructor sets `SlowDnsConfig.recordType = AUTO`. `TunnelConfigKt.uiLabel(recordType)` maps this enum to the literal native selector `AUTO`, and `Lw3/k0;->f` passes it using the native `-type` argument. A profile that omits `recordType` therefore invokes the native AUTO chooser rather than a fixed QTYPE.

The native `main.chooseRecordType` special branch for literal `AUTO` establishes:

- Candidate order: QTYPE **16 (TXT)**, then QTYPE **10 (NULL)**.
- Each candidate generates 17 bytes using `crypto/rand.Read`.
- Each 17-byte challenge is encoded with `base32.(*Encoding).EncodeToString` and used to construct a candidate DNS probe.
- The function has channel-based asynchronous coordination. The candidate set and construction order are confirmed, but a complete winner/timeout policy should not be inferred from these facts alone.

The selector is not a sweep across all fourteen Engine B QTYPEs. It is a separate, two-candidate capability-selection path. The C code currently has the candidate helper but rejects `selection.is_auto` in `sd_xq_tunnel_open()`. Consequently, it cannot yet follow the Android profile's default AUTO mode.

See [`ENGINEB-XQ-PROFILE-AND-AUTO-FINDINGS.md`](../../../ENGINEB-XQ-PROFILE-AND-AUTO-FINDINGS.md) for the combined DEX-to-native data path and the current compatibility gap.

## 7. Next decisive work

Do not repeat the same host-side NK/IK probes or public-resolver request matrix without new evidence. The next software task is to finish the native AUTO-selection policy and implement it before entering the fixed-QTYPE XQ tunnel. Recover the response acceptance rule, coordination and cancellation behavior, and winner selection; do not hard-code TXT-first or assume serial fallback.

For live interoperability, the remaining high-value evidence is still a known-good official session or server-side XQ/DNS logs. The client-side profile-to-key mapping is now resolved, but the earlier live captures did not authenticate Noise message 2.

## Scope and safety

This is a static analysis note only. It does not modify production DNSTT/KCP, OpenWrt packages, release workflows, or runtime keys. Private-key reconstruction was not inspected or exported.
