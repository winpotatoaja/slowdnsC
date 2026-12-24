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

The default `newConfig` configuration is HandshakeNK. The successful static-keypair branch selects the IK-capable configuration. This is a runtime gate, not a QTYPE selection.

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

## 4. Updated interpretation of the live probes

Run #7 showed that both the NK 48-byte first flight and a separately constructed random-static-key IK 96-byte first flight were delivered by XQ in fragments, then followed by a terminal REJECT after the final fragment.

With the prologue now confirmed, a client/server prologue mismatch is no longer a leading hypothesis for this inspected APK. The unresolved distinction is now narrower:

- Whether the deployed server's public key matches the key supplied in the profile.
- Whether the tested client is actually NK or is an eligible IK installation.
- If IK is selected, whether the random static key used by the diagnostic is accepted by the server's identity/device policy.
- Whether the server deployment expects the same pattern/configuration as this APK.

The random-static-key IK diagnostic was not a full test of the official Engine B IK identity. It must not be used to conclude that IK is unsupported.

## 5. Server public-key input path and file encoding

The successful static-disassembly artifact for this exact APK (Run #5, APK SHA-256 `518d5ff51d47542d7cb7f44f6ba9426aafcddcfb858ebb7954eec5c227214819`) gives the following key-input evidence:

- The ELF contains the client usage options `-pubkey` and `-pubkey-file`, and a message says the two options are mutually exclusive.
- The function map contains `main.readKeyFromFile`, `noise.ReadKey`, `noise.DecodeKey`, and `main.xqDial`.
- The ARM64 `readKeyFromFile` body calls `noise.ReadKey`. The corresponding reader loads text from a file, removes one trailing LF if present, and passes the remaining bytes to `noise.DecodeKey`.
- The `noise.DecodeKey` body calls the hex decoder and requires the decoded output to be exactly 32 bytes. The supported text representation is therefore 64 hexadecimal digits, optionally followed by one newline. It is not Base32 or Base64.
- In `main.xqDial` (function-map range `0x719260–0x719690`; the disassembly view uses the corresponding +0x100 text-address offset), the configured key byte slice is checked for a 32-byte length before it is passed to `noise.NewClient`. This key is a configured input, not a value discovered from the DNS carrier.

This is consistent with the dnstt Noise key format documentation, which specifies a 64-digit hexadecimal key and a key file containing those digits with an optional newline. The generic client source also documents mutually exclusive `-pubkey` and `-pubkey-file` inputs.

The C probe's `engineb_xq_probe` accepts a 64-character hex key and converts it to 32 bytes, so its current input encoding matches the native dnstt key representation. It does not yet import a 1FTunnel export/profile file. This native-library artifact does not contain the Android UI/profile serialization code (`classes.dex`), so the mapping from the exported 1FTunnel profile field to this native configured byte slice remains unproven. Do not assume that a profile export file itself is directly the native key file.

No private key was extracted or needed.

## 6. Next decisive evidence

Do not repeat the same host-side NK/IK probes yet. Determine the actual installed APK path on the Android test device and, if possible, capture the first Noise stream frame from a known-good official Engine B session.

On Android, first identify the package name, then run:

```sh
adb shell pm path <package.name>
```

A returned path under `/data/app/` excludes the explicit `/mnt/expand/` gate and implies NK for this binary. A path under `/mnt/expand/` only means IK may be selected; the remaining checks still apply.

A captured stream frame is stronger runtime evidence:
- `00 30` followed by 48 Noise bytes indicates NK.
- `00 60` followed by 96 Noise bytes indicates IK.

Neither a matching prologue nor the static gate confirms that a supplied server public key is active. Cryptographic confirmation still requires a Noise responder message that successfully authenticates against the corresponding initiator state, or a known-good official client session using the exact profile key.

## Scope and safety

This is a static analysis note only. It does not modify production C, the classic DNSTT/KCP path, packages, release workflows, or runtime keys. Private-key reconstruction was not inspected or exported.
