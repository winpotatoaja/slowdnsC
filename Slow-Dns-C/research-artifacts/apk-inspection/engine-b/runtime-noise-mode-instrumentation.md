# Runtime Noise mode observation — 1FTunnel build 152

This diagnostic observes the conditional Noise pattern selected by the installed official
1FTunnel ARM64 client. It does not extract, reconstruct, log, or transmit any private key,
public key, XOR pad, signer digest, or keypair buffer.

## Exact binary guard

Only the APK SHA-256
\`518d5ff51d47542d7cb7f44f6ba9426aafcddcfb858ebb7954eec5c227214819\`
and \`libdnstt.so\` SHA-256
\`d4159e146a04cf8a9f1efa06efdcb41b6194effa30b1c8ecfb0e0db62c6c6527\`
are accepted.

The observations use ELF virtual addresses from that exact ARM64 binary:

- \`0x6e8750\`: \`noise.NewClient\` entry; reads only the low byte at AppLock atomic VA \`0x921050\`.
- \`0x6e88b8\`: final conditional branch. The hook reads only bit 0 of ARM64 register \`x6\`, the boolean availability result. It never reads x0-x5 or the returned DHKey.
- \`0x6e88c0\`: alternate KK template copy path. It logs only that the static config template at VA \`0x860100\` is copied.
- If the branch says keypair unavailable, the default NK template at VA \`0x8600a0\` remains selected.

The hook records only:
- AppLock atomic value 0 or 1;
- whether the keypair-available branch is true or false;
- selected pattern NK or KK;
- for KK, confirmation that the alternate KK template copy path ran.

The Frida process uses spawn gating to install hooks before the child \`libdnstt.so\` executes. Every other spawned process is resumed immediately. The target child is always resumed even if hook installation fails.

## Evidence acceptance

A runtime pattern observation is accepted as evidence for the successful session only when the same Android run also records that the official app progressed beyond SlowDNS transport into SSH authentication (or its connected state). A hook result from a process that never reaches M2 is not accepted as the mode used by a successful M2 session.

The workflow uses the same API 35 ARM64 QEMU guest, APK build, adopted-storage installation under \`/mnt/expand/\`, profile backup, and DNS packet capture as the previous Run #70 process.

## Safety and scope

The hook does not attach to \`scReconstructKey\` or \`scClientStaticKeypair()\` return values, does not dump registers, and does not inspect private-key memory. It does not change APK bytes, production C code, server configuration, or the handshake.
