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

The observer enables Frida spawn gating and also polls the device's process table throughout the connection attempt. This is required because Run #76 showed that the app can launch \`libdnstt.so\` after the observer's initial process scan without producing a usable target spawn event. If a target spawn event is delivered, the observer attaches before resuming that suspended process. If the child is discovered by polling, it attaches to the already-running process without trying to resume it. Other spawn-gated processes are resumed immediately.

## Evidence acceptance

A runtime pattern observation is accepted as evidence for the successful session only when the same Android run also records that the official app progressed beyond SlowDNS transport into SSH authentication (or its connected state). A hook result from a process that never reaches M2 is not accepted as the mode used by a successful M2 session.

The workflow uses the same API 35 ARM64 QEMU guest, APK build, adopted-storage installation under \`/mnt/expand/\`, profile backup, and DNS packet capture as the previous Run #70 process.

## Safety and scope

The hook does not attach to \`scReconstructKey\` or \`scClientStaticKeypair()\` return values, does not dump registers, and does not inspect private-key memory. It does not change APK bytes, production C code, server configuration, or the handshake.


## Run #76 diagnosis and observer correction — 2026-12-28

Run [#52231289193](https://github.com/winpotatoaja/slowdnsC/actions/runs/52231289193) reached the official app's SSH-authentication stage, but the Noise mode hook recorded no target process. The uploaded artifact resolves this:

- The observer reported `instrumentation_ready=true`, but `target_process_seen=false`; it never installed the hook.
- The native process monitor later recorded `libdnstt.so` as PID 3960, parent PID 3480 (`com.oneftunnel.app`), under the adopted APK library path.
- The prior observer scanned processes only once before the Connect action and then waited for spawn notifications. The child appeared later, and no matching spawn notification reached the observer.

This is an instrumentation attach-timing failure, not evidence of an NK/KK choice and not evidence of an invalid hook address.

The host observer was corrected to enumerate Android processes repeatedly during the live connection attempt, attach to the exact `libdnstt.so` process when discovered, and avoid calling `resume()` on an already-running process. It records the target PID/name separately from the actual `hooks_installed` and `keypair_branch` events. The existing exact SHA-256 guard and safe event whitelist remain in place.

The next diagnostic is one run of this corrected client-side observer. Accept an NK/KK result only when the same run records the installed hooks, the branch observation, and the app's SSH-authentication/connected milestone. No APK private-key bytes, keypair return buffers, or registers x0-x5 are to be read or emitted. No production C protocol code is changed by this observer correction.

## Fail-soft behavior — 2026-12-28

The Noise-mode observer is an optional diagnostic, not a prerequisite for capturing the Android
SlowDNS/XQ/Noise exchange. Frida preparation has a bounded step timeout and is allowed to fail
without skipping the main emulator capture. Runtime setup failures, observer startup failures,
or a missing/invalid runtime observation stop and clean up only the Frida observer, then continue
the profile import, Connect attempt, DNS capture, and artifact upload. The observer has a bounded
startup wait, a bounded run time, and TERM/KILL cleanup. A missing pattern is recorded as
SKIPPED_NON_FATAL; it must not turn a successfully captured SSH-authentication-stage session
into a failed workflow. This does not convert missing Noise evidence into a PASS: only a verified
branch event paired with the captured session can be accepted as evidence.

## Run #79 — Frida target attach failure and bounded retry

Run [#52256364877](https://github.com/winpotatoaja/slowdnsC/actions/runs/52256364877) artifact confirms that Frida 17.32.3 started successfully and the observer discovered `libdnstt.so` as PID 3675, but `device.attach(pid)` raised `ProcessNotRespondingError`. No JS hooks or NK/KK branch events ran. This is an attach/injection failure after process discovery; it is not evidence that the static hook addresses are invalid.

The host observer now retries that specific error at most three additional times with bounded 0.5s/1s/2s backoff, checking whether the same PID remains present before retrying. Other exception types are not retried. Exception type and a 240-character, newline-normalized message are recorded per attempt. Cleanup captures the Frida server runtime log and only the safe identity/state/parent/UID/thread/TracerPid fields from `/proc/<pid>/status`, then terminates Frida. It does not read process command lines, environment variables, process memory, or key material.

The next validation is Run [#52266161078](https://github.com/winpotatoaja/slowdnsC/actions/runs/52266161078). It must pass the complete script syntax check before the Android emulator proceeds. The observer remains optional and fail-soft; missing Noise evidence is not converted into PASS.

## Run #81 — first interceptor-installation failure and independent hook sites

The uploaded artifact from [Run #52266161078](https://github.com/winpotatoaja/slowdnsC/actions/runs/52266161078) proves that Frida attached to `libdnstt.so` PID 4302 successfully on the first attempt. The script then failed at its first JS interceptor installation with the runtime error `unable to intercept function at 0x644c118750; please file a bug`. The old JS installed the `NewClient` entry hook (VA `0x6e8750`) first without a local try/catch, so this exception aborted the script before the branch hook at VA `0x6e88b8` and KK template-copy hook at VA `0x6e88c0` were attempted.

The observer has therefore been changed to skip the problematic Go entry hook and attempt the conditional keypair branch and KK copy point independently with per-hook try/catch and explicit install-result/error events. At the branch, it reads only `x6 & 1`, reports the selected template VA, and samples only the low AppLock atomic byte. A caught failure is diagnostic-only and does not prevent the other hook from being installed. The branch-selected template VA is now the primary mode evidence; the KK copy event is supplemental.

Run #81 also recorded UiTestAutomationBridge null root during the VPN consent/connecting snapshot. The available window focus listed a SystemUI ANR dialog window, while last-ANR output reported no ANR since boot and MainActivity was resumed. This remains a separate UI snapshot issue; the same run independently reached SSH authentication through SlowDNS.

The next full Android validation should verify: (1) attach success, (2) independent branch-hook install result, (3) NK/KK event, and (4) SSH-authentication milestone in the same session. Preserve any hook-specific error if the branch site also cannot be intercepted. Do not return to the `NewClient` entry hook just because the extra KK copy hook fails.

