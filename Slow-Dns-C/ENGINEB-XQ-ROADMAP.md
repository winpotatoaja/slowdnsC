# Engine B XQ Roadmap — Slow-Dns-C

**Status date:** 2026-12-31  
**Target repository:** `winpotatoaja/slowdnsC`  
**Working branch:** `main`  
**Implementation language:** C  
**Primary target:** a native Engine B-compatible XQ client in `Slow-Dns-C`

This document is the project execution plan. It takes precedence for Engine B XQ work over exploratory notes and test inventories. Update the status here whenever a milestone changes; do not silently change the project objective.

## 1. Final objective

Deliver a working **Engine B XQ tunnel runtime implemented in C**. The C client must communicate with the real Engine B-adjusted server, complete the Noise handshake, establish smux, and carry an SSH connection with bidirectional application traffic.

The required protocol path is:

```text
Local TCP / SSH
      ↕
    smux v2
      ↕
Noise (Engine B-compatible pattern and keys)
      ↕
XQ stream / reliability / flow control
      ↕
DNS carrier (Engine B QNAME, QTYPE and response framing)
      ↕
Real Engine B server
```

**Definition of done:** a real server session completes Noise authentication, exchanges data in both directions, opens a smux stream, and successfully carries an SSH connection and traffic. A successful compile, local mock, ACK, DNS response, or Noise oracle test alone is not completion.

## 2. Non-negotiable scope

### In scope

- Native C implementation under `Slow-Dns-C/`.
- Engine B XQ wire compatibility: DNS carrier, XQ sequence/ACK/SACK/reject behavior, retransmission, path selection, backpressure and lifecycle.
- Engine B-compatible Noise handshake and key handling.
- smux v2 integration and local TCP/SSH forwarding.
- Real-server interoperability, followed by OpenWrt integration.

### Out of scope until the final live gate passes

- Returning to the obsolete Go application in `../Slow-Dns/` as the implementation target. Go may only be used as a reference/oracle for a narrowly justified interoperability check.
- Reworking classic DNSTT/KCP as a substitute for XQ. **Engine B XQ is not the legacy KCP carrier.**
- Adding more experimental QTYPEs, AutoSC carrier formats, calibration features, UI options, or unrelated performance features.
- Passwall-SSH, LuCI, profile UI, or package refactors before the standalone C Engine B path passes the real-server gate.
- Repeating already-passed isolated Noise-oracle, queue-stress, or smux keepalive tests without a specific source change that requires them.

The existing legacy DNSTT/KCP path must remain isolated and must not be accidentally changed while Engine B XQ is implemented.

## 3. Confirmed facts and evidence boundary

The following findings are already recorded in the Engine B research documents. Do not spend more cycles re-investigating them unless new contradictory evidence appears.

- Inspected Engine B client: 1FTunnel v0.7.26 build 152. XQ is a separate stack from classic DNSTT/KCP and does not use KCP.
- Native flow: XQ tunnel → Noise client → smux client.
- The inspected 1FTunnel v0.7.26 XQ path uses `Noise_NK_25519_ChaChaPoly_BLAKE2s` by default and selects `Noise_KK_25519_ChaChaPoly_BLAKE2s` when the app-lock client identity is available. This is KK, not IK. The C implementation has NK and KK APIs; the current probe selects NK only.
- Noise prologue: `dnstt 2020-04-13`.
- NK and KK first flights are both 48 bytes for an empty payload; the responder's second message is 48 bytes in both patterns. Frame length alone cannot distinguish NK from KK.
- Engine B profile fields: `slowdns` is the nameserver suffix; `slowdnskey` is the 64-hex-character server Noise public key. These are not QTYPE values.
- Native XQ uses persistent UDP paths and a stream adapter. Its Noise stream wrapper writes the two-byte big-endian message length and the Noise message in separate writes.
- Native AUTO discovery is a separate TXT (16), then NULL (10) probe sequence. It is distinct from the normal XQ carrier selector. Official Android Run #70 selected alias `1F`, which maps to QTYPE 64/SVCB; the normal carrier QNAME includes the `0` label and the SVCB answer carries XQ bytes in private SvcParam key 65280 (`0xff00`). The C source already has an SVCB decoder for that key; live C interoperability remains to be verified.

### Current evidence status

| Area | Evidence achieved | What it does not prove |
|---|---|---|
| Static reverse engineering | The protocol facts above are documented in the Engine B findings files. | Does not prove the C client is byte-for-byte/runtime compatible. |
| C Noise NK and KK | C interoperability against the Flynn Noise reference passed in [Run #23](https://github.com/winpotatoaja/slowdnsC/actions/runs/51795923630). | Does not prove authentication with the real Engine B server. |
| Python Noise reference oracle | Python NK and IK reference checks passed in [Run #23](https://github.com/winpotatoaja/slowdnsC/actions/runs/51795923630). | The IK check is not relevant to the inspected Engine B app-lock path (KK); neither Python result is a live Engine B handshake. |
| smux v2 | Keepalive test passed in [Run #23](https://github.com/winpotatoaja/slowdnsC/actions/runs/51795923630). | Does not prove smux works over the real Engine B Noise/XQ stream. |
| XQ queues and lifecycle | Backpressure, resolver paths, fallback and shutdown stress passed in [Run #21](https://github.com/winpotatoaja/slowdnsC/actions/runs/51792820552). | Local stress is not server interoperability. |
| Historical live Engine B C boundary probe | [Run #51821465397](https://github.com/winpotatoaja/slowdnsC/actions/runs/51821465397) used the earlier AUTO/endpoint path, ACKed XQ seq=0, then received REJECT around the retry of seq=1. | It is not a valid comparison against the now-captured active Android session: Run #70 used `1F`/QTYPE64 SVCB on `ns-sgt.vipreem.my.id`. The old trace does not establish a current C-vs-server mismatch. |
| Official Android ARM64 session | [Run #70](https://github.com/winpotatoaja/slowdnsC/actions/runs/52122773462) used `1F`/QTYPE64 SVCB; 78 Engine B queries received 78 NOERROR one-answer SVCB responses containing private SvcParam 65280. XQ seq=0 carried `00 30` and was ACKed; seq=1 carried the 48-byte Noise message 1 and the server returned a 48-byte second Noise flight. App proceeded to SSH authentication. | Establishes the official Android carrier/XQ/Noise→smux→SSH path reaches the SSH authentication stage. It does not prove the C client authenticates Noise, identify whether Android used NK or KK, or prove SSH credentials are expired. |
| Local integrated C → independent SVCB/XQ/Noise/smux responder | [Run #52226380509](https://github.com/winpotatoaja/slowdnsC/actions/runs/52226380509) passed both NK and KK through QTYPE64/SVCB, XQ seq=1 (48 bytes split into QNAME labels 63+40), authenticated Noise M1/M2, smux stream 1, and a synthetic SSH banner/identification exchange. | Validates the local C stack against an independent responder; does not establish interoperability or identity authorization on the deployed Engine B server. |
| Integrated live C → Engine B → SSH | **Not achieved.** | This remains the final project objective. |

Do not claim the root cause is known until the real server returns a Noise response that can be authenticated, or a source-level mismatch is demonstrated directly.

## 4. Milestones

### M0 — Freeze verified research and project scope

**Status: COMPLETE for currently confirmed findings.**

- Keep confirmed APK facts in the existing Engine B research documents.
- Keep uncertain observations explicitly marked as unverified.
- Treat the evidence table in this roadmap as the current baseline.
- Do not repeat the install-path discussion or ask for information already established in the project history.
- New research is allowed only when it closes a named implementation blocker.

**Exit gate:** every new task maps to a specific gap in M1–M6. If it does not, it is not part of the current work.

### M1 — Native Engine B ↔ C runtime compatibility audit

**Status: COMPLETE (source classification only).**

The source-level findings and MATCH/MISMATCH/NOT IMPLEMENTED/UNKNOWN table are recorded in [ENGINEB-XQ-SOURCE-PARITY-AUDIT.md](ENGINEB-XQ-SOURCE-PARITY-AUDIT.md). In particular, the Noise prefix/body write boundary and persistent UDP reader pool already match the recovered contract; do not change them without new wire evidence. The audit records the remaining KK identity-selection, handshake-cancellation, response-diagnostics and build/runtime gaps.

Perform one focused source audit of the existing C implementation against the already-recovered native behavior. Inspect the actual production/runtime path, not only test helpers.

Audit these boundaries:

1. DNS query construction and response decoding: QNAME labels, ClientID, DNS ID, QTYPE, EDNS, RDATA and response validation.
2. XQ framing and state: session/counter initialization, sequence numbers, ACK/SACK, reject handling, retransmission and packet boundaries.
3. Stream contract: separate two-byte length-prefix write and message-body write; buffering, partial writes, read framing and flush/pump timing.
4. UDP path behavior: persistent socket pool, path selection, fan-out/fallback, path health and resolver response handling.
5. Noise handoff: pattern, prologue, responder static key, message boundaries, authentication result and error propagation.
6. Runtime composition: startup ordering, worker ownership, cancellation, shutdown, reconnect and backpressure.
7. Build integration: identify exactly which executable/target links the XQ runtime and which parts remain host-test-only.

Record each item in a single parity table with one of: **MATCH**, **MISMATCH**, **NOT IMPLEMENTED**, or **UNKNOWN**, plus source locations and the implementation action. Do not turn each row into a new standalone test.

**Exit gate:** all critical path rows are classified; every mismatch or missing implementation has a concrete C change attached. No unexplained assumption is promoted to a confirmed fact.

### M2 — Close critical Noise and stream-contract gaps in C

**Status: BLOCKED on deployed-server authorization/policy; the local C integration gap is closed.** Official Android Run #70 established the active carrier path: suffix `ns-sgt.vipreem.my.id`, selector `1F` (QTYPE 64/SVCB), one SVCB answer carrying XQ bytes in private SvcParam 65280, and a successful XQ exchange through the 48-byte server Noise response. The official app proceeded to SSH authentication. The C live NK probes [#52172585606](https://github.com/winpotatoaja/slowdnsC/actions/runs/52172585606) and [#52182939462](https://github.com/winpotatoaja/slowdnsC/actions/runs/52182939462), plus an unregistered fresh-identity KK probe [#52184210480](https://github.com/winpotatoaja/slowdnsC/actions/runs/52184210480), received XQ REJECT after DATA seq=1 and did not authenticate the deployed responder. The independent local NK/KK integration [#52226380509](https://github.com/winpotatoaja/slowdnsC/actions/runs/52226380509) now passes through Noise and smux, so do not treat the live rejection as proof of a local C handshake defect. The production server's AppLock/NK-fallback policy and the identity it authorizes remain unknown.

- Preserve the confirmed NK and KK implementations and their existing C/reference coverage.
- Make the runnable Engine B client choose NK or KK explicitly; do not silently assume NK reproduces the inspected app-lock client. **Implemented:** probe supports `--noise-mode nk|kk`.
- Provide a secure, operator-controlled source for an authorized KK client static key if the server requires app-lock. Never extract, reconstruct or commit the APK's private identity. Retain NK only for servers that permit anonymous/fallback mode.
- Add an explicit Noise-handshake deadline and cancellation path that interrupts a blocked XQ read and shuts down the session cleanly. **Implemented in source:** 60-second default, 600-second maximum; timeout shuts down XQ, wakes blocked stream operations and joins the worker before cleanup.
- Keep the confirmed separate prefix/body write boundary intact; the source audit found it already matches the native contract.
- Make handshake failure distinguishable from DNS, XQ transport, responder authentication and stream-framing failure in runtime diagnostics. **Partially implemented:** correlated DNS RCODE/TC/decode/carrier/XQ failure counters are summarized on tunnel close; fine-grained responder-authentication versus stream-framing errors remain to be improved.
- Do not implement IK based on the earlier mistaken identification; the inspected build uses KK.

**Exit gate:** the real server's Noise response is received and authenticated by the C client; the handshake completes through the production XQ stream adapter. Oracle-only success is insufficient.

**Current validation:** integrated host build and NK/KK reference/regression Run #24 passed: [51798284064](https://github.com/winpotatoaja/slowdnsC/actions/runs/51798284064). Earlier live C AUTO runs against previous suffix/service states failed before a valid carrier/Noise exchange and are historical, not evidence about the active Run #70 profile. Run #70 now confirms the official Android path uses `1F`/QTYPE64 SVCB, receives a valid XQ response to the 48-byte Noise message 1, and advances to SSH authentication. The SVCB response decoder in `src/xq_dns_response.c` already handles private SvcParam 65280. The live C workflow was changed in commit `c69a173610f74f123904f208651935c42332439e` to default to `1F` and retain `AUTO` only as an explicit alternate. No live C run has validated that change yet; the next step is one same-suffix/same-server-key C probe with `1F`, not another Android emulator run or QTYPE sweep.

### M3 — Complete the Engine B XQ transport runtime

**Status: PARTIAL IMPLEMENTATION; parity audit required.**

Bring the C XQ runtime to the native behavior required by the live path:

- exact packet framing and message boundaries;
- sequence/counter state and ACK/SACK processing;
- bounded retransmission and reject semantics;
- persistent UDP path pool and correct path selection/fallback;
- DNS response-to-XQ packet dispatch;
- bounded queues, producer backpressure and recovery;
- deterministic shutdown and reconnect behavior;
- useful error classification without silently discarding the reason a session cannot progress.

Keep the AUTO selector behavior aligned with the recovered TXT → NULL discovery policy, but do not confuse AUTO discovery with the normal carrier record selector. Run #70 confirms the active official profile uses `1F`/QTYPE64 SVCB for normal XQ packets. Do not replace AUTO discovery with fixed TXT or a broad QTYPE sweep.

**Exit gate:** the integrated C runtime sustains bidirectional XQ data exchange with the real server, with authenticated Noise records flowing in both directions. Local queue stress alone does not satisfy this gate.

### M4 — Wire the complete C client runtime

**Status: NOT COMPLETE.**

Connect the real application path:

```text
local TCP listener
  → smux v2 client
  → Noise connection
  → XQ stream adapter
  → persistent DNS/XQ transport
```

Ensure that accepted TCP connections create smux streams over the authenticated session; session loss closes or fails streams coherently; reconnect behavior does not leave stale stream state; and SIGINT/SIGTERM reliably releases sockets, queues and workers.

Confirm that the intended standalone/OpenWrt executable actually links and starts this Engine B runtime. A host-only test target or successful object compilation is not enough.

**Exit gate:** one local TCP client can exchange application bytes with the real remote side through the complete C stack.

### M5 — Real Engine B interoperability and SSH acceptance

**Status: BLOCKING FINAL VALIDATION.**

Use the established Engine B test endpoint/profile and its corresponding server public key. Do not substitute the old classic DNSTT server or a mock server for this gate.

Acceptance sequence:

1. Resolve and reach the configured Engine B nameserver through the configured resolver path.
2. Complete the XQ session setup without timeout/reject loops.
3. Receive and authenticate the Noise response; finish the handshake.
4. Exchange encrypted payloads in both directions.
5. Establish smux and open a stream.
6. Connect to the configured SSH endpoint through that stream.
7. Complete the SSH protocol handshake and pass real bidirectional traffic.

Capture a concise diagnostic record for each layer: DNS, XQ, Noise, smux and SSH. Redact keys, passwords and other secrets. A DNS ACK or a successful handshake without SSH traffic is a partial milestone, not project completion.

**Exit gate:** repeatable end-to-end SSH connectivity and bidirectional traffic through the C Engine B tunnel.

### M6 — OpenWrt packaging and Passwall-SSH integration

**Status: BLOCKED until M5 passes.**

Only after M5:

- link the validated C runtime into the intended OpenWrt build;
- verify target architectures and dependency availability;
- preserve the existing executable/profile compatibility rules;
- integrate the Engine B profile mapping (`slowdns`, `slowdnskey`, resolver and record type) without changing unrelated tunnel types;
- make Passwall-SSH start/stop, logging, restart and failure reporting use the validated runtime;
- run device-level smoke tests before promoting it as a replacement.

**Exit gate:** packaged binary starts on the target OpenWrt devices and carries the same verified Engine B SSH traffic as the standalone build.

## 5. Work discipline — prevent scope drift

1. **One active milestone at a time.** Do not start M3/M4/UI/package work while M2 blockers remain unresolved.
2. **No test loops for their own sake.** Do not create another tiny unit test, repeat an already-passed oracle test, or rerun the same Python boundary probe without a concrete source change and a stated expected result.
3. **Tests must prove a capability or a changed contract.** Prefer one integrated test covering the affected path. Run sanitizers/regressions when source changes warrant them; do not use them as a substitute for live interoperability.
4. **Use the real Engine B endpoint for compatibility gates.** Local fixtures and Flynn Noise are reference tools, not the final server.
5. **Keep workflows manual.** Use `workflow_dispatch` for deliberate validation. Do not leave broad push-triggered workflows that start unrelated or duplicate runs.
6. **Keep the Go client out of scope.** Do not modify `../Slow-Dns/` as an implementation shortcut.
7. **Do not integrate early.** No Passwall-SSH/LuCI/UI changes before M5.
8. **Update this roadmap in the same change that advances a milestone.** Record the commit, workflow run (if any), result, and remaining blocker. Never mark a gate complete based only on compilation.

## 6. Immediate next action

**Keep M2 active. Do not move to M3/M4 or OpenWrt integration while the real-server Noise gate is blocked.** The official Android evidence in [Run #90](https://github.com/winpotatoaja/slowdnsC/actions/runs/52496250394) proves the native client can complete the XQ exchange, receive the server Noise response, and proceed through SSH connection/forwarding. The exact runtime NK/KK branch was not observed.

### Independent review and evidence corrections (2026-12-31)

The independent Gemini review identifies strict AppLock/KK as the leading explanation for a profile-only C NK M1 being rejected, while correctly retaining a responder-public-key mismatch as a separate live hypothesis. Neither is proven until the official client's branch and same-profile key context are observed.

The following evidence corrections were checked against the repository and Run #90 artifact:

- Run #90's observer status records `parent_process_attached=not_requested`, `target_discovery_source=process-poll`, and target PID 3744 named `libdnstt.so`. The two hooks were installed after that native process had already been discovered, but no branch event fired. [Run #90 diagnostics artifact](https://github.com/winpotatoaja/slowdnsC/actions/runs/52496250394/artifacts/18134583046).
- Current `main` already contains Frida device spawn-gating, parent-process child-gating, `child-added` handling, and a 50 ms process-enumeration fallback. The current Android helper passes the app PID to the observer before Connect. Therefore the proposal to add spawn-gating from scratch is stale; the important remaining check is whether the parent-child path catches the native child before its one-time Noise selection. Run #90 did not exercise that parent-PID path.
- The static ARM64 disassembly confirms the keypair decision instruction at ELF VA `0x6e88b8` (`tbz w6, #0`). The inspected PIE's first `PT_LOAD` has `p_vaddr=0`, and Run #90's installed runtime address is consistent with `module.base + 0x6e88b8`. The separate `+0x100` text-address note for `main.xqDial` does not justify shifting this Noise branch hook.
- The adjacent hook at `0x6e88c0` was redundant and only 8 bytes from the branch hook. It has been removed; the single branch hook provides the NK/KK decision.
- Reading the low byte of the AppLock atomic remains supplemental telemetry only. A valid branch observation is no longer discarded merely because that optional atomic read failed.
- Run #9's live C single-flight trace did send DATA seq=1 after the cumulative ACK=1 had arrived in the CONTROL response. This confirms the diagnostic single-flight setting was active for that live probe. It still differs from Android's pipelined startup order, but earlier non-single-flight probes also received REJECT, so timing alone is not an established explanation.

### Run #115 — single official-client branch observation

[Run #115](https://github.com/winpotatoaja/slowdnsC/actions/runs/52923884723) is the one-shot Android ARM64/API 35 observer run. It uses the emulator's existing default network, enables the Frida observer before Connect, and skips the repeated C NK live probe. No private-key memory is read.

The observer cleanup is limited to instrumentation and diagnostics:

- [Hook update](https://github.com/winpotatoaja/slowdnsC/commit/26d10acb897cf3de65b5152742dfa7fdd47b98e4): remove the adjacent copy-block hook and only mark the module handled after the branch hook installs.
- [Helper update](https://github.com/winpotatoaja/slowdnsC/commit/d5d78c664718c659201afc914a69cebad2f37beb): branch evidence no longer depends on the optional AppLock atomic read.
- [Observer comment update](https://github.com/winpotatoaja/slowdnsC/commit/1bd85ee23d08e510b34f22fb79c46463447e404e): clarify that `libdnstt.so` is a separate child process.
- [Workflow defaults](https://github.com/winpotatoaja/slowdnsC/commit/3491e665a3c7621fc4eccffddc52b854b1c7ad6b): observer enabled by default, repeated C NK probe disabled by default.

Run #115 was registered by a one-shot marker. The workflow has since been restored to `workflow_dispatch` only and the marker deleted. No production C, DNS, XQ, Noise, smux, network selection, or profile configuration was changed.

**Interpretation of the one run:**

- **KK observed:** the official client selected its AppLock identity path. This makes a client-identity difference the leading explanation for C NK rejection, but does not by itself prove the deployed server's strict-mode setting.
- **NK observed:** strict AppLock becomes an unlikely explanation for that official session. Reconcile the exact server-public-key context and the C/server admission path before changing C.
- **No branch event:** inspect whether parent child-gating caught the native child before the branch ran. Classify a late process-poll attach or UI/Frida failure as an instrumentation failure, not a protocol result.

**M2 exit gate remains unchanged:** C must receive and authenticate a real Noise response through the production XQ stream adapter. Do not repeat the same live NK probe, generate an unregistered KK identity, inspect or reconstruct the APK's private identity, or alter framing without new packet/source evidence.

### Run #108 — Android guest entered sleep before profile import; parent-attach A/B not reached

[Run #108](https://github.com/winpotatoaja/slowdnsC/actions/runs/52928461322) failed at the Android capture step with exit code 9, before the backup import, Connect, or Frida observer startup. The artifact [#18314808519](https://github.com/winpotatoaja/slowdnsC/actions/runs/52928461322/artifacts/18314808519) records:

- PowerManagerService entered sleep after the default `screenOffTimeout=60000`; WindowManager later reported `isSleeping=true` when the helper launched MainActivity.
- MainActivity was immediately paused with reason `sleep`, followed by resumed-state/pause timeout and stop. SystemUI displayed an ANR dialog; bounded Wait retries did not recover the guest.
- The helper stopped before `ACTION_VIEW`, so no profile import, Connect, `libdnstt.so`, DNS carrier, XQ, Noise branch, or SSH result was observed. Run #108 is not evidence for or against parent attach, NK, or KK.

CI-only correction: helper commit [1d21d9e](https://github.com/winpotatoaja/slowdnsC/commit/1d21d9e894e8a8f0177b0eca62a7488ffbf27be6) adds an Android awake guard. It enables `svc power stayon true`, verifies `stay_on_while_plugged_in=7`, sets and reads back `screen_off_timeout=3600000`, sends `KEYCODE_WAKEUP`, dismisses keyguard, and records `dumpsys power`, window-policy and battery diagnostics. The guard is applied before long storage/APK work, before the first MainActivity launch, and immediately before the ACTION_VIEW profile import. A non-Awake state or failed setting readback stops early with a distinct exit code. No C, DNS, XQ, Noise, smux, profile, or network behavior changed.

The parent-attach control remains in `main`: `instrument_parent_children` defaults to false; when false, the observer omits `--parent-pid` while retaining device spawn-gating and 50 ms process polling. The workflow remains `workflow_dispatch` only. The next integrated run must first show `mWakefulness=Awake`, `stay_on_while_plugged_in=7`, and `screen_off_timeout>=3600000` at all three checkpoints. Only if the app reaches Connect can its result distinguish the parent-attach hypothesis. CPU/TCG pressure remains a separate possible cause of SystemUI responsiveness problems and must be evaluated from the next artifact, not conflated with the sleep fix.

## 7. Progress log

| Date | Milestone | Result |
|---|---|---|
| 2026-12-31 | M2 Gemini review and observer correction | Independent review ranks strict AppLock/KK as the leading but unproven explanation and retains server-public-key mismatch. Repository verification found current source already has spawn-gating/child-gating; Run #90 artifact shows that older run had no parent PID attached and discovered the native child only by process polling. ELF PT_LOAD confirms the 0x6e88b8 branch VA; no +0x100 shift is indicated. The redundant 0x6e88c0 hook was removed and AppLock atomic read made optional for evidence validity. Run #115 is the single observer-only attempt; workflow is restored manual-only and marker removed. No production C protocol changes. |
| 2026-12-31 | M2 Android capture scope correction | [Run #114](https://github.com/winpotatoaja/slowdnsC/actions/runs/52921373393) was cancelled before any job steps ran, so it produced no Android, DNS, or protocol evidence. The experimental cellular-first preflight is abandoned. Helper commit [670a0dd](https://github.com/winpotatoaja/slowdnsC/commit/670a0dd96b64a3afe3e54aa9ae62714db682e589) restores use of Android's existing default network without switching or gating on the network type. Next M2 action is the pre-Connect NK/KK branch observation only; no production C source changed. |
| 2026-12-27 | M2 Android session capture | Run #70 confirmed the official app's `1F` / QTYPE64 SVCB carrier, XQ ACK for the 2-byte Noise prefix, a 48-byte server Noise response after the 48-byte client body, and progression to SSH authentication. Android evidence gate satisfied; C live gate remains open. |
| 2026-12-27 | M2 C live workflow alignment | Commit `c69a173610f74f123904f208651935c42332439e` changes the manual C live workflow default from AUTO to Android-confirmed `1F` / QTYPE64, while retaining AUTO as an alternate. No live C result yet. |
| 2026-12-25 | M0 | Confirmed Engine B protocol facts and evidence boundaries consolidated in this roadmap. |
| 2026-12-25 | Pre-M1 baseline | C NK/KK reference interoperability, Python reference checks, smux keepalive, XQ runtime stress and runtime compile passed. Real Engine B authenticated handshake and SSH remain unverified. |
| 2026-12-25 | M1 | Source parity audit completed. Prefix/body writes and persistent UDP pool match; runnable probe's NK-only selection, missing handshake cancellation, silent DNS/XQ decode failures, and experimental-only build wiring are recorded in [ENGINEB-XQ-SOURCE-PARITY-AUDIT.md](ENGINEB-XQ-SOURCE-PARITY-AUDIT.md). M2 is now active. |


| 2026-12-25 | M2 implementation | Added timeout-aware NK/KK session APIs, explicit probe mode with protected external KK key-file input, and correlated DNS/XQ failure counters. Integrated workflow trigger was sent on commit `adf3c7e`; the workflow was restored to manual-only. Run result and live server authentication remain pending. |


| 2026-12-25 | M2 integrated validation | [Run #24](https://github.com/winpotatoaja/slowdnsC/actions/runs/51798284064) passed all 13 job steps, including C NK/KK reference interop, smux keepalive, XQ runtime stress and integrated runtime compile. |
| 2026-12-25 | M2 live C probe | Added `.github/workflows/engineb-c-live-smux-probe.yml`; trigger commit `106e1451`, restored manual-only at `5a82bf3a`. Run [#51798664032](https://github.com/winpotatoaja/slowdnsC/actions/runs/51798664032) compiled the C runtime but failed during AUTO TXT/NULL discovery before Noise. |


| 2026-12-25 | M2 AUTO diagnostics | Added per-candidate UDP send/receive, path mask, DNS-ID, RCODE, TC, section-count and decoder-rejection telemetry in `src/xq_tunnel.c` (commit `99a41941cd5aedfc8663c4176327396ba8f25675`). It does not change DNS query or response acceptance behavior. Integrated live validation is pending. |


| 2026-12-25 | M2 live AUTO diagnosis | [Run #51799330268](https://github.com/winpotatoaja/slowdnsC/actions/runs/51799330268) passed the C build and showed all 16 UDP paths sent/received datagrams with matching DNS IDs. TXT: RCODE 2=8 and 3=8; NULL: RCODE 2=10 and 3=6; all matched responses had ANCOUNT=0. AUTO cannot select either QTYPE. Added DNS suffix NS/A/SOA and delegation-trace preflight to the same live workflow (commit `0fcfb03a6abafe3072b09ef7dd245f32548dfcda`). The blocker is now DNS delegation or Engine B server-side wildcard/handler state; no Noise stage reached. |


## M2 authoritative DNS follow-up — 2026-12-25

**Run [#51799895958](https://github.com/winpotatoaja/slowdnsC/actions/runs/51799895958)** built the native C runtime successfully, but AUTO still failed before Noise. The additional preflight corrects the earlier working hypothesis:

- The parent zone `sunekvpn.cc.cd` returns its Cloudflare NS and SOA records successfully through both public resolvers.
- Recursive NS/A/SOA lookups for `ns-hyper.sunekvpn.cc.cd` return NXDOMAIN through both `1.1.1.1` and `8.8.8.8`.
- `dig +trace` does show a child-zone delegation: `ns-hyper.sunekvpn.cc.cd` delegates to `hyper.sunekvpn.cc.cd`, and the trace reaches `31.58.103.226:53`.
- Therefore, do **not** describe this as “no delegation”. What remains unverified is whether the delegated server is serving the child zone correctly and whether its Engine B AUTO handler answers carrier-format TXT/NULL names. The trace output alone does not prove that it does.

The workflow now performs direct NS/A/SOA queries against `31.58.103.226`, resolves the delegated nameserver host through both recursive resolvers, and sends a fresh 17-byte-random / 32-character padded lowercase Base32 AUTO-style QNAME for TXT and NULL directly to the authoritative target and both public resolvers. These diagnostics use EDNS buffer size 1232 and leave the C implementation untouched. The native C AUTO → Noise NK → smux/SSH-banner probe still runs afterward.

**Next decision gate:** compare direct-authoritative and recursive responses for the same generated QNAME. If the authoritative target itself returns NXDOMAIN/SERVFAIL or no usable carrier answer, the server-side DNS zone/Engine B handler or endpoint configuration must be fixed by its operator. If direct authoritative answers are valid but recursive answers differ, investigate delegation/recursor behavior. Do not change QTYPE order, accept negative RCODEs, or modify the DNS decoder/Noise path without evidence from this comparison.


## M2 authoritative carrier result — 2026-12-25

[Run #51801033979](https://github.com/winpotatoaja/slowdnsC/actions/runs/51801033979) confirms the DNS-side blocker with a direct authoritative comparison. The C Engine B runtime compiles cleanly. The parent zone and parent NS records remain healthy. The delegation chain resolves `ns-hyper.sunekvpn.cc.cd` to the delegated nameserver host `hyper.sunekvpn.cc.cd`, address `31.58.103.226`. However, that target returns authoritative `NXDOMAIN` for its own child-zone NS/SOA apex checks (the direct A check timed out), and for both randomly generated Engine B AUTO-style TXT and NULL QNAMEs. The same AUTO-style QNAMEs return `NXDOMAIN` through Cloudflare and Google recursive resolvers. The C probe sees only matched-ID negative DNS responses and fails AUTO before Noise.

This establishes that the currently delegated target is not serving the required Engine B carrier DNS answers for this suffix. It does not, by itself, distinguish an obsolete/stale delegation, missing child-zone data, disabled/missing Engine B wildcard handler, endpoint/account expiration, or another server-side policy. No C protocol defect is demonstrated by this run. **M2 live validation is blocked pending a repaired authoritative Engine B DNS service or a verified active replacement suffix/profile.** No additional code-level microtests or repeated live probes against this unchanged suffix should be scheduled while this external prerequisite remains unresolved.


## Alternative DNS endpoint discovery — 2026-12-25

The current `ns-hyper.sunekvpn.cc.cd` target is blocked by authoritative NXDOMAIN responses (see [Run #51801033979](https://github.com/winpotatoaja/slowdnsC/actions/runs/51801033979)). Rather than repeat the same failed probe, a DNS-only discovery workflow was added for the previously used candidate `ns-sgt.vipreem.my.id`: [Run #51802408343](https://github.com/winpotatoaja/slowdnsC/actions/runs/51802408343).

It traces the candidate suffix, discovers its delegated NS target and IPv4 addresses, queries suffix NS/A/SOA directly against resolved server candidates, and compares fresh Engine B AUTO-style TXT/NULL names (17 random bytes, padded lowercase Base32) against both direct targets and public recursive resolvers. This is only a candidate check; no assumption is made that the historical suffix, server, account, or key is still active. The discovery workflow has been restored to `workflow_dispatch` only after triggering the run.

**Next action:** inspect Run #51802408343. Only use the historical candidate for a native C live session if its DNS service returns a valid Engine B carrier answer for the AUTO-style TXT or NULL query. Otherwise keep M2 blocked and request a valid server-side endpoint/profile; do not run another C handshake against a DNS-negative suffix.


## Historical suffix probe correction — 2026-12-25

[Run #51802408343](https://github.com/winpotatoaja/slowdnsC/actions/runs/51802408343) completed its job, but its IPv4-target filter was malformed and prevented all direct server apex/TXT/NULL requests from running. The log did establish that `sgt.vipreem.my.id` resolved to `129.226.95.101`, while the historical carrier suffix `ns-sgt.vipreem.my.id` itself returned NXDOMAIN through both public recursive resolvers. Because the direct query stage was skipped, that run did **not** prove whether the peer host still provides an Engine B DNS handler.

The candidate workflow was rewritten with a simple IPv4 filter and explicit direct queries against the historical peer host and any suffix A record. The corrected run is [#51805193884](https://github.com/winpotatoaja/slowdnsC/actions/runs/51805193884). The workflow is restored to `workflow_dispatch` only. Treat its direct authoritative/candidate DNS results as the deciding evidence; do not start the native C live session unless a valid carrier TXT/NULL answer is observed.


## Historical DNS candidate result — 2026-12-25

[Run #51805193884](https://github.com/winpotatoaja/slowdnsC/actions/runs/51805193884) successfully executed the corrected direct-DNS stage for the historical suffix `ns-sgt.vipreem.my.id`.

- The parent zone `vipreem.my.id` has healthy Cloudflare NS/SOA responses through both recursive resolvers.
- The historical peer hostname `sgt.vipreem.my.id` resolves to `129.226.95.101`.
- The suffix `ns-sgt.vipreem.my.id` returns NXDOMAIN for NS/A/SOA through both public resolvers.
- Direct queries to `129.226.95.101` return authoritative NXDOMAIN (AA flag) for the suffix NS/A/SOA apex checks.
- Direct AUTO-style TXT and NULL queries using fresh random 17-byte padded lowercase Base32 labels also return authoritative NXDOMAIN. Both public recursive resolvers return NXDOMAIN for their respective generated names.

This confirms that the old peer IP is reachable as a DNS responder, but it does not serve the expected DNS suffix or Engine B AUTO carrier data. The historical suffix is therefore not a viable replacement for `ns-hyper.sunekvpn.cc.cd`.

**Current M2 gate:** both known test suffixes (`ns-hyper.sunekvpn.cc.cd` and `ns-sgt.vipreem.my.id`) have now been ruled out by direct authoritative carrier queries. Do not repeat live probes or add another guessed suffix. Resume the native C live workflow only when a currently active Engine B profile supplies a valid `slowdns` suffix and matching `slowdnskey` public key, or when the owner restores one of the DNS services. No C source, QTYPE order, decoder, or Noise change is justified by these DNS results.


## Full 14-selector DNS diagnostic sweep — 2026-12-25

[Run #51807960512](https://github.com/winpotatoaja/slowdnsC/actions/runs/51807960512) completed successfully after the DNS diagnostic workflow was expanded to test all fourteen explicit Engine B selector mappings. It queried a fresh 17-byte random padded-lowercase-Base32 label under each historical suffix, one query per QTYPE, against the resolved peer IP and both public recursive resolvers.

Direct target results:

- `ns-hyper.sunekvpn.cc.cd` at `31.58.103.226`: 13 of 14 QTYPE probes returned authoritative `NXDOMAIN` (AA flag). The SVCB / TYPE64 probe timed out at the direct target. Its recursive comparisons returned NXDOMAIN.
- `ns-sgt.vipreem.my.id` at `129.226.95.101`: all 14 QTYPE probes returned authoritative `NXDOMAIN` (AA flag).

No probe produced a positive DNS answer or carrier RDATA. The direct authoritative outcomes do not identify a QTYPE-specific compatibility matrix: NXDOMAIN means the queried name is not being served as an existing name in that DNS service, independent of whether another QTYPE might be supported when the correct zone/handler exists. The single TYPE64 timeout is also not a positive carrier result and does not change that conclusion.

**Interpretation:** sweeping all fourteen QTYPEs does not repair either historical suffix and does not reveal a working alternative QTYPE. It would be incorrect to modify the official AUTO sequence, which reverse-engineering confirms is TXT then NULL, based on these negative DNS results. Keep all QTYPE mappings and C DNS response acceptance unchanged. Do not repeat this sweep against these unchanged endpoints.

The diagnostic workflow was restored to `workflow_dispatch` only after the run. No C source or production DNS behavior was changed. M2 remains blocked until a verified active Engine B profile supplies its current `slowdns` suffix and matching `slowdnskey`, or the DNS service owner restores a tested suffix/handler.


## Active-profile live workflow preparation — 2026-12-25

The live workflow `.github/workflows/engineb-c-live-smux-probe.yml` was changed in commit `c027b69045861b3a13adaa7b640ac32e503a7cee` to remove the hardcoded historical Hyper suffix and repository `SERVER_PUBKEY` dependency. It is now parameterized through manual `workflow_dispatch` inputs:

- `slowdns_suffix`: exact current `slowdns` value from the Engine B profile;
- `slowdnskey`: matching 64-hex-character server Noise public key;
- `noise_mode`: explicit `nk` or `kk`;
- `resolvers`: comma-separated DNS resolver list.

For KK mode, the workflow requires the operator-provided repository secret `ENGINEB_CLIENT_STATIC_KEY`. It writes that authorized client identity to a temporary owner-only file, passes only the file path to the C probe, and removes the file on exit. The workflow never extracts or reconstructs private identity material from the Android APK. It validates suffix and public-key formats, performs DNS preflight for the supplied suffix, then builds/runs the native C AUTO → Noise → smux/SSH-banner probe.

The workflow was fetched back from `main` after the commit and verified to contain `workflow_dispatch` only, with no `push` trigger, no hardcoded old suffix, and no dependency on the old `SERVER_PUBKEY` secret. This is workflow preparation only; **no live run was started**, because neither a verified active profile's `slowdns` suffix nor its matching `slowdnskey` has been supplied. M2 remains blocked at the external DNS/profile prerequisite. Do not run against either historical suffix again.


## Supplied Engine B profile live attempt — 2026-12-25

The operator supplied an Engine B SSH profile whose `slowdns` suffix is the historical `ns-sgt.vipreem.my.id` and whose `slowdnskey` is a 64-hex-character public key. The SSH password and username are not copied into this repository or workflow. A one-time workflow used only the supplied suffix and public server key to run the native C probe with AUTO and Noise NK: [Run #51810099393](https://github.com/winpotatoaja/slowdnsC/actions/runs/51810099393).

The one-time workflow file was removed from `main` immediately after the run was detected; the persistent parameterized live workflow remains `workflow_dispatch` only. At the time of this note, Run #51810099393 was still in progress, so no result is claimed. This profile uses a suffix already observed to return authoritative NXDOMAIN in the full 14-QTYPE sweep, so the expected first gate remains DNS AUTO discovery; inspect the run result before considering any C source change. The run uses NK only; if the server requires an app-lock KK client identity, that is a separate prerequisite and must be provided as an authorized operator-controlled key, never extracted from the APK.


## Supplied profile live C result — 2026-12-25

The supplied profile uses `slowdns=ns-sgt.vipreem.my.id` and a matching 64-hex `slowdnskey`. One native C run was executed with the exact suffix/key, resolver list `1.1.1.1,8.8.8.8`, AUTO and Noise NK: [Run #51810099393](https://github.com/winpotatoaja/slowdnsC/actions/runs/51810099393).

Results:

- Native `engineb-xq-probe` compiled successfully.
- AUTO TXT: `udp_send=16/16`, `rx=16`, `id_match=16`, `rcode3=16`, `ANCOUNT=0`; no candidate accepted.
- AUTO NULL: `udp_send=16/16`, `rx=16`, `id_match=16`, `rcode3=16`, `ANCOUNT=0`; no candidate accepted.
- AUTO stopped with `Engine B AUTO discovery timed out for TXT and NULL`. Noise NK was never started; no XQ session, Noise authentication, smux stream, or SSH banner was achieved.

This is consistent with the earlier direct authoritative 14-QTYPE sweep for the same suffix, where all fourteen query types returned authoritative NXDOMAIN. The run confirms the C client can send and receive correlated DNS responses through both configured resolver paths; it does not demonstrate an XQ/Noise implementation defect.

**Decision:** M2 remains blocked by the DNS service for the supplied suffix. Do not change the C QNAME, official AUTO TXT → NULL order, response decoder, Noise, XQ, or smux code to accept NXDOMAIN. Do not rerun this unchanged suffix. The DNS/service operator must restore the Engine B wildcard/carrier handler or provide a different currently active `slowdns` suffix together with its matching `slowdnskey`.

The run's one-time trigger workflow was deleted immediately after dispatch. The persistent parameterized live workflow remains manual-only. The roadmap was updated after this result; no C source was changed.


## Live workflow DNS eligibility guard — 2026-12-25

The persistent live workflow `.github/workflows/engineb-c-live-smux-probe.yml` was hardened in commits `bdff60738e45253e705de1ac9ae5c2614ba82963` and `0d70d758e034e3aaec71fd01b2382d734d4fc631`.

Before running the native C Noise/smux probe, its DNS preflight now requires at least one of TXT or NULL to return all of the following through a configured resolver:

- DNS RCODE `NOERROR`;
- exactly one answer;
- the answer owner exactly matches the generated AUTO QNAME (case-insensitive DNS comparison);
- the answer RR type matches the QTYPE queried;
- the response is not truncated.

If neither candidate meets that conservative eligibility check, the workflow exits before running the live C session. NXDOMAIN, SERVFAIL, timeout, empty answers, mismatched owner/type, and truncated replies therefore no longer cause a redundant Noise-stage attempt. This is a CI workflow guard only; it does not change C AUTO selection, DNS wire bytes, or response decoder behavior.

The workflow was fetched back from `main` and checked to retain `workflow_dispatch` only, with no `push` trigger. This change has not been run against a new profile because the only supplied suffix remains the one already proven DNS-negative. Do not trigger a fresh run for that unchanged suffix.

## Independent audit reconciliation and source fixes — 2026-12-25

A second-source Gemini audit was compared with the C implementation and the checked-in reverse-engineering artifacts.

**What is confirmed:** Run [#51810099393](https://github.com/winpotatoaja/slowdnsC/actions/runs/51810099393) receives correlated DNS replies, but both AUTO candidates return NXDOMAIN with no Answer RR. The C client stops before XQ/Noise. The recovered AUTO builder remains consistent with the source-level findings; there is still no Android PCAP proving byte-for-byte runtime parity.

**Important correction to the historical DNS interpretation:** the 2026-12-23 delegation artifact confirms a real referral for `ns-sgt.vipreem.my.id` to `sgt.vipreem.my.id`, with glue `129.226.95.101`. This target was not merely guessed from the SSH host A record. But the companion historical polling artifact reports zero XQ ACKs and zero authenticated Noise replies; empty payloads and the `dnstt.invalid` sentinel were not successful Engine B carrier traffic. It is therefore not valid to say the endpoint was proven to work with Engine B on December 23 and then broke on December 25. The current parent-authoritative referral still needs fresh verification.

**Three post-AUTO source risks have been corrected on main:**
- `7e49679f25f885ee04c8c01a40961f3c9e3552fd`: `smux_v2.c` writes all four bytes of 32-bit little-endian fields.
- `2d8b92c7d6798a8b7f51d59de7a80c52dee9cee0`: XQ control/SACK requests use `t->timeout_ms`, not a 150 ms constant.
- `1488997c2c5cc1a51b4fd800fa23d83c9cec9bcc`: the standalone C probe creates a process-local random three-byte `SC_DEVICE_TAG` if one is not supplied, matching the Android launcher construction.

These are not explanations for NXDOMAIN and have not yet been claimed as live-server fixes. The AUTO builder, TXT→NULL order, DNS decoder, and Noise prefix/body write boundary remain unchanged.

**Noise mode remains conditional:** the inspected Android v0.7.26 XQ path uses KK when its app-lock identity is present. The C probe supports KK only with an authorized client key and retains NK fallback as its current default. No APK private material will be extracted or embedded, and KK is not the cause of an AUTO-stage NXDOMAIN result.

**Next gate:** obtain a same-time packet capture of the working Android `com.oneftunnel.app` session and compare it with the C client on the same network and actual resolver path. Include the initial AUTO DNS exchange, any resolver/bootstrap traffic (including DoH/DoT if present), and first XQ exchange. Do not repeat the 14-QTYPE sweep or rerun the unchanged profile through the same Actions resolver set. M2 remains blocked before Noise until this path is understood or a fresh profile's carrier is independently verified.

## Integrated validation harness repair — 2026-12-25

The first Engine B C source-integrated validation [Run #51812623450](https://github.com/winpotatoaja/slowdnsC/actions/runs/51812623450) produced:
- Complete native Engine B XQ + Noise + smux runtime build: **PASS**.
- Integrated XQ runtime stress/lifecycle check: **PASS**.
- smux v2 C-to-reference-server interoperability step: **BLOCKED by test harness**, before any socket or smux frame exchange. The script attempted `cd ../Slow-Dns`, a legacy directory no longer present in this repository checkout.

The harness has been corrected without changing the C smux protocol:
- The smux reference server now has an isolated Go module under `tests/smuxref/`, pinned to `github.com/xtaci/smux v1.5.63`.
- `tests/run_smux_interop.sh` builds that reference directly from the isolated module; it no longer enters or depends on the removed legacy `Slow-Dns/` tree.
- The existing `tests/go.mod` for the independent Noise oracle was restored unchanged after identifying that it serves a separate reference test.
- The integrated validation workflow was temporarily triggered and then restored to `workflow_dispatch` only.

Corrected integrated validation: [Run #51813193448](https://github.com/winpotatoaja/slowdnsC/actions/runs/51813193448). It was detected as in progress; no result is claimed here. This remains a host-side reference test, not a live Engine B server interoperability result.

### smux reference harness follow-up — 2026-12-25

The first harness repair attempt [Run #51813193448](https://github.com/winpotatoaja/slowdnsC/actions/runs/51813193448) confirmed the legacy-directory dependency was removed and the isolated module dependency downloaded successfully. It then failed before the C client connected because the reference server's fixed TCP port 39282 was already in use.

The harness now obtains an ephemeral loopback TCP port from the operating system:
- Go reference server binds to `127.0.0.1:0` and prints the allocated port.
- The shell runner reads that port from the READY line.
- The C test reads `SMUX_TEST_PORT` instead of relying on a globally fixed port.
- The existing Noise oracle Go module remains unchanged and isolated.

The next integrated validation is [Run #51813486798](https://github.com/winpotatoaja/slowdnsC/actions/runs/51813486798). It was detected as in progress; no result is claimed. The workflow trigger has again been restored to `workflow_dispatch` only.

## Engine B AUTO padding mismatch — 2026-12-25

A direct server differential reported by Grok isolates the earlier C AUTO failure to the leftmost QNAME label:

- 17 random bytes encoded as 28 lowercase Base32 characters without padding: server responds NOERROR with one TXT answer (`RDATA 00`); NULL responds NOERROR with an empty RDATA.
- Appending four `=` characters to the same 28 data characters: server responds NXDOMAIN.
- A padded label is therefore not a valid probe for this active server, even though the earlier static reconstruction inferred it.

The earlier NXDOMAIN runs (#51807960512 and #51810099393) used padded QNAMEs. They established that those exact padded names were rejected; they did not establish that the zone/handler was dead. This corrects the earlier roadmap conclusion that the suffix was not serving Engine B carrier data.

**C change now applied:** `sd_xq_base32_encode_auto()` emits 28 lowercase Base32 characters with no `=`; the QNAME label-length octet is 28. The 17-byte input, first-two-byte big-endian DNS ID, TXT→NULL order, no-`0` discovery QNAME, RD/QD/QCLASS, and EDNS 1232 are unchanged. The DNS preflight workflows now generate the same unpadded form.

The DNS decoder already accepts the empty TXT string RDATA `00` and the empty NULL RDATA as successful zero-byte discovery results. AUTO selection does not require a nonempty XQ payload at this stage.

A deterministic regression test has been added for the exact 28-character output and the resulting DNS envelope. A source-integrated workflow now runs it alongside the Engine B runtime compile, XQ stress, and smux reference check. The next live C attempt must use the same current profile suffix/key and public resolvers, with NK initially; only after AUTO accepts should later XQ REJECT/Noise behavior be assessed as a separate stage. Do not run another 14-QTYPE sweep or treat an empty AUTO RDATA as failure.

### AUTO no-padding validation runs — 2026-12-25

- Integrated source validation [#51814331505](https://github.com/winpotatoaja/slowdnsC/actions/runs/51814331505) **PASSED**: native runtime build, deterministic AUTO query-byte regression, XQ runtime stress/lifecycle, and smux v2 C↔Go reference interoperability.
- The first authoritative A/B workflow attempt [#51814291844](https://github.com/winpotatoaja/slowdnsC/actions/runs/51814291844) is **not DNS evidence**: its temporary push-triggered run had no workflow-dispatch input values, leaving suffix and parent zone empty. Push-safe defaults were added; the corrected A/B run is [#51814504426](https://github.com/winpotatoaja/slowdnsC/actions/runs/51814504426).
- The corrected one-time live C probe is [#51814584238](https://github.com/winpotatoaja/slowdnsC/actions/runs/51814584238). It first checks padded/unpadded names through both public resolvers, then runs native C AUTO → XQ → Noise NK → smux/SSH banner. Both the corrected A/B and live C runs were detected after dispatch; no completion result is claimed in this note.
- One-time workflow files were removed after run detection. Persistent DNS discovery, live C probe, and integrated source-validation workflows remain manual-only.


## AUTO live-preflight parser correction — 2026-12-25

[Run #51815490478](https://github.com/winpotatoaja/slowdnsC/actions/runs/51815490478) built the native C runtime successfully and reached the DNS preflight. The live resolver responses included:
- 1.1.1.1 TXT: NOERROR, one matching answer.
- 1.1.1.1 NULL: NOERROR, one matching answer.
- 8.8.8.8 TXT: NOERROR, one matching answer.
- 8.8.8.8 NULL: SERVFAIL in that individual attempt.

The gate nevertheless exited before invoking the C probe. Its parser extracted `status` from the `;; ->>HEADER` line, then incorrectly attempted to extract `ANSWER` from that same line. `dig +comments` prints the `QUERY/ANSWER` counters on the separate `;; flags: ...; QUERY: ..., ANSWER: ...` line. The diagnostic string `answers=;; ->>HEADER<<- opcode: QUERY` exposed this parser bug. This run is not evidence of an AUTO, XQ, Noise, or smux failure; native live probing was skipped.

The one-time workflow preflight was corrected in commit `b1f941ba792c3e5ae17d626b5eb05c94c6b60ccc` to extract the answer count from the `QUERY:` line while retaining exact owner/type, NOERROR, single-answer, and non-truncated checks. It also uses the explicit resolver target form `dig @<resolver>`. The corrected one-time live run is [#51815723946](https://github.com/winpotatoaja/slowdnsC/actions/runs/51815723946).

At the time this note was written, Run #51815723946 had been detected and was still in progress; no completion or protocol result is claimed. Its one-time workflow file was removed from `main` after run detection. No persistent push trigger was added, and no Engine B C protocol source was changed for this preflight-only correction.


## First live XQ REJECT and authoritative single-path isolation — 2026-12-25

[Run #51815723946](https://github.com/winpotatoaja/slowdnsC/actions/runs/51815723946) is the first post-padding-correction attempt that passed AUTO and entered the native C XQ session.

Observed:
- Native Engine B C runtime compiled.
- AUTO selected TXT and accepted a valid zero-byte discovery response (`payload=0B`); this is successful discovery, not an empty XQ DATA packet.
- The run used two recursive resolvers and the default eight UDP sockets per resolver: 16 initial path sends.
- The C runtime received a mixture of three correlated DNS SERVFAIL responses and one correlated XQ packet with `flags=0x04` (REJECT), `counter=0`, `ack=0`, `data_len=0`.
- The runtime stopped on XQ REJECT while the Noise NK reader was waiting for the responder message. Noise authentication was not reached; smux and SSH were not started.

This is no longer an AUTO-padding or preflight-parser failure. It is a live XQ-stage rejection. The observed response does not by itself identify why the server rejected the request. In particular, it does not prove an NK/KK mismatch, because the client has not received a Noise responder message. No XQ packet builder, sequence, counter, Noise framing, carrier mask, or ClientID source change is justified from this response alone.

### Next isolation run

The next discriminator is [Run #51816593829](https://github.com/winpotatoaja/slowdnsC/actions/runs/51816593829): use the current parent-authoritative delegated endpoint `129.226.95.101:53` directly, with one persistent UDP path (`--paths 1`) and the same suffix/public server key, initially in NK mode. This removes recursive-resolver forwarding and the 16-path initial fanout from the prior run while holding the profile constant. The workflow first verifies an exact unpadded AUTO TXT/NULL response, then captures the direct DNS exchange to a one-day Actions artifact.

The first version of the one-time workflow failed before creating a job because it referenced `runner.temp` in job-level `env`; that invalid placement was corrected. The corrected run was detected and was in progress when this note was written. Both one-time workflow files were removed from `main` after run detection. No persistent `push` trigger remains. No C protocol source was changed for this isolation.


## Single-flight XQ REJECT correlation diagnostic — 2026-12-26

The next live diagnostic was prepared after the PCAP from [Run #51816593829](https://github.com/winpotatoaja/slowdnsC/actions/runs/51816593829) showed both initial DATA packets leaving C but no corresponding DNS response frames in the capture, while the C receive path logged a terminal XQ REJECT.

**Diagnostic-only runtime controls added in `Slow-Dns-C/src/xq_tunnel.c`:**

- `SC_XQ_SINGLE_FLIGHT=1` prevents a second new DATA sequence from being sent while an earlier DATA sequence remains outstanding. The next chunk is released only after cumulative ACK advances the sender. Retransmissions of the same outstanding sequence remain enabled.
- While single-flight mode has outstanding DATA, XQ control-only packets are withheld so a control packet cannot become an ambiguous REJECT trigger.
- `SC_XQ_TRACE=1` adds timestamped TX/RX diagnostics correlating DNS ID, path, connected UDP peer, XQ counter, flags, cumulative ACK, request DATA sequence, response DATA sequence, payload size and a short payload prefix. Unmatched and undersized receive datagrams are also reported.
- Both controls default to disabled. Normal runtime scheduling and packet format remain unchanged when the environment variables are absent.

**One integrated live run started:** [Run #51821465397](https://github.com/winpotatoaja/slowdnsC/actions/runs/51821465397).

The one-time workflow uses the same direct authoritative endpoint and supplied Engine B profile as the prior run, one UDP path, and NK baseline. Its capture filter is widened to all UDP port 53 traffic on `any`, rather than restricting the peer address. It retains the PCAP, decoded tcpdump output, and tcpdump capture/drop statistics as an Actions artifact.

The job was confirmed created and in progress before the temporary push-trigger workflow was deleted from `main` in commit `9fb2d9c07cb0cbdff428eaffdaf4efd20fd9222e`. No persistent push trigger remains. The live result is pending; do not infer whether seq=0 or seq=1 is rejected until the log and PCAP are reviewed.

**Interpretation criteria:**
- REJECT correlated with request sequence 0: the server rejects the two-byte Noise length prefix / initial XQ DATA before the Noise body is sent.
- A valid response cumulatively ACKs sequence 0, followed by a transmitted sequence 1 and REJECT correlated with sequence 1: the failure begins after the Noise message 1 payload is delivered; NK versus KK/app-lock remains a candidate, not a proven cause.
- No matched response, repeated seq=0 retransmissions, and handshake timeout: the first DATA was not acknowledged in the single-flight window; the prior coalesced two-packet run cannot tell whether the server waits for the body or rejects the prefix.
- If C reports a correlated response but the widened PCAP still has no inbound frame, inspect the captured packet/drop statistics and socket diagnostics before changing protocol code.

No packet codec, Noise implementation, Android identity, legacy Go code, or production default behavior was changed for this experiment.


### Single-flight live result — 2026-12-25

[Run #51821465397](https://github.com/winpotatoaja/slowdnsC/actions/runs/51821465397) completed its diagnostic job with the expected nonzero probe result after reaching the live server. The build and AUTO preflight passed; the XQ trace now distinguishes the two initial DATA writes:

- AUTO TXT succeeded with a zero-byte discovery answer.
- DATA `seq=0`, DNS ID `1`, counter `1`, payload length 2 (`00 30`) was sent.
- The authoritative response for DNS ID `1` was accepted as XQ flags `0x00`, cumulative ACK `1`, confirming the prefix DATA sequence 0 was acknowledged.
- Only after that ACK did C send DATA `seq=1`, DNS ID `2`, counter `2`, payload length 48 (Noise message 1).
- No correlated receive event for DNS ID `2` was logged. About 903 ms later the native tail-probe logic retransmitted the same DATA sequence `1` using DNS ID `3`, counter `3`.
- The C receive path then processed a DNS response from its connected peer `129.226.95.101:53`, DNS ID `3`, with XQ flags `0x04` REJECT, correlated to request sequence `1`.

**Conclusion:** sequence 0 is not rejected. The terminal REJECT is correlated to the retry/tail-probe request for sequence 1 after the 48-byte Noise message 1 had been sent. The current evidence moves the leading candidate toward the Noise message/pattern/identity or the handling of the retransmitted sequence 1; it still does not prove that the cryptographic authentication itself caused REJECT. The first DNS ID 2 request has no correlated response in the C log, so do not claim the first sequence-1 attempt was explicitly rejected.

The expanded PCAP still omits the later retry and REJECT frames even though C logs the received DNS ID 3 response. The tcpdump summary reports 14 packets received by filter and 0 packets dropped by kernel, while the saved PCAP has 10 frames (five duplicated packet observations across `any`). The C trace includes the peer and matching DNS ID, so an alternate response source is not supported by this evidence. The capture completeness issue remains unresolved; inspect the tcpdump shutdown/capture path separately, without holding up protocol-level interpretation from the receive trace.

**Next discriminator:** capture one successful session from the official Android app using the working profile and compare it with this C trace. Follow [ENGINEB-ANDROID-SESSION-CAPTURE.md](ENGINEB-ANDROID-SESSION-CAPTURE.md): capture only the phone's UDP/53 traffic at the OpenWrt LAN bridge, not `any`, so the PCAP avoids duplicate observations across interfaces. Compare the actual AUTO and first XQ request/response, including DNS ID, destination, ClientID, XQ counter/sequence, ACK and retransmission behavior. Do not request a client private key from the SSH profile, do not reuse `SERVER_PUBKEY` as a client secret, and do not change the XQ codec or make KK the C default without new wire evidence.


### Noise identity and profile-key correction — 2026-12-26

The proposed authorized-KK follow-up [Run #51822117021](https://github.com/winpotatoaja/slowdnsC/actions/runs/51822117021) was invalidly gated on a repository secret named `ENGINEB_CLIENT_STATIC_KEY`. The supplied Engine B SSH profile does not contain a client private key, and that value is not derivable from `slowdnskey`. The job failed at its secret-presence check before the C build, AUTO preflight, or any DNS/XQ transmission. It provides **no evidence** about the live server's KK behavior.

The identity roles are now stated explicitly:

- `SERVER_PUBKEY` is the 32-byte responder static **public** key represented as 64 hexadecimal characters. It is the existing repository Actions secret and is sufficient as the key input for the profile-only Noise_NK client.
- The app-lock Noise_KK path in the inspected 1FTunnel v0.7.26 build uses a separate app-wide Curve25519 client identity baked into the Android native app. It is not a field in the SSH profile and is not `SERVER_PUBKEY`.
- The C KK API remains a generic optional API for a caller that already has the exact authorized client identity through a separate legitimate source. Do not request that the user invent a profile field, rename `SERVER_PUBKEY`, or copy the server public key into the client-private-key slot.
- Do not extract or reconstruct the APK's embedded private identity. Without a matching authorized client identity, the standalone C client cannot claim to reproduce the APK's KK app-lock handshake.

The profile-only manual C workflow was corrected in commit [`60b5569`](https://github.com/winpotatoaja/slowdnsC/commit/60b5569f71116a8759107cf320c01c2523c1902b): it reads the existing `SERVER_PUBKEY` Actions secret and runs Noise_NK without asking for a client private-key secret. It remains `workflow_dispatch` only. This is a diagnostic of the profile-only/NK compatibility path, not a claim that every Engine B server accepts NK.

The earlier live single-flight result [Run #51821465397](https://github.com/winpotatoaja/slowdnsC/actions/runs/51821465397) remains the only relevant live evidence: AUTO succeeded, seq=0 prefix DATA was ACKed, then the 48-byte Noise message body at seq=1 had no correlated response on its first request and the retry was answered with XQ REJECT. That does **not** prove the server requires KK; pattern/identity mismatch and XQ handling of the seq=1 body/retransmission remain possible explanations.

**Next evidence gate:** obtain the Android capture using [ENGINEB-ANDROID-SESSION-CAPTURE.md](ENGINEB-ANDROID-SESSION-CAPTURE.md), then compare the first DNS/XQ exchange against the C artifact. The capture should establish the real resolver/destination, DNS envelope, XQ ClientID and initial ACK/sequence behavior. Keep the C profile-only path on NK while this evidence is pending. No client-private-key secret is expected from the profile, and the APK's embedded app identity is not extracted or reconstructed.



### C-side PCAP review and Android comparison procedure — 2026-12-26

The saved artifact from [Run #51821465397](https://github.com/winpotatoaja/slowdnsC/actions/runs/51821465397) was downloaded and re-opened for an independent frame-level review:

- The AUTO TXT request reached `129.226.95.101:53` and received a successful one-answer TXT response with an empty TXT string.
- The first XQ request carried DNS ID 1. Its response contained the three-byte XQ ACK packet `00 00 01`: flags `0x00`, cumulative ACK `1`. This independently matches the C trace's acceptance of DATA seq=0.
- The next request (DNS ID 2) carried the 48-byte first Noise message body as XQ DATA seq=1, using the two-label Base32 carrier QNAME followed by the `0` label. No response for this request is present in the saved PCAP.
- The capture used Linux cooked capture on interface `any`: 10 frames were saved, representing five unique packet observations duplicated across interfaces. tcpdump reported zero kernel drops. The retry/REJECT reported by C is still absent from the PCAP, so this capture is not a complete record of the response path.

A focused Android capture procedure is committed in [ENGINEB-ANDROID-SESSION-CAPTURE.md](ENGINEB-ANDROID-SESSION-CAPTURE.md). It captures only the selected phone's UDP/53 traffic on its actual OpenWrt LAN bridge, uses `-U` to flush packets, and avoids the duplicate-interface artifact from `any`.

**Current hold point:** no additional C live retry is justified until one successful Android session capture is available. Compare the first AUTO and XQ exchanges before making packet, timing, identity-selection or retransmission changes. No new unit-test loop is planned.


### Android QEMU environment established — 2026-12-26

Android API 35 / Google APIs x86_64 QEMU was booted successfully in GitHub Actions [Run #51881063927](https://github.com/winpotatoaja/slowdnsC/actions/runs/51881063927). The runner exposed `/dev/kvm`; ADB reached `sys.boot_completed=1`; emulator properties reported Android 15, SDK 35, and ABI list `x86_64,arm64-v8a`. The DNS capture process saved 64 packets with zero kernel drops, and the workflow uploaded artifact [`engineb-android-qemu-diagnostics`](https://github.com/winpotatoaja/slowdnsC/actions/runs/51881063927) (artifact expires 2026-12-29).

This first run was intentionally a QEMU boot validation. No APK URL was supplied, so `com.oneftunnel.app` was not installed; the package dump explicitly returned `Unable to find package`. The captured DNS consists of Android emulator first-boot Google service lookups, not Engine B carrier traffic. Do not interpret it as an Engine B protocol run.

The checked-in APK `Engine-B.apk` in the Library has SHA-256 `518d5ff51d47542d7cb7f44f6ba9426aafcddcfb858ebb7954eec5c227214819`, package `com.oneftunnel.app`, and native ABI directories `arm64-v8a` and `armeabi-v7a`. The emulator reports `arm64-v8a` in its supported ABI list, but package installation and native library loading have not yet been verified.

The workflow now has an optional `apk_url` manual input. It accepts a direct HTTPS APK download URL, verifies the exact SHA-256 above, installs the app, checks its package path and launches it. A landing page that returns HTML is not a direct APK URL and will be rejected by the checksum gate. The next required input is a direct downloadable URL to the already-known APK; do not weaken the SHA-256 check or substitute a different APK. Once installed, import the working test profile through a secure mechanism and capture the app's DNS exchange. No profile credentials or client private identity are embedded in the workflow.

### Handshake-only Android capture correction — 2026-12-26

The earlier Android capture procedure incorrectly required a fully successful connection and a visible CONNECTED indicator. That requirement is too strict for M2 and conflates Noise handshake validation with SSH account authentication.

**An active SSH account is not required for M2.** The existing profile may be used even when its SSH credentials are expired, provided the app/server still allow the DNS carrier and XQ/Noise exchange to begin. Capture one app connection attempt through the first DNS/XQ/Noise exchange; a later SSH authentication/expiry failure is acceptable evidence for M2. Conversely, an app error before XQ DATA/Noise begins does not prove anything about the Noise handshake.

The Android capture guide now explicitly:
- stops at the first failure/expiry/disconnect rather than waiting for CONNECTED;
- preserves DNS/DoT packets and app logs;
- distinguishes carrier startup, XQ exchange, Noise authentication, smux and SSH outcomes;
- treats CONNECTED and SSH login as out-of-scope for the M2 evidence gate.

The Android QEMU capture script now returns a completed capture result when it records the profile's SlowDNS traffic even if no CONNECTED indicator appears. If no SlowDNS name is observed, it still preserves and uploads the diagnostic artifact, but labels the result as no carrier name observed rather than claiming tunnel success.

**Superseded next action:** the hosted native ARM64 Android Emulator workflow was attempted in [Run #51921397885](https://github.com/winpotatoaja/slowdnsC/actions/runs/51921397885), but the Linux ARM64 runner does not provide the emulator host package. Do not retry that combination. The current next action is one handshake-only capture from the actual Android device through the OpenWrt gateway, following [ENGINEB-ANDROID-SESSION-CAPTURE.md](ENGINEB-ANDROID-SESSION-CAPTURE.md). Compare its first XQ/Noise exchange with [Run #51821465397](https://github.com/winpotatoaja/slowdnsC/actions/runs/51821465397) before changing C packet bytes, Noise defaults, QTYPE behavior, or SSH code.

### Native ARM64 Android-emulator runner limitation — 2026-12-26

[Run #51921397885](https://github.com/winpotatoaja/slowdnsC/actions/runs/51921397885) failed before Android Emulator setup completed. The ubuntu-24.04-arm runner reported host_arch=aarch64 but no /dev/kvm. During reactivecircus/android-emulator-runner configuration, sdkmanager --install emulator returned "Failed to find package 'emulator'"; the action then failed while trying to invoke its undefined Android SDK platform-tools path.

The upload artifact (340 bytes) contains only host-kvm-info.txt. The Android diagnostic script never ran: no Android guest boot, APK installation, profile import, app launch, DNS capture, or XQ/Noise packet was produced. This run is an infrastructure/package-availability failure, **not** a protocol or account result.

Do not retry the same ubuntu-24.04-arm + Android Emulator Runner combination. The runner action's current documentation supports selecting an arm64-v8a system image, but that does not imply the Android Emulator host executable is available for Linux ARM64; the upstream action discussion explicitly notes Linux ARM runners lack the emulator package. See [ReactiveCircus/android-emulator-runner issue #458](https://github.com/ReactiveCircus/android-emulator-runner/issues/458).

**Revised immediate next action:** capture one attempt from the actual Android device on the OpenWrt gateway using [ENGINEB-ANDROID-SESSION-CAPTURE.md](ENGINEB-ANDROID-SESSION-CAPTURE.md). This avoids both the x86_64 ARM translation crash observed previously and the unavailable Linux ARM64 emulator host package. Use the already-updated handshake-only rule: SSH login/CONNECTED is not required; retain the first DNS/XQ/Noise traffic up to the app's expiry/failure outcome. Until that PCAP is available, do not change the C XQ, DNS, or Noise wire behavior.

### Workflow distinction correction — 2026-12-26

The Android emulator workflow failure above refers only to `.github/workflows/engineb-android-arm64-native.yml` (Run #4, 51921397885). It must not be confused with the separate, already-working `.github/workflows/engineb-arm64-bionic-native-check.yml`.

The native ARM64 Bionic workflow has two successful completed runs:
- [Run #20](https://github.com/winpotatoaja/slowdnsC/actions/runs/51917604551)
- [Run #21](https://github.com/winpotatoaja/slowdnsC/actions/runs/51918725144)

Run #21 completed both jobs successfully: it extracted the Android 16 ARM64 Bionic runtime and executed the exact ARM64 `libdnstt.so` on a native `aarch64` CPU without NDK translation. The artifact confirms the expected APK and native-library SHA-256 values. Therefore the Bionic runtime/ELF execution workflow is established and remains the correct native-binary diagnostic lane.

**Important distinction:** workflow/job success means the diagnostic completed successfully; it does not mean the Engine B handshake completed. The five direct probes in Run #21 all reached the application-level `1FTunnel authorization failed` guard (exit code 1), before CLI help/startup, DNS, XQ or Noise network traffic. The current unresolved boundary is thus the binary's expected Android app authorization/runtime context, not ARM64 execution, linker loading, or account expiry.

The Run #4 Android Emulator failure does not invalidate the Bionic workflow and is not a reason to abandon it. Do not ask for a new device PCAP as the immediate next step. Continue analyzing the successful Run #21 Bionic artifact and the exact authorization/init path; use an actual Android process capture only if required to establish runtime values that static ARM64 inspection cannot provide. Keep the C transport unchanged until the handshake boundary is understood.



### Run #21 static ARM64 authorization and NK/KK selection trace — 2026-12-26

The successful native ARM64 Bionic artifact from [Run #51918725144](https://github.com/winpotatoaja/slowdnsC/actions/runs/51918725144) was inspected at the ARM64 control-flow and ELF-data level. The APK and `libdnstt.so` hashes match the expected inputs recorded for the run. All five direct probes exited with code 1 and printed `1FTunnel authorization failed`; no CLI startup, DNS request, XQ exchange or Noise handshake occurred.

**Authorization/init path established:**

1. `main.main` checks the slice length at VA `0x8f6c38` for exactly 32, then checks the slice length at VA `0x85b108` for exactly 32. The latter is preinitialized to length/capacity 32 in the ELF data segment. The former resides in `.bss` and is empty in the native Bionic runner.
2. `noise.init.0` first calls `noise.scOwnsSandbox`. Its observed checks include UID >= 10000 and a path returned by the executable-associated path helper whose prefix must be `/mnt/expand/`. Failure returns before the app identity is initialized.
3. If the sandbox check succeeds, `noise.init.0` calls `noise.scHostCertAccepted`, which obtains the app certificate digest and runs the signer matcher. The matcher requires a 64-character hexadecimal digest and compares the decoded 32-byte value with the expected signer value. No digest or private identity material is recorded here.
4. Only after those guards pass does the init routine call the obfuscated reconstruction helper, verify a 32-byte result, combine it with the configured mask data, and set the first global slice length to 32. The private identity itself is deliberately not decoded or reproduced.

**Noise pattern selection established from ELF relocations and the `noise.NewClient` function:**

- The static object at VA `0x8600a0` has a relocation to the string `NK` and is the default handshake template copied by `noise.NewClient`.
- The object at VA `0x860100` has a relocation to the string `KK`. When the function's pattern-selection flag is set, the KK template is copied instead.
- `noise.scClientStaticKeypair` is called during client construction. The exact higher-level producer/meaning of the selection flag still requires caller-path tracing; do not assume it is automatically equivalent to a particular user profile field until that path is mapped.
- After constructing the handshake state, the function enters Noise `WriteMessage` and `ReadMessage` paths. Those code paths are not reached in Run #21 because `main.main` exits first.

**Evidence boundary:** this proves that this Engine B build has both NK and KK templates and a conditional selector, and explains why the Bionic runner's authorization error is local to app initialization. It does not prove which pattern a particular real session selects, does not produce an authenticated Noise response, and does not change the interpretation of live Run #51821465397. Keep the C transport and current NK default unchanged until the selection caller and live wire evidence justify a change.

**Next task:** trace the flag producer at the call sites of `noise.NewClient` and finish classifying the app-identity initialization conditions without exposing or bypassing protected key material.


### Run #21 NK/KK selector dataflow — 2026-12-26

A focused control-flow trace closed the selector's immediate caller ambiguity:

1. `noise.NewClient` calls `noise.scClientStaticKeypair` at VA `0x6e8888`. It saves the helper's returned values and tests the helper's availability result at VA `0x6e88b8`.
2. `noise.scClientStaticKeypair` reads an internal atomic availability flag at VA `0x921050`. If the flag or required identity-buffer metadata is absent, it returns an empty result and an unavailable status. On its success path, it returns the available status.
3. The status is consumed directly by `noise.NewClient`: unavailable leaves the previously copied default template (`NK`) intact; available copies the alternate template whose pattern string is `KK`.
4. The runtime call sites in `main.run` and `main.xqDial` prepare this availability state from the initialized identity state. Thus KK selection is a consequence of app static-identity availability, not a profile switch and not the server public key in `slowdnskey`.

No private key bytes, signer digest, or obfuscated reconstruction output were decoded or recorded. This result identifies the selector's dataflow without disclosing or bypassing the app-lock identity.

**Evidence boundary:** it proves the binary's control-flow rule for choosing NK versus KK. It does not prove which branch an actual authorized app session takes, nor does it provide a live Noise response. Run #21 still stops at the local authorization guard; the C result in Run #51821465397 remains the only relevant live server exchange so far.


### Run #21 selector trace and authorized Android install-context follow-up — 2026-12-26

The selector trace is complete at the control-flow level: `noise.NewClient` calls `noise.scClientStaticKeypair`; helper success selects KK, while no available client static keypair leaves NK selected. No private identity bytes were extracted. The per-session branch and server response remain unobserved because Run #21 stopped before application startup.

To test the remaining legitimate Android runtime context, the manual workflow `.github/workflows/engineb-android-qemu.yml` and its script were updated:

- create a private adopted volume using Android's `sm` storage manager;
- install the official SHA-256-pinned APK directly to that volume, or use Package Manager's `move-package` operation;
- verify `pm path com.oneftunnel.app` begins with `/mnt/expand/` before launching the app;
- stop before launch and report an explicit failure if the adopted path is not achieved;
- retain the existing ABI/native-bridge and DNS/XQ/Noise diagnostics.

Commits: script setup `6ef89fec229a67bb5b349b33509a750a314d4740`; workflow label `16feecd60e2569e74a5af218fe05b7fd0d4e799c`; explicit adopted-path verification `64c934234b7dc29f48594f83f74acc50df1fc26c`.

This is an environment-validation change only. No C protocol code, XQ framing, QTYPE, Noise implementation/default, SSH credentials, or APK binary was modified. The workflow has not yet been validated by a run; its first execution must establish whether the emulator exposes adoptable storage and whether the app's ARM64 native library runs in that x86_64 guest.


### Run #24 adopted-storage failure and virtual-disk correction — 2026-12-26

[Run #24](https://github.com/winpotatoaja/slowdnsC/actions/runs/51923266816) booted Android 16 API 36 x86_64 successfully, downloaded the official 1FTunnel v0.7.26 build 152 APK and verified its expected SHA-256. The diagnostic then stopped before APK installation or app launch because `sm list-disks` returned no disks. The log explicitly reports `adoptable_storage_result=no_adoptable_disk`; no profile, DNS, XQ or Noise activity occurred. This is an emulator storage-provisioning failure, not an app, account or protocol result.

The omission was identified: `sm set-force-adoptable true` only enables adoptable storage policy; the emulator virtual disk itself must also be enabled. Android's Storage Manager command implementation exposes `sm set-virtual-disk true` and maps it to `DEBUG_VIRTUAL_DISK` (AOSP `Sm.java`, `runSetVirtualDisk`). The diagnostic script now enables this flag before enumerating disks, polls for a disk, and records the virtual-disk property, adoptable capability and disk list if provisioning still fails.

Script correction commit: `975d00e78522e3f133b28dc22d9ce85befea4aa3`. No C protocol code, XQ framing, QTYPE, Noise behavior or account data changed. The next run must first demonstrate a disk in `sm list-disks`; only then can the adopted-volume and APK-path checks continue.


### Run #25 adopted storage passed; native backup import path corrected — 2026-12-26

[Run #25](https://github.com/winpotatoaja/slowdnsC/actions/runs/51936062080) completed the Android storage and package-install portions successfully:

- Android 16 / API 36 x86_64 QEMU booted.
- The official APK SHA-256 matched the expected build 152 hash.
- `sm has-adoptable=true`, `persist.sys.virtual_disk=true`, and `vold.has_adoptable=1`; `sm list-disks` returned `disk:7,432`.
- `sm list-volumes all` showed the adopted `private:7,434` volume mounted with UUID `d1db9bd0-a2d6-4d38-a1ff-c89108fbc4af`.
- The initial `adb install -s` attempt is unsupported by this Android Package Manager (`Unknown option -s`); the fallback normal install plus `pm move-package` succeeded.
- `pm path com.oneftunnel.app` verified the official APK under `/mnt/expand/`. Package metadata reports `primaryCpuAbi=arm64-v8a`, `native_bridge=libndk_translation.so`, and the exact ARM64 `libdnstt.so` SHA-256 matches Run #21.

**Why the workflow still failed:** exit code 13 was the script's own `profile_not_found_in_app_storage` check. The UI snapshots show the app remained at Home with `Belum ada config`; its internal log only contained app/device startup metadata. The prior script copied the backup into the app-private directory and sent an explicit `MainActivity ACTION_VIEW` with a config MIME type. The activity opened, but it did not import the backup. Therefore Run #25 produced no profile selection, no Connect action, and no DNS/XQ/Noise traffic. This is an automation/import-path issue, not an expired SSH account or protocol result.

**APK evidence used to correct the import path:** the exact stored APK SHA-256 was verified locally against the run's expected SHA-256. Its DEX string table contains the app resource IDs `nav_config` and `importFileButton`, the user-facing `Import File` / `Impor File` labels, the documented `Download/1FTunnel/` folder, the Android `GET_CONTENT` and `OPEN_DOCUMENT` actions, and the backup MIME type `application/x-1ftunnel-backup`. The automation now places the `.1ftnl` backup in `/sdcard/Download/1FTunnel/` and opens it through the app's own Config → Import File flow, rather than inventing a MainActivity intent. The Config screen's action group is collapsed by default, so the script first expands `configActionsToggleButton` before looking for `importFileButton`. UI snapshots are retained for the Config screen, expanded actions, document picker and import result.

Script correction commit: `ae3edb81f26445fe90a6eaf25e328d34fc490dce`. No C source, XQ framing, DNS QTYPE, Noise defaults, or server account data changed.


The revised import automation now stages `bansos5.1ftnl` in `/sdcard/Download/1FTunnel/`, opens the app's own Config tab, selects the `importFileButton`, then uses the Android document picker to select Downloads → 1FTunnel → the backup. It handles the common picker variants where Downloads is visible immediately or hidden behind the DocumentsUI roots/navigation drawer. It records snapshots for the Config screen, picker, Downloads folder, app folder, selected file and import result. The earlier `ACTION_VIEW` import path and private-app-directory staging have been removed. The workflow's existing first step runs `bash -n` before starting QEMU.


### Run #26 Config actions visibility failure — 2026-12-26

[Run #26](https://github.com/winpotatoaja/slowdnsC/actions/runs/51937544183) passed adopted storage, official APK installation and `/mnt/expand/` path verification. The backup was staged at `/sdcard/Download/1FTunnel/bansos5.1ftnl` and its SHA-256 matched the repository copy. The workflow opened the Config tab successfully but exited at code 19 because it searched for `importFileButton` before expanding the collapsed Config actions section.

The artifact's `config-before-import.xml` proves the exact state: the Config UI contains a visible, clickable `configActionsToggleButton` labelled “Aksi Config”; the import control is not yet in the accessibility tree because the actions section is collapsed. This is a UI automation ordering error—not a backup/password, account, DNS, XQ or Noise failure.

Correction in script commit `1aa8148f4d5324be4a9bb04f6e6dbe74fe3e9ab9`: after opening Config, check for `importFileButton`; if absent and `configActionsToggleButton` exists, tap the toggle, capture `config-actions-expanded.xml`, and only then validate and tap Import File. The change is confined to the official app UI path. No C source, XQ framing, QTYPE, Noise code/default or server account was changed. The next integrated run must confirm the Import File button becomes visible after the expansion and proceed through file selection/import before attempting Connect.


### Run #27 DocumentsUI roots tap failure and coordinate-based correction — 2026-12-26

[Run #27](https://github.com/winpotatoaja/slowdnsC/actions/runs/51938730694) passed the same Android adopted-storage and APK installation gates as Runs #25–#26. The official APK path was verified under `/mnt/expand/`. The app's Config tab opened, the collapsed Aksi Config section expanded, and `importFileButton` opened Android DocumentsUI successfully.

**Exact failure:** the script opened the DocumentsUI roots drawer using the toolbar's clickable "Show roots" action, then tried `ui_tap label Downloads`. In `import-picker-roots.xml`, the Downloads label is a TextView at bounds `[176,648][748,701]`; its direct parent is a LinearLayout and its ancestors up to the ListView are all reported `clickable=false`. The generic `ui_tap` deliberately climbs until it finds a clickable ancestor, so it correctly refused to tap this row. The same representation may apply to the Downloads subfolder and document row. The backup itself was staged and SHA-256 checked; the picker showed the Downloads root. This is not a missing file or app-import rejection.

**Correction:** script commit `21e67aece0f919690ea7e498fbf0d7e` adds `ui_tap_text_node`, which finds an exact visible text/content-description node, parses its bounds and taps the node's center without relying on the accessibility clickable flag. The parser was corrected in commit `f7d85d2ae8b308e04e13915fdffce9281717924f` and validated against the captured Run #27 XML: Downloads center is exactly `(462,674)`. The helper is used for Downloads/Download, the `1FTunnel` folder, and `bansos5.1ftnl`; ordinary app buttons continue to use the safer clickable-ancestor helper.

No C source, XQ framing, QTYPE, Noise implementation/default, app authorization guard, or server credentials changed. Run #27 never selected the backup and generated no Engine B DNS/XQ/Noise traffic.


### Run #28 official import succeeded; x86_64 native-executable linker blocked — 2026-12-26

[Run #28](https://github.com/winpotatoaja/slowdnsC/actions/runs/51939347244) is the first run to complete profile import and launch the official app's Connect flow. The Android adopted private volume and `/mnt/expand/` package path were verified; Config → Aksi Config → Import File → Downloads → 1FTunnel → `bansos5.1ftnl` succeeded; the profile appeared in the Config list and the app's Connect action was invoked.

**No Engine B handshake occurred.** The app's internal log records SlowDNS auto resolver initialization, then `WARN SlowDNS engine exited before connecting (exit code 1)` for every fallback carrier mode, followed by `WARN SlowDNS belum merespons`. The screen's dedicated `headerStatusText` is `Sambung Ulang`, not `Terhubung`; the Connect button label `Putuskan` only means the VPN/reconnect attempt is active. The previous automation treated `Putuskan`/ `Disconnect` as connected and was therefore wrong. Script commit `e3f3c09120ca912edc44d59528507f514e2b96a3` fixes this by reading only `headerStatusText` and cross-checking the app's engine-failure log.

**ELF/linker cause established:** the exact APK ARM64 native executable was pulled from the adopted install and its SHA-256 again matches Run #21 (`d4159e146a04cf8a9f1efa06efdcb41b6194effa30b1c8ecfb0e0db62c6c6527`). `readelf` identifies interpreter `/system/bin/linker64` and dependencies `liblog.so`, `libdl.so`, `libc.so`. The Android 16 x86_64 guest advertises `abi_list=x86_64,arm64-v8a`, selects `primaryCpuAbi=arm64-v8a`, and has `native_bridge=libndk_translation.so`. On each child execution the native-bridge binfmt runner starts, but the linker terminates with `CANNOT LINK EXECUTABLE ... /system/lib64/liblog.so is for EM_X86_64 (62) instead of EM_AARCH64 (183)`. This is why no Engine B QNAME appears in the PCAP. The result is a guest ABI/native-bridge limitation, not expired credentials, carrier construction, XQ or Noise rejection.

The next workflow change is to use an ARM64 Android 16 Google APIs system image on the x86_64 host with software TCG emulation. ReactiveCircus' action supports the `arm64-v8a` image setting (see its [action definition](https://github.com/ReactiveCircus/android-emulator-runner/blob/a421e43855164a8197daf9d8d40fe71c6996bb0d/action.yml)); Android documents software acceleration mode `-accel off` as very slow and gated by `ANDROID_I_WANT_MY_TCG=yes` ([Android Emulator command-line docs](https://developer.android.com/studio/run/emulator-commandline#accel)). The updated workflow uses this mode and extends its timeout to accommodate slow guest boot. Verify `ro.product.cpu.abilist` and `ro.dalvik.vm.native.bridge` before interpreting its native-process or packet capture.

No C source, DNS QTYPE, XQ framing, Noise default, server public key, SSH credentials, app signer check or app-private identity was changed. Run #28 generated no Engine B DNS/XQ/Noise traffic.


Follow-up implementation commits for the next ARM64-guest attempt:
- Workflow switches to `arch: arm64-v8a`, uses `disable-linux-hw-accel: "true"` (the action appends `-accel off`), sets `ANDROID_I_WANT_MY_TCG=yes`, and extends the run/boot timeouts: `82a44cd679f98776f273a71d40ac2c83f9e7d01e`.
- Script now validates `ro.product.cpu.abilist` includes `arm64-v8a`, excludes `x86_64`, and `ro.dalvik.vm.native.bridge` is empty/0 before continuing: `42264efcbf01f1e56d6678ef24c3da9db8e4d897`.
- The connection-state parser no longer treats the Connect button's `Putuskan` label as connected: `e3f3c09120ca912edc44d59528507f514e2b96a3`.

The next run is an end-to-end environment attempt, not a unit test. If TCG cannot boot in the hosted runner timeout, record that infrastructure limitation and do not interpret it as failure of the Engine B protocol.


## Run #29 — ADB device tidak muncul saat boot ARM64 TCG

- Run #29 (51940383964) mencapai langkah Run Android Emulator (QEMU), tetapi ADB terus melaporkan device 'emulator-5554' not found. Job belum mencapai script diagnostik, sehingga tidak ada hasil import profil, app launch, DNS, XQ, atau Noise.
- Pesan ADB tersebut adalah gejala bahwa emulator belum membuat/menyediakan device serial; bukan hasil autentikasi akun.
- Kandidat penyebab yang layak diperiksa ialah kegagalan pembuatan userdata partition akibat ruang disk runner. Ada laporan upstream dengan pola ADB yang sama: log fatal menyebut ruang tidak cukup untuk userdata partition ketika disk-size 8G; pengurangan ke 6G mengatasi kasus tersebut. Ini analogi, belum konfirmasi penyebab spesifik Run #29.
- Workflow diperbarui pada commit 0a29821cf8fd2f45da944bd9a7a5fadede162400: disk-size AVD diturunkan dari 8G menjadi 6G dan ditambahkan pengukuran kapasitas filesystem/inode serta ukuran direktori SDK sebelum emulator dimulai.
- Perubahan tersebut hanya menyentuh infrastruktur emulator. Tidak ada perubahan protokol SlowDNS-C, XQ, Noise, atau smux. Ukuran userdata AVD juga terpisah dari disk virtual yang diadopsi untuk storage privat aplikasi.
- Setelah percobaan baru, periksa log emulator sebelum baris ADB pertama untuk memastikan apakah ada pesan FATAL terkait ruang, kegagalan TCG, atau penyebab lain. Jangan klasifikasikan ini sebagai akun expired.


## Run #29–#30 — Menghentikan ARM64 guest di host x86_64

- Run #29 dan Run #30 sama-sama gagal mencapai tahap ADB: runner action terus mengulang `adb -s emulator-5554 shell getprop sys.boot_completed` dengan `device not found`. Run #29 dihentikan/cancelled; Run #30 masih di step boot saat catatan ini dibuat. Tidak ada evidence import profil, app launch, DNS, XQ, atau Noise.
- Penurunan AVD userdata disk dari 8G ke 6G dan pengumpulan kapasitas filesystem tidak mengubah gejala. Dengan demikian hipotesis disk space tidak didukung hasil run; jangan mengulang perubahan disk tersebut sebagai solusi.
- Akar pendekatan yang salah: Android ARM64 guest dipaksa berjalan pada runner Linux x86_64 dengan `-accel off`/TCG. Jalur software emulation ini sangat lambat dan tidak didukung sebagai konfigurasi Android Emulator yang andal. Android Emulator saat ini mendukung host ARM64 pada macOS Apple Silicon; Linux ARM64 host emulator belum tersedia sebagai pengganti yang kompatibel.
- Workflow sempat dipindahkan ke `macos-15` (Apple Silicon ARM64) dengan asumsi Hypervisor Framework dapat dipakai. Run #32 membuktikan asumsi itu salah: proses QEMU gagal dengan `HVF error: HV_UNSUPPORTED`, karena GitHub-hosted macOS runner tidak meneruskan nested virtualization ke job. Karena itu guest tidak pernah muncul di ADB dan tidak ada trafik protokol.
- Commit workflow: `56b722d2c1f52554997acb54877b0e8374d1cf28`. Commit capture-script: `ea117f73dd596622f29aab9b7fd8f983a0f011b2`.
- Follow-up compatibility commit `654ec440eda991ad7d2ffcba9316f7afdbe08411` adds Homebrew GNU coreutils for `sha256sum` and retains GNU binutils wrappers for AArch64 ELF inspection on macOS.
- Run #30 (`51941497483`) was cancelled during the same x86_64/TCG emulator startup path; no protocol evidence was produced. Run #31 (`51942029304`) was the intermediate Apple Silicon attempt before the coreutils adjustment. The complete current attempt is Run #32 (`51942086150`) with both adjustments. Workflow was restored to `workflow_dispatch` only after queueing.
- Ini perbaikan infrastruktur capture Android saja. Tidak mengubah Engine B protocol, DNS QTYPE, XQ, Noise NK/KK, smux, atau kode C. Hasil tetap harus membedakan penolakan DNS/tunnel, hasil Noise, autentikasi SSH, dan kegagalan sebelum request DNS.

- Jalur berikutnya memakai Android Emulator Preview package `emulators;latest` (QEMU 11), API 37 `default;arm64-v8a`, AVD manual, `ANDROID_I_WANT_MY_TCG=yes`, `-accel off`, dan `-gpu lavapipe`. Ini berbeda dari action emulator klasik: laporan teknis 6 Desember 2026 berhasil menjalankan konfigurasi QEMU 11 ini tanpa nested virtualization, sementara emulator klasik tetap mencoba menginisialisasi HVF atau sangat lambat di TCG.
- Workflow kini mengunduh Preview emulator dan system image di SDK terpisah, meluncurkan QEMU 11 secara langsung, merekam `emulator-startup.log`, melakukan polling ADB sendiri, lalu baru menjalankan script import/capture yang sudah ada. Dengan demikian error berikutnya akan menyimpan fatal reason sebelum gejala `adb device not found`.
- Workflow commit QEMU 11: `95462cdb6414f663573c6f3491d73d93d6195856`; perbaikan setup SDK/TCG: `90a44caaffa78a8da8dd658693cdc52afc03fa8b`; label job API 37: `89d2300af8a0b79c860ea0d4a7eaf12cf7d077d4`.
- Run #33 (`51942653067`) queued after switching fully to the Preview QEMU 11 launcher and API 37 ARM64 image. It no longer uses `reactivecircus/android-emulator-runner` or the classic QEMU 2.12 path that attempted HVF. The workflow trigger was restored to `workflow_dispatch` only after queueing.


## Run #33 — SDK Preview license input gagal setelah package diekstrak

- Run #33 (`51942653067`, attempt 2) berhasil memperoleh macOS ARM64 hosted runner; job melewati host verification, tool install, dan script syntax. Kegagalan terjadi pada step Install Android Emulator Preview, setelah paket emulator mencapai 100% extraction.
- Penyebab langsung dari log: `yes: stdout: Broken pipe`, lalu `Process completed with exit code 1`. Process substitution `< <(yes)` membuat producer `yes` menerima SIGPIPE ketika sdkmanager menutup stdin setelah lisensi diterima. Karena shell menggunakan `set -euo pipefail`, error producer mengakhiri step meskipun unduhan/ekstraksi hampir selesai. Tidak ada percobaan boot, ADB, import profil, atau capture.
- Koreksi commit `ba94bd539ae72b2bc376da730d7c28b4a36b6a92`: ganti live `yes` process dengan file jawaban statis, simpan log sdkmanager dan cetak log jika instalasi gagal, serta cari executable emulator/QEMU dari tree SDK alih-alih mengunci satu path.
- Koreksi lanjutan commit `c4ca7030b8c08375f6d9128770be498d5c5a55a8`: gunakan `echo y` untuk menghasilkan newline-delimited license input dan hapus PATH tambahan yang masih mengasumsikan direktori `emulators/latest`.
- Referensi Android SDK menyebut package emulator berada dalam direktori `$ANDROID_SDK/emulator/`; QEMU engine ada di subdirektori host-specific `qemu/<host-system>/`. Karena package `emulators;latest` dapat berubah layout, workflow kini menemukan binary `emulator` dan `qemu-system-aarch64` dari instalasi yang benar-benar terjadi.
- Tidak ada bukti atau perubahan pada protokol Engine B, SlowDNS carrier, XQ, Noise, smux, atau autentikasi akun. Tahap berikutnya hanya memverifikasi instalasi SDK Preview dan boot API 37 ARM64.

- Run #34 (`51943954545`) queued with the two SDK installer corrections; workflow was restored to `workflow_dispatch` only immediately after queueing. Run #34 is the next integrated attempt. Its first decisive checkpoint is successful completion of SDK Preview install and discovery of both `emulator` and `qemu-system-aarch64`; then QEMU 11 TCG boots API 37 ARM64 and ADB must report the device before profile import starts.


## Run #70 — Android confirms the active 1F/SVCB carrier and Noise response (2026-12-27)

[Run #70](https://github.com/winpotatoaja/slowdnsC/actions/runs/52122773462) used the official 1FTunnel v0.7.26 build 152 on Android 15/API 35 ARM64. The official backup was imported and selectable; the native ARM64 process ran under the app's normal Android UID and context. The run was manually cancelled after the connection polling completed because post-capture cleanup remained stuck, but the diagnostics artifact uploaded successfully.

Evidence recorded in [ENGINEB-ANDROID-SESSION-CAPTURE.md](ENGINEB-ANDROID-SESSION-CAPTURE.md):

- Official app selected record alias `1F`, i.e. QTYPE 64/SVCB.
- For `ns-sgt.vipreem.my.id`, the PCAP contained 78 Engine B QTYPE64 queries and 78 matched responses. Each response was NOERROR with one SVCB answer containing private SvcParam key 65280 (`0xff00`) and raw XQ bytes.
- Normal carrier QNAMEs included the `0` label before the profile suffix. The captured EDNS size was 4096.
- Client XQ seq=0 carried the two-byte Noise length prefix `00 30` and received ACK=1.
- Client XQ seq=1 carried the 48-byte Noise message 1. The server returned a 48-byte second Noise flight over XQ (after returning its own two-byte length prefix); it did not REJECT this official Android flight.
- The app log reported `Transport SlowDNS tersambung`, `Mengautentikasi`, and then the generic `ERR Login SSH gagal. Periksa akun.` message. This is an SSH-authentication-stage failure, not evidence that DNS/SlowDNS or the initial Noise/XQ exchange failed. It does not uniquely prove account expiry.

**Milestone interpretation:** the official Android M2 capture requirement is satisfied. The native C M2 gate remains open because C has not yet authenticated this live server's Noise response or opened a real smux/SSH stream. The prior live C REJECT result used the old AUTO/endpoint path and is historical for this comparison.

The live C workflow was updated in commit `c69a173610f74f123904f208651935c42332439e`:
- adds a manual `record_type` choice (`1F` or `AUTO`);
- defaults to `1F`, matching the official Run #70 profile path;
- skips the AUTO TXT/NULL preflight when `1F` is selected, because that randomized discovery QNAME is not the normal SVCB carrier QNAME;
- retains AUTO and its existing sequential TXT→NULL preflight as an explicit alternate.

No C protocol bytes, SVCB decoder behavior, Noise default, SSH credentials, APK, or private identity were changed. The next step is a single C live probe using the same suffix and matching server public key, with selector `1F`. Do not trigger Passwall/OpenWrt integration or repeat the Android emulator capture before that result is analyzed.


## Run #52138592402 — C receives XQ REJECT at DATA sequence 0 (2026-12-27)

[Run #52138592402](https://github.com/winpotatoaja/slowdnsC/actions/runs/52138592402), workflow commit `e7dea9141de2ba7fd9717b85d41045187a1096c7`, built the native C runtime successfully and passed profile input validation. It used suffix `ns-sgt.vipreem.my.id`, selector `1F` / QTYPE 64, and resolvers `1.1.1.1,8.8.8.8`.

**Observed failure boundary:**

- The native C session started the QTYPE64 path. Its correlated DNS diagnostics counted 16 responses with RCODE=2 (SERVFAIL).
- A separate response was successfully decoded through the SVCB/XQ path as an XQ packet with REJECT flag `0x04`, associated with outgoing DATA sequence 0 at peer `1.1.1.1:53` (`dns_id=1`, `counter=0`, `ack=0`, no response DATA).
- The Noise client then failed while waiting for the responder's Noise message because the XQ tunnel had already stopped on REJECT. This run did **not** authenticate Noise, open smux, or reach SSH. It is not an SSH-account-expiry result and does not establish that the profile's SSH credentials or server public key are wrong.
- The suffix-apex NS/A/SOA diagnostic queries returned NXDOMAIN through the two recursive resolvers. For selector `1F`, these were informational checks only; they did not test the dynamic normal-carrier QNAME and did not gate the C session. Do not interpret those apex results as proof that the active SVCB carrier is unavailable.

### Android packet-order detail from Run #70

A second decode of the private Run #70 PCAP confirms that the official app sends a control-only XQ packet before its first DATA packet:

1. Initial control packet: flags `0x10` (COUNTER only), counter 1, cumulative ACK 0; the server replies with a control response at ACK 0.
2. First DATA: flags `0x11` (COUNTER|DATA), counter 2, sequence 0, payload `00 30` (the separate Noise message-length prefix); the server replies with cumulative ACK 1.
3. Second DATA: flags `0x11`, counter 3, sequence 1, carrying the 48-byte Noise message 1. The server returns DATA beginning with its own two-byte length prefix, then the 48-byte responder flight in the subsequent exchange.

The same Android PCAP confirms the normal carrier label `0`, QTYPE 64 and EDNS UDP payload size 4096 already used by the C DNS query builder. The ClientID device-tag stamp also matches the C-side derivation; no new evidence supports changing the carrier mask, QTYPE, SVCB key, or packet codec.

### Controlled follow-up

The Run #5 workflow used the probe's default 8 sockets per resolver and two resolver IPs (16 persistent paths), while the Android app log reported one device DNS path. The XQ failure is correlated with DATA sequence 0, but the run had no packet trace to show the control exchange ordering, exact C DATA prefix, or each DNS response's envelope. The path-count difference is therefore a concrete confounder, not yet a proven root cause.

The next C diagnostic is deliberately limited to one resolver and one persistent UDP path, matching the Android single-path shape as closely as the hosted runner allows. `SC_XQ_TRACE=1` will record the session, initial control packet, DATA prefix, correlated DNS headers and parsed XQ replies; the transient ClientID is redacted from trace output. The workflow default resolver is now `1.1.1.1`, and the live probe passes `--paths 1`.

At the time of Run #5, no protocol behavior had been changed. The later source correction based on the Android packet-order evidence is recorded below. M2 remains open until the corrected C client receives the control response, gets the expected ACK for DATA seq=0, sends Noise message 1 as seq=1, authenticates the server's 48-byte Noise response, and then establishes smux/SSH. Do not switch NK/KK, rewrite the SVCB decoder, or alter QNAME casing based on Run #5 alone.

### Source-level startup-order mismatch and correction — 2026-12-27

Detailed source comparison found a concrete ordering mismatch. Before the correction, `sd_xq_tunnel_pump_main()` could call `sd_xq_pipeline_fill_outbound()` first; the later control-only branch was considered only after the sender's active-request check. With the Noise stream prefix already queued, C could therefore send DATA sequence 0 as its first XQ transaction. The Android PCAP instead proves that the first transaction is control-only, and the server ACKs that control exchange before the prefix DATA.

The initial control-first gate and primary DATA hold were added in [`a1e830ec`](https://github.com/winpotatoaja/slowdnsC/commit/a1e830ec7b4bcc5e20bfb61f4efbf4df2fda69fe); the lower-watermark DATA guard and trace-literal follow-up completed the correction in [`2ff00bc6`](https://github.com/winpotatoaja/slowdnsC/commit/2ff00bc6de5e6aea4b33871c8dac9870c3e43dc8). The final code is in [`src/xq_tunnel.c`](https://github.com/winpotatoaja/slowdnsC/blob/main/Slow-Dns-C/src/xq_tunnel.c):

- While `gate_open` is false and the first stream bytes are queued, send a COUNTER-only XQ control packet before any DATA.
- Require `gate_open` for both the normal DATA pump and the lower-watermark DATA pass.
- Open the gate only after a valid DNS/SVCB/XQ response is parsed; wake the sender on that transition.
- Preserve the Noise prefix/body FIFO chunk boundary and keep the existing NK profile-only mode unchanged.

The earlier instrumentation and one-path workflow remain active: resolver default `1.1.1.1`, `--paths 1`, `SC_XQ_TRACE=1`, with the transient ClientID redacted. The next run must show `XQTRACE TX_CONTROL` (counter 1, no DATA), a valid `XQTRACE RX_XQ` control response, `XQTRACE GATE_OPEN`, then DATA seq=0 carrying `00 30` (counter 2). Only after that should the body appear as DATA seq=1 (counter 3).

**Validation status:** source and workflow changes are committed to `main`; no build or live-server run has yet exercised this correction. The next integrated one-resolver/one-path probe is the M2 C gate. Do not proceed to OpenWrt/Passwall integration until the live Noise, smux and SSH-banner gates pass.


## Run #6 — control-first gate passes; DATA seq=1 receives XQ REJECT (2026-12-27)

[Run #6](https://github.com/winpotatoaja/slowdnsC/actions/runs/52141846186) executed commit `950b7a8beeb274b7aa0584b191eb346da57e17a3` after the control-first correction. It used the same active suffix `ns-sgt.vipreem.my.id`, alias `1F` / QTYPE 64 SVCB, one resolver (`1.1.1.1`), and one persistent UDP path. Input validation, the integrated Engine B C runtime build, and the 1F DNS preflight completed successfully.

The apex NS/A/SOA diagnostics returned NXDOMAIN, but those are informational lookups only and do not gate the normal `0.<suffix>` carrier. The delegation trace reached the child nameserver `sgt.vipreem.my.id` at `129.226.95.101`. More importantly, the actual runtime's correlated carrier responses were NOERROR with one SVCB answer.

### Live XQ sequence observed

| C → server / server → C | Result |
|---|---|
| Control, DNS ID 1, counter 1, flags `0x10`, no DATA | Server returned a valid control XQ response; C opened `GATE_OPEN`. |
| DATA seq=0, DNS ID 2, counter 2, payload `00 30` | Server returned valid XQ ACK=1. |
| DATA seq=1, DNS ID 3, counter 3, 48-byte payload | No correlated DNS response for this transaction appears in the captured job log before the retry. |
| DATA seq=1 retry/tail probe, DNS ID 4, counter 4 | DNS response was NOERROR with one SVCB answer, but its decoded XQ packet carried REJECT flag `0x04`. |

The C client then failed while reading the responder Noise message. The tunnel stopped on XQ REJECT before Noise authentication, smux startup, or SSH banner exchange.

**M2 progress:** the control-only preamble and the separate two-byte Noise prefix are now live-validated against the active Engine B endpoint. The former seq=0 rejection boundary is resolved. The remaining live boundary is the 48-byte Noise message body at DATA seq=1.

### Noise identity finding and limits

The repository's APK static analysis establishes that the normal XQ path in 1FTunnel v0.7.26 build 152 calls `SetClientAppLock(true)` and selects Noise_KK when the baked application identity is available. That 32-byte client static identity is separate from the profile's `slowdnskey` (the server public key); it is not present in the SSH SlowDNS profile. Run #6's C probe explicitly used profile-only Noise_NK.

This makes an NK-versus-KK/app-lock policy mismatch the leading hypothesis for the seq=1 rejection. It is not yet proven: XQ REJECT is a terminal generic response and does not expose the server's reason; the first DNS transaction for seq=1 has no correlated response in the job log, and the REJECT arrived on its retry. A server-side log or a controlled test using a legitimately provisioned, authorized KK identity would distinguish strict app-lock from other server/XQ rejection causes. The companion server source supports an NK compatibility fallback unless strict app-lock is enabled, but the deployed server's `SLOWDNS_APP_LOCK` setting is unknown.

Do not change QTYPE/SVCB decoding, DNS framing, XQ counter semantics, or Noise prefix/body boundaries based on this result. Do not copy `SERVER_PUBKEY` into a client-private-key input or extract/reconstruct the APK-baked identity. A profile-only C client can interoperate only if the server accepts the anonymous NK compatibility path; a strict KK deployment requires an authorized client identity provisioned through a legitimate channel.

### Next M2 evidence gate

Resolve whether the active server accepts NK fallback or requires KK app-lock. Then repeat only the live C handshake with the appropriate authorized mode. Success must show server XQ DATA seq=0 carrying the two-byte Noise response prefix, server DATA seq=1 carrying the 48-byte responder Noise flight, C authentication success, smux session open, and an SSH identification banner. Do not proceed to OpenWrt/Passwall integration until those gates pass.

## Authorized Noise_KK live-probe path — 2026-12-28

Run #6 left one important server-side fact unknown: whether the deployed Engine B endpoint accepts anonymous Noise_NK fallback or requires the app-lock Noise_KK identity. The client-side XQ REJECT does not expose that policy, and the repository has no access to the deployed server environment or its logs. A public/source search for the companion strict-mode setting did not reveal the live deployment configuration.

To make the next evidence step executable without changing protocol bytes, commit [f31db9f](https://github.com/winpotatoaja/slowdnsC/commit/f31db9f220b54ffc6e6811a0928e2c84123300e0) updates the existing manual workflow [.github/workflows/engineb-c-live-smux-probe.yml](https://github.com/winpotatoaja/slowdnsC/blob/main/.github/workflows/engineb-c-live-smux-probe.yml):

- Adds a noise_mode choice: nk (still the default) or kk.
- KK requires the repository Actions secret ENGINEB_CLIENT_STATIC_KEY, containing exactly 64 hexadecimal characters for a matching client static private key supplied through legitimate server/operator provisioning.
- The workflow writes that value only to a runner-temporary file with mode 0600, passes the file path to the existing C --client-static-key-file option, suppresses the value from logs, and removes the file on exit.
- NK behavior, the server SERVER_PUBKEY input, the DNS/QTYPE selection, XQ framing, retry logic, and the C runtime are unchanged.

**Security boundary:** ENGINEB_CLIENT_STATIC_KEY is the client identity private key for KK. It is not SERVER_PUBKEY, not the profile slowdnskey, and must not be extracted or reconstructed from the APK. Use KK only with an identity provisioned/authorized by the server operator.

No workflow run was started because the presence and authorization of that separate client identity secret have not been established. The next gate is now explicit:

1. If the server operator confirms anonymous NK fallback is enabled, use the existing NK mode for one controlled live C attempt and preserve the correlated DNS/XQ trace.
2. If the server requires strict KK, obtain the matching client identity through legitimate provisioning, add it as ENGINEB_CLIENT_STATIC_KEY, and select KK for one live attempt.
3. If neither server policy nor a legitimately provisioned KK identity is available, M2 remains blocked. Do not repeat the same NK probe, alter XQ/DNS framing, or start M3–M6 work on the assumption that KK is proven to be the cause.

This is workflow capability preparation only. It does not close the M2 live Noise gate or establish server interoperability.

## Push-triggered source-integrated validation — 2026-12-28

After the scoped push trigger was enabled in commit [045f4ec5](https://github.com/winpotatoaja/slowdnsC/commit/045f4ec5f62920517b361f8aa067441bf51c7ca0), the first automatic run [#52143905982](https://github.com/winpotatoaja/slowdnsC/actions/runs/52143905982) completed successfully on commit `045f4ec5f62920517b361f8aa067441bf51c7ca0`.

All validation steps passed:
- Complete native Engine B XQ + Noise + smux C runtime compiled with `-Wall -Wextra -Wpedantic -Werror`.
- Engine B AUTO DNS query packet tests: PASS.
- Integrated XQ runtime stress/lifecycle: PASS, including four resolver paths with DNS timeout and paced fallback, receive-queue saturation with four blocked producers, dispatcher recovery/drain, and shutdown releasing blocked producers/workers.
- smux v2 C-to-reference-Go interoperability: PASS.

The stress harness printed two intentionally rejected malformed DNS responses (`dns_decode_reject=2`); it reported that these were not accepted as ACK/DATA and pending requests expired/retried normally. The overall stress assertions passed.

**Milestone boundary:** this is a successful host-side build/regression/reference-interoperability gate. It does not contact the live Engine B endpoint, authenticate Noise against that server, demonstrate server-side XQ DATA, or pass the smux/SSH live-server gate. M2 therefore remains blocked on the NK-fallback versus authorized-KK identity question documented above. No M3–M6 milestone is advanced by this run.


## Public-source app-lock policy cross-check — 2026-12-28

A targeted GitHub source search found a public companion implementation and deployment guide that clarify the *default behavior* of the app-lock feature, but do not reveal the configuration of the live `ns-sgt.vipreem.my.id` endpoint:

- [Companion server app-lock implementation](https://github.com/BeatricKiersten/slow/blob/b1d0604eddaaf8c112af214d0c836a8f79e19414/re/dnstt-build/www.bamsoftware.com/git/dnstt.git@v1.20260501.0/dnstt-server/sc_applock_server.go) enables strict mode only when `SLOWDNS_APP_LOCK` is explicitly set to `1`, `on`, `true`, or `yes`; otherwise it returns without enabling strict mode. It also logs when strict mode is requested but the server binary lacks its app public key.
- [Companion service guide](https://github.com/feri99/sc-izin-go/blob/708a5906fc00ae8351318806e10055d6769c870e/slowdns/modules/1ftunnel/PANDUAN.md) shows the systemd setting as a commented example: `#Environment=SLOWDNS_APP_LOCK=on`.
- [Companion server patch generator](https://github.com/BeatricKiersten/slow/blob/b1d0604eddaaf8c112af214d0c836a8f79e19414/tools/patch_dnstt.py) documents the intended distinction: strict app-lock rejects anonymous NK and requires the 1FTunnel app static identity; without strict mode, the server remains compatible with ordinary NK.

**Interpretation:** these sources make NK fallback the documented default for that companion implementation, while strict KK is an explicit opt-in. They are not authenticated access to the deployed server's environment, systemd unit, running binary, or logs, and the repositories have not been proven to be the exact source/build/configuration serving the test suffix. Therefore they do **not** establish that the live endpoint accepts NK, nor do they explain the C XQ REJECT. The leading app-lock hypothesis remains plausible but unconfirmed.

**Next discriminating action:** obtain one server-side confirmation from the operator for the active endpoint: whether `SLOWDNS_APP_LOCK` is enabled and whether the running binary has the matching app public key. If the operator confirms it is disabled (or reports the server is running without app-lock keys), investigate the seq=1 transaction/retry/server XQ logs rather than switching blindly to KK. If strict mode is enabled, use only a separately provisioned authorized client identity. No live probe is justified until this policy is confirmed or an authorized KK identity is provided.

## Raw DNS receive observability for the seq=1 gap — 2026-12-28

The Run #6 live trace showed no correlated response for the initial DATA seq=1 DNS transaction, followed by an XQ REJECT on the later tail-probe/retransmission transaction. Before this change, the per-path UDP reader enqueued raw datagrams without recording socket-level arrival metadata; the log could not distinguish no datagram arriving from a datagram arriving but later being dropped or failing correlation/decoding.

Commit [12cd996](https://github.com/winpotatoaja/slowdnsC/commit/12cd99652a179afd3a017e54dc3ba00081c17534) adds two trace-only events in `src/xq_tunnel.c` when `SC_XQ_TRACE=1`:

- `XQTRACE RX_UDP`: emitted immediately after a UDP datagram is read, before queueing/correlation; records monotonic time, path, DNS ID, length, DNS flags, RCODE, answer count, and queue result. It deliberately omits the carrier QNAME and ClientID.
- `XQTRACE DNS_EXPIRE`: emitted when an outstanding DNS correlation reaches its deadline; records DNS ID, whether it carried DATA, sequence, and age.

No DNS/QTYPE/XQ/Noise wire bytes, retry policy, path selection or request lifetime behavior were changed. The scoped push-triggered source-integrated workflow was automatically queued for commit `12cd996`; its result is pending. Once that build passes, one instrumented live C attempt can determine whether the first seq=1 response is absent at the UDP socket, received but not correlated, or received and rejected by DNS/XQ decoding. This improves diagnosis but does not itself resolve the live server's NK/KK policy or pass M2.


### Source-integrated validation of raw receive telemetry — Run #9

[Run #9](https://github.com/winpotatoaja/slowdnsC/actions/runs/52153566964) completed with conclusion **success** on source commit `12cd99652a179afd3a017e54dc3ba00081c17534`. All job steps passed: native Engine B XQ + Noise + smux build, AUTO DNS query packet tests, integrated XQ runtime stress/lifecycle, and smux v2 C-to-reference-Go interoperability. The logs contain `Engine B XQ DNS query packet tests: PASS`, `ENGINEB_XQ_RUNTIME_STRESS_OK`, and `smux v2 C/Go interoperability: PASS`. A Go dependency-cache restore warning appeared because the repository has no `go.sum`; it was non-fatal and the Go reference toolchain/interoperability step succeeded.

This confirms the trace additions compile and do not break the integrated host checks. It does not execute a live DNS session, so no `RX_UDP` or `DNS_EXPIRE` runtime trace exists yet. The next diagnostic remains one manual live C probe with `SC_XQ_TRACE=1`, selector `1F`, the same active suffix/server public key, resolver `1.1.1.1`, one path, and Noise NK as the controlled baseline. The sole purpose is to observe raw UDP arrival and request expiry around DATA seq=1; it is not intended to retest protocol interoperability or imply that NK is known to be accepted. The manual workflow has not been dispatched.


## Live C telemetry result — Run #52154115921 (2026-12-28)

[Run #52154115921](https://github.com/winpotatoaja/slowdnsC/actions/runs/52154115921) completed with failure at the live Noise stage. Its source head was the telemetry/documentation commit `395b11d116eafbaebe06eac59603c40879ff6d95`. Profile input validation, the native C runtime build, and the DNS preflight all passed. It used suffix `ns-sgt.vipreem.my.id`, record selector `1F` / QTYPE 64 SVCB, resolver `1.1.1.1`, one UDP path, and Noise NK.

### Correlated raw receive facts

- DNS ID 1 (initial control, counter 1) was observed at `RX_UDP`, decoded as a valid XQ control response, and opened the gate.
- DNS ID 2 (DATA seq=0, counter 2, payload `00 30`) was observed at `RX_UDP`, decoded as XQ ACK=1.
- DNS ID 3 (initial DATA seq=1, counter 3, 48-byte Noise message 1) was sent successfully by the C socket, but **no `RX_UDP` event for DNS ID 3 appears before the session was stopped**.
- About 1.6 seconds later, C emitted DNS ID 4 as a tail-probe/retransmission of DATA seq=1 (counter 4, same 48-byte payload). DNS ID 4 reached the socket and was decoded as a valid DNS/SVCB response containing XQ REJECT `0x04`; the client stopped before Noise authentication.
- No `DNS_EXPIRE` event for DNS ID 3 appears because the terminal REJECT for ID 4 stopped the tunnel before the original 3-second DNS correlation deadline. Therefore this run does not establish that ID 3 never would have received a response; it establishes only that no response arrived at the C UDP socket during the interval before ID 4's REJECT.

The `dig +trace` preflight also reached the delegated authoritative nameserver `sgt.vipreem.my.id` at `129.226.95.101:53` (received the delegation response from that address). The C live session itself still used recursive resolver `1.1.1.1:53`.

### Interpretation and next discriminator

The new trace closes the earlier observability gap. The failure is not a local SVCB decode failure for the ID 4 response: raw UDP arrival, successful DNS decode, and XQ REJECT parsing are all visible. The missing ID 3 datagram leaves a timing ambiguity: it may be lost/delayed on the recursive resolver path, or the endpoint may not answer the first NK Noise-body request; the later tail-probe receives a terminal REJECT. The REJECT remains generic and does not prove strict App-Lock/KK by itself.

Before changing retry or XQ behavior, run one controlled live C comparison against the **delegated authoritative DNS server** `129.226.95.101` as the resolver, keeping the same suffix, QTYPE 1F, single path, server key, and NK mode. The +trace result proves this IP answered the delegation query, but does not yet prove direct Engine B SVCB requests will be accepted. This one-path direct-authority probe separates the recursive-resolver path from endpoint behavior:
- If DNS ID 3 receives a server XQ/Noise response directly, investigate the recursive resolver path/delay.
- If DNS ID 3 is still silent and a later request receives REJECT, the issue is at or beyond the authoritative Engine B endpoint; obtain server-side App-Lock/XQ logs or confirmation before trying KK.
- If ID 3 itself returns REJECT, that is direct evidence that the endpoint rejects the initial NK Noise-body packet, though the server's precise reason still requires operator logs/policy confirmation.

No XQ/DNS/Noise source behavior was changed as a result of this run. M2 remains blocked; no smux or SSH live gate is passed.


## Repeated live C probe through recursive DNS resolvers — Runs #8 and #9 (2026-12-28)

Two consecutive manual live-probe runs were executed on source commit `7a181808eca5aaceb07d2784c63ad898dede543e` with the same active suffix, QTYPE 64/SVCB selector `1F`, one path, and Noise NK:

- [Run #8 — 52154844837](https://github.com/winpotatoaja/slowdnsC/actions/runs/52154844837) used recursive resolver `1.1.1.1`.
- [Run #9 — 52154976857](https://github.com/winpotatoaja/slowdnsC/actions/runs/52154976857) used recursive resolver `8.8.8.8`.

Both runs passed input validation, compiled the native C probe, and reached the live-session step. Both then failed at the same protocol boundary:

1. DNS ID 1 (control-only XQ preamble) arrived at the UDP socket, decoded as a valid response, and opened the XQ gate.
2. DNS ID 2 (DATA seq=0 with payload `00 30`) arrived and decoded as ACK=1.
3. DNS ID 3 (DATA seq=1 with the 48-byte Noise message) was transmitted, but no matching `RX_UDP` event was logged before the next tail-probe/retransmission.
4. DNS ID 4 (the retry/tail-probe for seq=1) arrived as a valid one-answer NOERROR SVCB DNS response. The XQ payload decoded to REJECT flag `0x04`, and the C handshake stopped while waiting for the responder Noise message.

The same result through two different recursive resolvers makes a resolver-specific failure less likely, but does not eliminate shared recursive-cache/forwarding behavior. The missing ID 3 receive event is not proof that ID 3 would never have arrived: the terminal REJECT for ID 4 stopped the session before the original request's full correlation deadline. The REJECT is a generic XQ control response and does not identify the server-side reason; it does not by itself prove strict App-Lock or a required Noise_KK identity.

Both `dig +trace` diagnostics independently reached the delegated nameserver `sgt.vipreem.my.id` at `129.226.95.101:53`. However, the actual C tunnel sessions still used the configured recursive resolvers (`1.1.1.1:53` and `8.8.8.8:53`), not that authoritative server directly.

### Next discriminating test — direct authoritative DNS path

Run exactly one controlled live C attempt with the workflow's `resolvers` input set to `129.226.95.101`, retaining the same active suffix, `1F`, one path, and Noise NK. Do not change the DNS/SVCB framing, XQ counters, retry policy, Noise prefix/body boundary, or switch to KK without authorized client identity and server-policy confirmation.

Interpretation:
- If the direct-authority session receives a valid responder XQ/Noise DATA sequence where the recursive-resolver sessions did not, investigate recursive resolver forwarding, caching, or timing.
- If the direct-authority session also receives XQ REJECT for seq=1, the rejection is at the authoritative Engine B endpoint or its XQ handling; obtain server-side logs or the operator's App-Lock policy before changing the client.
- If the authoritative server gives no carrier response or a DNS-level error, record that separately; it is not equivalent to an XQ REJECT.

No C source or protocol behavior was changed by Runs #8/#9. They do not pass Noise authentication, smux startup, or the SSH banner gate. M2 remains blocked.


## Direct authoritative DNS live C probe — Run #10 (2026-12-28)

[Run #10 — 52155298803](https://github.com/winpotatoaja/slowdnsC/actions/runs/52155298803) tested the discriminating path recommended above. It used the delegated authoritative server itself as the resolver: `129.226.95.101:53`, with the same suffix `ns-sgt.vipreem.my.id`, selector `1F` / QTYPE 64 SVCB, one path, and Noise NK. The profile validation, native C build, DNS delegation preflight, and direct live session startup all completed; the job failed only at the live Noise/XQ session.

### Direct authoritative response trace

- The DNS delegation trace reached `sgt.vipreem.my.id` at `129.226.95.101:53`.
- DNS ID 1 (control-only XQ preamble) reached the C UDP socket. DNS flags were `0x8400` (QR + AA, authoritative answer), RCODE=NOERROR, one answer. XQ decoded a valid control response and opened the gate.
- DNS ID 2 (DATA seq=0, payload `00 30`) reached the socket with the same authoritative DNS flags and decoded as XQ ACK=1.
- DNS ID 3 (initial DATA seq=1, 48-byte Noise message) was transmitted to `129.226.95.101:53`; no corresponding `RX_UDP` event was logged before the tail-probe/retry.
- DNS ID 4 (seq=1 retry/tail-probe) arrived directly from `129.226.95.101:53`, as a one-answer NOERROR authoritative SVCB response. Its XQ payload decoded to REJECT flag `0x04`; the client stopped while waiting for the responder Noise message.

### Interpretation

This direct-authority result reproduces the same seq=1 failure seen through recursive resolvers `1.1.1.1` and `8.8.8.8`. The direct authoritative server successfully handled the control preamble and prefix frame, then the retry of the 48-byte Noise message received a terminal XQ REJECT. This strongly rules out a problem specific to either recursive resolver as the primary cause of the rejection. The absence of an `RX_UDP` for the first seq=1 transaction is still only an observation within the interval before the retry; the terminal rejection does not prove why that first request had no observed response.

The rejection is therefore at the authoritative Engine B service/XQ handling path or a component directly behind it. It is not a local DNS SVCB decode failure and not evidence that the recursive resolver changed the payload. However, the generic XQ REJECT still does not reveal whether the server rejected Noise_NK due to App-Lock, server-side XQ session state, per-client policy, or another server condition. The public companion implementation's default NK fallback is not proof of the configuration or exact binary running at this endpoint.

### M2 stop condition and next evidence required

Do not run another identical NK probe through a different resolver, and do not alter C DNS/XQ/Noise framing, counters, retransmission behavior, or QTYPE based only on this generic REJECT. Do not switch to KK without a separately provisioned, authorized matching client identity.

The next meaningful discriminator requires server-side evidence from the operator of `129.226.95.101` for this exact test interval / client attempt:
- whether `SLOWDNS_APP_LOCK` is enabled and the running server has the matching app public key;
- the server XQ receive/reject reason for DATA seq=1, including whether it accepted and assembled the complete Noise message;
- whether the server's per-client/session state or admission policy rejected the request.

If NK fallback is confirmed enabled and server logs show the 48-byte Noise body was received, continue by checking server XQ reassembly/session admission and Noise responder errors. If strict App-Lock is confirmed, obtain a matching client identity only via legitimate operator provisioning and use KK. Without one of those server-side facts, M2 is blocked and further blind live probes would not provide new evidence.

No C source or wire-protocol behavior was changed by Run #10. The run does not authenticate Noise, open smux, or reach the SSH banner. M2 remains blocked.


## Noise reference-interoperability gate added to scoped CI — 2026-12-28

Review of the current C test suite found that the repository already contains independent Noise reference interoperability tests, but the scoped push-triggered Engine B C validation workflow was not invoking them. The live failure currently occurs while the client waits for the responder's first Noise message, so validating the C Noise implementation against the independent `github.com/flynn/noise` reference is a high-value local discriminator before attributing the failure solely to the live server.

Commit [a345e67](https://github.com/winpotatoaja/slowdnsC/commit/a345e67d5a2e8fab39c9c9d63569971dcda6c271) updates `.github/workflows/engineb-c-source-integrated-validation.yml` to invoke both existing integration scripts:
- `tests/run_noise_interop.sh`: C Noise_NK handshake plus encrypted record round-trip against an independent Go responder.
- `tests/run_noise_kk_interop.sh`: C Noise_KK handshake plus encrypted record round-trip against an independent Go responder with a test-generated local client identity.

The scripts use loopback TCP and a reference server; they do not contact the Engine B deployment and do not use or extract the application's embedded static identity. The KK test verifies the C KK pattern/state machine using a generated test identity only; it does not prove that the deployed server has provisioned or trusts that identity.

The scoped push trigger queued [Run #10 — 52155674054](https://github.com/winpotatoaja/slowdnsC/actions/runs/52155674054) on commit `a345e67d5a2e8fab39c9c9d63569971dcda6c271`. Its result is pending at the time of this note.

Interpretation once completed:
- If NK and KK both pass, the C Noise cryptographic implementation and length-framed stream adapter are consistent with the independent reference. That narrows the live seq=1 failure toward the Engine B XQ/server admission path, active server key/policy, or deployment-specific behavior; it still does not prove which one.
- If NK fails, investigate the specific local C/Go handshake or encrypted-record mismatch before further live server tests.
- A local KK pass does not establish the authorized app identity or server App-Lock configuration.

No C source, DNS/XQ wire format, Noise pattern, resolver behavior, retry policy, or live workflow was changed by this commit. The direct-authority Run #10 result remains unchanged, and M2 stays blocked pending this new validation plus server-side evidence if the C Noise NK oracle passes.


### Noise reference interoperability result — Run #10 (2026-12-28)

[Run #10 — 52155674054](https://github.com/winpotatoaja/slowdnsC/actions/runs/52155674054) completed with conclusion **success** on commit `a345e67d5a2e8fab39c9c9d63569971dcda6c271`. Every job step passed.

Relevant independent reference results:
- `Noise NK C/flynn-noise v1.0.0 interoperability: PASS`
- `Noise KK C/flynn-noise v1.0.0 interoperability: PASS`
- `Engine B XQ DNS query packet tests: PASS`
- `ENGINEB_XQ_RUNTIME_STRESS_OK`, including resolver-path/timeout/fallback, bounded queue backpressure/recovery, and shutdown checks.
- `smux v2 C/Go interoperability: PASS`

Both Noise tests exercised the existing C Noise implementation against independent Go `github.com/flynn/noise` responders over loopback TCP, including handshake and encrypted record round-trip. The KK oracle uses an ephemeral test-only client identity; it does not use the APK-baked identity and does not prove that the deployed Engine B server is provisioned to accept that identity.

### Updated interpretation

This result establishes that the C implementation's Noise NK and KK handshake state machines, 48-byte empty-payload first flights, length-prefixed stream adapter, and encrypted record transport are interoperable with the independent reference implementation in the tested environment. The direct-authority live Run #10 still failed at the same XQ seq=1 boundary. Therefore, the current evidence does not support changing the C Noise cryptography or message framing as a generic fix.

The remaining live issue is deployment/session-specific: the authoritative Engine B endpoint acknowledges the separate two-byte length-prefix DATA frame, but its subsequent 48-byte Noise body request has no observed initial response and the retry receives generic XQ REJECT. Candidate server-side causes remain App-Lock/client admission, session or ClientID handling, XQ receive/reassembly state, and endpoint-specific policy/configuration. These cannot be distinguished from the client-side generic REJECT alone.

**Next action:** do not repeat the same resolver variations or alter C Noise/XQ wire behavior. Obtain server-side logs for the tested ClientID/time window, including whether DATA seq=1 was received, whether its 48-byte body was reassembled into a complete Noise first message, and the exact XQ rejection/admission reason. Confirm whether `SLOWDNS_APP_LOCK` is enabled and whether the running server has the matching app public key. Only use KK for the live endpoint when the corresponding client private identity is provisioned and authorized by the operator. If NK fallback is confirmed enabled, inspect server XQ/Noise logs for the seq=1 receive path rather than assuming the problem is an NK/KK mismatch.

The successful source-integrated run validates the client locally; it does not pass live M2. No live authentication, smux session, or SSH banner has been demonstrated. M2 remains blocked pending server-side evidence or authorized identity provisioning.


## Run #70 PCAP re-decode: XQ parity and app-lock preconditions — 2026-12-28

The official Android artifact [Run #70 — 52122773462](https://github.com/winpotatoaja/slowdnsC/actions/runs/52122773462) was downloaded again and its PCAP independently decoded. The full analysis is in [ENGINEB-ANDROID-SESSION-CAPTURE.md](ENGINEB-ANDROID-SESSION-CAPTURE.md).

### Directly verified Android client XQ sequence

The first three QTYPE64/SVCB queries have DNS wire lengths 75, 81, and 156 bytes, respectively:
- Control COUNTER packet 1 / ACK 0, no DATA.
- DATA|COUNTER packet 2 / ACK 0 / seq=0, two-byte Noise length prefix `00 30`.
- DATA|COUNTER packet 3 / ACK 0 / seq=1, 48-byte Noise message 1.

The requests use RD=1, one IN question, an empty OPT record advertising 4096, and the normal `0` carrier label. Decoding the carrier envelope confirms the eight-byte ClientID + low DNS-ID seed + masked XQ packet layout. The captured ClientID's process-tag digest prefix matches the SHA-256 stamp implemented in `src/xq_tunnel.c`.

The server answered client seq=1 with DATA seq=0 containing its own `00 30` Noise response prefix (ACK=2), then DATA seq=1 containing the 48-byte responder Noise message (ACK=2). The app proceeded into SSH authentication.

### C parity assessment

The C source constructs the same DNS/XQ envelope, uses the same device-tag stamp, QTYPE64/SVCB, EDNS 4096, `0` carrier label, control-first sequence, counters, ACK values, DATA sequence values, and separate 2-byte prefix / 48-byte Noise write. Run #10's direct-authority trace recorded the same 75-byte control query length as Android. The first-flight Noise bytes themselves are fresh per run and the same 48-byte length does not establish the same Noise pattern.

This cross-check does not support changing XQ packet framing, ClientID stamping, carrier encoding, EDNS size, QTYPE, or write splitting to address the live REJECT.

### New app-lock evidence and limits

The Run #70 diagnostic artifact reports the official APK installed under `/mnt/expand/<adopted-volume>/app/.../base.apk` with app UID `10148`. Static ARM64 analysis of the same APK shows an app-lock initializer whose `scOwnsSandbox()` check requires UID >= 10000 and APK path prefix `/mnt/expand/`, followed by APK path/ownership/signer checks. The XQ call-site invokes `SetClientAppLock(true)`; when the baked app static keypair has been accepted and loaded, the client selects Noise_KK.

Run #70 therefore satisfies the known UID/path-prefix preconditions, making KK materially more likely for the successful official session. The artifact does not report the final signer/key activation result or the actual selected Noise pattern, so KK is not conclusively proven for that specific process. No app private key or reconstruction material was extracted.

### Updated M2 decision

The C NK/KK local reference tests pass, and the DNS/XQ envelope and packet sequence now match the official capture at the structural level. The most likely remaining discrepancy is the Android app's baked KK identity versus the C profile-only NK probe, or the deployed server's session/admission state.

Do not change C XQ/Noise framing or run another identical NK resolver probe. The only useful next gate is server/operator confirmation of `SLOWDNS_APP_LOCK` and the server's app public key, plus the exact XQ/Noise server log for the direct-authority seq=1 attempt. If strict KK is active, the matching client identity must come from an authorized provisioning channel; never extract/reconstruct it from the APK. If NK fallback is enabled, investigate the server's receive/reassembly/admission path for seq=1.

M2 remains blocked pending one of those server-side facts or authorized KK provisioning. No C source, live workflow, or production integration was changed by this PCAP audit.


## Run #70 runtime precondition audit and C KK path readiness — 2026-12-28

The complete official Android diagnostics artifact and current C KK workflow/source path were audited after the packet-parity comparison.

### Android runtime conclusion

Run #70 reports app UID `10148` and Package Manager path `/mnt/expand/<adopted-volume>/app/.../base.apk`. These satisfy the first two visible prerequisites in the inspected `scOwnsSandbox()` gate (`uid >= 10000` and `/mnt/expand/` prefix). The native ARM64 `libdnstt.so` process was launched, and the official XQ session reached SSH authentication.

The artifact does not log the final signer/ownership validation result, the return value of `scOwnsSandbox()`, whether `scAppPrivkey()` returned a valid key, or the actual selected Noise pattern. Therefore the statement “Run #70 definitely used KK” remains unproven. KK is plausible from the path and call-site analysis, but must not be treated as confirmed.

### C session path conclusion

The existing code already provides the complete authorized KK path:
- `sd_engineb_xq_session_open_kk_with_timeout()` invokes `sd_noise_client_handshake_kk()` over the actual XQ byte stream, then opens smux v2 over the resulting Noise transport.
- The live probe accepts KK identity through a separate private key file; it does not put the secret in argv, enforces restrictive file permissions, and cleanses the in-memory key buffer.
- The manual live workflow already supports `noise_mode=kk`. The `ENGINEB_CLIENT_STATIC_KEY` Actions secret is placed in a temporary file with mode 0600, unset from the environment, never logged, and removed with an EXIT trap.
- Source-integrated Run #10 passed the local Noise KK C-to-reference-Go handshake and encrypted record round trip.

No new implementation or workflow change is necessary to run KK once an authorized identity is provisioned. Local oracle PASS is not live server acceptance.

### M2 next gate

Do not repeat the same NK probe, change the XQ carrier/framing, or infer KK solely from the 48-byte flight length. M2 needs one of:
1. The active server operator confirms `SLOWDNS_APP_LOCK` mode and matching app public-key availability, and supplies an authorized C client identity if strict KK is required; or
2. The operator confirms NK fallback is enabled, then supplies server-side receive/reassembly/admission logs for the direct-authority DATA seq=1 transaction so the XQ-side rejection can be diagnosed.

Run #70 Android artifact is sufficient to confirm the official client reached SSH authentication; it is not sufficient to identify the exact Noise pattern. No APK private key or obfuscation material was extracted or reconstructed. M2 remains blocked pending the external server facts or authorized key provisioning.


## Exact Android server-key C parity probe prepared — 2026-12-28

A remaining ambiguity in the previous direct-authority C attempts is that they consumed the repository Actions secret `SERVER_PUBKEY`, while the official Android process receives its server public key from its imported profile via native argv `-pubkey`. The Android capture script already reads that exact `-pubkey` argument from `/proc/<pid>/cmdline` into a mode-0600 file under runner temp, without logging or uploading the value. In Run #70 the job was cancelled before the final native-key capture stage, so that exact value was not retained.

The manual Android workflow now has an optional input `run_exact_key_c_nk_probe` (default true). When enabled, after the Android capture finishes it:
1. Requires the exact 64-hex `-pubkey` captured from the running Android `libdnstt.so`; it explicitly refuses to fall back to `SERVER_PUBKEY`.
2. Builds the native C `engineb-xq-probe` on the same macOS ARM64 runner using OpenSSL 3.
3. Runs one C NK session to the direct authoritative endpoint `129.226.95.101:53`, suffix `ns-sgt.vipreem.my.id`, selector `1F`, one path, with `SC_XQ_TRACE=1`.
4. Keeps the C diagnostic log in the normal Android workflow artifact, but never prints or uploads the server key. The runner-temp key file is removed by an EXIT trap.

This is a new discriminating probe, not a repeat using the repository secret: it fixes the exact Android-vs-C server-public-key parity question while retaining the NK baseline. Outcomes:
- If C reaches authenticated Noise, smux and SSH banner, previous C failures may have used a mismatched server key or another run-specific setting.
- If C still receives XQ REJECT at seq=1 with the exact Android key, the server-key mismatch hypothesis is ruled out for this probe; the remaining distinctions are NK/KK app-lock policy and server XQ receive/admission behavior.
- If the Android key capture or C build fails, the artifact records that separately and no public key is exposed.

The workflow remains `workflow_dispatch` only; no push trigger was added and no run was started by this commit. M2 remains blocked until this manually dispatched parity probe provides a result or the server operator supplies app-lock/server XQ evidence.


## Run #71 — Android confirms Noise/XQ path, but exact-key C probe skipped after cancellation — 2026-12-28

[Run #52158765174](https://github.com/winpotatoaja/slowdnsC/actions/runs/52158765174) booted the Android 15 ARM64 guest, installed the official APK on adopted storage, imported the same profile, launched `libdnstt.so`, and captured one connection attempt. The user cancelled after the app remained at `Gagal`; artifact [engineb-android-qemu-diagnostics](https://github.com/winpotatoaja/slowdnsC/actions/runs/52158765174/artifacts/17996333707) uploaded successfully. The overall workflow conclusion is cancelled.

### What the app and PCAP prove

The app log records:
- `SlowDNS memilih 1F`;
- `Transport SlowDNS tersambung`;
- `Menyambungkan SSH`;
- `Mengautentikasi`;
- `ERR Login SSH gagal. Periksa akun.`.

The PCAP has 75 QTYPE64/SVCB queries and 75 corresponding NOERROR one-answer responses over 8.13 seconds. It decodes to the same control-first XQ sequence:
- Client control COUNTER 1;
- client DATA seq=0 / counter 2 with `00 30`;
- client DATA seq=1 / counter 3 with the 48-byte Noise message 1;
- server DATA seq=0 with `00 30`, ACK=2;
- server DATA seq=1 with its 48-byte Noise message 2, ACK=2.

Further bidirectional XQ DATA continues after the responder Noise message. The Android session again passes the XQ seq=1 boundary and progresses into SSH authentication. The generic SSH error does not prove the account is expired or identify the credential/policy reason.

### Exact-key C probe status

The native process monitor observed `libdnstt.so` and its `-pubkey` argument (64 hex characters). However, the final host-side retrieval stage did not finish: `native-pubkey-capture-status.txt` is absent from the artifact. The C exact-key probe is explicitly `skipped` in the GitHub Actions job because cancellation terminated the Android capture step. Do not claim this run compared server keys or tested C against the Android key.

### Workflow fix required before another run

The Android script currently polls the header status twelve times looking only for `Connected`, even after the app log has reached `Mengautentikasi` and `ERR Login SSH gagal`. For M2, SSH login success is not a prerequisite. The next workflow change should classify that log sequence as successful tunnel/Noise evidence, stop capture immediately, pull the private 64-hex `-pubkey` file into runner temp, and allow the already-existing C NK exact-key probe to execute. Keep the secret suppressed and remove the temp key on exit. Do not extract the app's private KK identity or change XQ/Noise protocol framing.

This run is valuable Android confirmation but makes no progress on the C live M2 gate because the C step did not run. No production C source change is justified by these results.


## Run #73 — early SSH-auth gate works; key handoff was blocked by unbounded ADB diagnostics — 2026-12-28

[Run #52164169575](https://github.com/winpotatoaja/slowdnsC/actions/runs/52164169575) emitted `ssh_auth_failure_after_slowdns_transport=true` and `connection_state=ssh-authentication-failed-after-slowdns-transport`. This confirms the intended early-stop detector is functioning: the official Android client reached SSH authentication after SlowDNS transport/Noise exchange, so waiting for a `Connected` header is unnecessary.

The output then stopped before `stop_capture` and `native_pubkey_capture=...`. Inspection of the script identified an unbounded `adb shell dumpsys activity activities` directly after classification, before key transfer. The finalizer also ran optional ADB diagnostics and postmortem collection that were not required to run the exact-key test.

Follow-up workflow-only commits `4dd600f00a6a17c40cae807dab076cd020a3e57f` and `9e4221c08ee7a306a7c824e808a40d47d5152353` now stop the native process monitor and copy the exact Android `-pubkey` into private runner temp immediately after the state gate. The copy, cleanup and optional activity dump are bounded; optional app-service/connectivity/tombstone work is skipped once SSH authentication has been reached. Essential logs are still redacted and retained. The workflow's public key is never added to its artifact or printed.

The in-progress Run #73 was created from an earlier script revision and cannot pick up these changes. Cancel that stale run before starting a new test from the latest `main`. Expected next evidence: `native_pubkey_capture=success`, then execution of **Run C NK with the exact server public key used by Android**. If the capture reports not found/failed, do not fall back to the unrelated repository `SERVER_PUBKEY` secret.

No C production implementation, QTYPE/SVCB encoding, XQ state machine or Noise framing was changed. M2 remains blocked pending the exact-key C NK result.


## Profile slowdnskey supplied directly — C-only live NK run started — 2026-12-28

The user supplied the complete Engine B profile directly. Its `slowdnskey` is the server public key required by the C live NK probe; an Android `-pubkey` process capture is redundant for this purpose. The 64-hex profile public key alone was placed in `Slow-Dns-C/testdata/engineb-profile-server-pubkey.hex`. SSH username and password were deliberately not stored in source, workflow, logs, or artifacts.

The Android QEMU test's `native_pubkey_capture=not_found` should not trigger another capture-only Android run. It only means the process monitor did not observe the running native command line in that attempt. The C live probe can use the public key already supplied in the profile.

New workflow: [Engine B C live NK probe with supplied profile server key](https://github.com/winpotatoaja/slowdnsC/actions/workflows/engineb-c-live-profile-key.yml). [Run #1 / 52172585606](https://github.com/winpotatoaja/slowdnsC/actions/runs/52172585606) was started on Ubuntu 24.04, building `Slow-Dns-C/build/engineb-xq-probe` and probing direct authoritative DNS `129.226.95.101:53`, suffix `ns-sgt.vipreem.my.id`, QTYPE `1F`, one path, Noise NK. Success requires `ENGINEB_XQ_SMUX_SSH_BANNER_OK`; this verifies the live Noise+XQ+smux path and SSH banner, not username/password authentication. If it fails at XQ/Noise, retain the trace to classify the exact boundary; do not switch to KK or infer a reason from generic REJECT alone.

The test workflow is back to `workflow_dispatch` only after the test push was queued. The test fixture contains only the supplied server public key. No C production source, QTYPE/SVCB framing, XQ state, or Noise handshake code changed.


## C live NK with supplied profile slowdnskey — authoritative REJECT reproduced — 2026-12-28

[Run #1 / 52172585606](https://github.com/winpotatoaja/slowdnsC/actions/runs/52172585606) built the C Engine B probe successfully on Ubuntu 24.04 and executed one live NK session using the exact `slowdnskey` supplied in the profile (not the unrelated GitHub `SERVER_PUBKEY`). Target: direct authority `129.226.95.101:53`, suffix `ns-sgt.vipreem.my.id`, QTYPE 64/SVCB (1F), one path.

Observed boundary:
1. XQ Control: authoritative NOERROR; gate opened.
2. Client XQ DATA seq=0 with Noise length prefix `00 30`: server replied ACK=1.
3. Client XQ DATA seq=1 with 48-byte Noise NK first flight: after retry, server returned XQ flags `0x04` REJECT in an authoritative NOERROR SVCB response.
4. C failed while reading responder Noise message. Noise authentication, smux, and SSH banner were not reached.

The correct profile server key therefore does not fix the C NK failure. This compares against Android Run #71, which imported the same profile and reached SSH authentication. The strongest next hypothesis is that the official client is using a different authorization/pattern (potentially KK enforced by AppLock), while C currently uses NK. This is not confirmed: the generic XQ REJECT contains no reason, and Android does not currently log its selected pattern.

Important key distinction: `slowdnskey` is the **server public key**. KK requires a separate authorized client static private identity; the SSH password is not that key. Do not extract the baked private identity from the official APK. Obtain server-side AppLock/NK-vs-KK policy/log evidence or determine the Android pattern through non-secret analysis before deciding on a C KK implementation. No repeat of the identical NK probe and no changes to XQ/Noise framing are justified by this result alone.

Artifact: [engineb-c-live-nk-profile-key](https://github.com/winpotatoaja/slowdnsC/actions/runs/52172585606/artifacts/18001601174).


## Android native binary metadata — AppLock implementation is present, selection still unproven — 2026-12-28

The Run #72 artifact's `libdnstt-arm64.so` was inspected without extracting, displaying, or exporting any key material. Its Go build metadata identifies `www.bamsoftware.com/git/dnstt.git/dnstt-client`, Go 1.27.3, `github.com/flynn/noise v1.0.0`, revision `4fb2bfdd89836f31a70e4fa2c85c1afa905ace19`, and `vcs.modified=true`.

Non-secret strings/function metadata include `noise.SetClientAppLock`, `noise.scClientStaticKeypair`, `noise.scOwnsSandbox`, and source paths `noise/sc_applock.go`, `noise/sc_applock_bind.go`, `noise/sc_applock_key.go`, and `noise/sc_owner_android.go`. This confirms the official ARM64 client binary contains a custom AppLock/client-static-key implementation. It does **not** by itself prove AppLock was enabled for this session or that KK was the selected handshake pattern; these functions may be compiled but not activated. The public baseline dnstt Noise package documents NK as its default pattern, but the artifact is a modified build, so baseline behavior must not be assumed for Engine B.

This gives the next analysis a concrete target: statically trace the non-secret AppLock enable/selection branch and its conditions, or obtain the server-side AppLock policy/log. Do not read or export `scClientStaticKeypair` contents or any baked private identity. No further Android QEMU run is required merely to capture the already-supplied server public key.

## Independent companion-source cross-check — the normal Android XQ path is Noise_KK when the baked identity is available — 2026-12-28

The static analysis above was cross-checked against the matching companion dnstt implementation snapshot at [BeatricKiersten/slow commit b1d0604](https://github.com/BeatricKiersten/slow/tree/b1d0604eddaaf8c112af214d0c836a8f79e19414/re/dnstt-build/www.bamsoftware.com/git/dnstt.git@v1.20260501.0).

The non-secret source control flow is explicit:
- `noise/sc_applock.go`: `SetClientAppLock(on)` enables the client lock only when `on` is true and `scAppPrivkey()` has `KeyLen` (32) bytes.
- `scClientStaticKeypair()` returns a usable pair only when the lock is on and both client static private/public halves are 32 bytes.
- `noise/noise.go`: `NewClient` starts from NK, but sets `config.Pattern = noise.HandshakeKK` and installs the client static pair when `scClientStaticKeypair()` returns true.
- The inspected XQ call site maps `main.xqDial` around source line 761 into the inlined `SetClientAppLock(true)` body (source-line map in Run #51632454486, around its `noise/sc_applock.go` line entries). Thus KK is the intended normal XQ-client path for this build when its baked app identity is available; NK is the fallback if it is not.

The companion server code provides the exact policy split:
- `dnstt-server/sc_applock_server.go`: `SLOWDNS_APP_LOCK=1|on|true|yes` activates strict mode only when the server binary has the app public key.
- `noise/sc_applock.go`: `scServerModes()` tries KK first. It appends anonymous NK only when strict mode is off; if strict mode is on, an NK first flight has no accepted fallback and fails at the first Noise message.

Sources: [client/server Noise AppLock logic](https://github.com/BeatricKiersten/slow/blob/b1d0604eddaaf8c112af214d0c836a8f79e19414/re/dnstt-build/www.bamsoftware.com/git/dnstt.git@v1.20260501.0/noise/sc_applock.go), [client/server Noise handshake integration](https://github.com/BeatricKiersten/slow/blob/b1d0604eddaaf8c112af214d0c836a8f79e19414/re/dnstt-build/www.bamsoftware.com/git/dnstt.git@v1.20260501.0/noise/noise.go), and [server strict-mode activation](https://github.com/BeatricKiersten/slow/blob/b1d0604eddaaf8c112af214d0c836a8f79e19414/re/dnstt-build/www.bamsoftware.com/git/dnstt.git@v1.20260501.0/dnstt-server/sc_applock_server.go).

### Applied to the current live evidence

- Android Run #72 used the same profile and progressed through the Noise responder exchange to SSH authentication. Its runtime metadata confirms the official `libdnstt.so` child process ran as UID 10148 beneath the installed package under `/mnt/expand/`; the monitor also observed the `-pubkey` option. The client runtime did not print a pattern-selection event, so the precise selected pattern was not directly logged. Given the static XQ call site and baked AppLock implementation, KK is the expected normal path when the embedded identity gate returns a pair.
- C live Run #1 used the profile's exact server `slowdnskey`, but the NK first flight at XQ seq=1 received REJECT. This is consistent with a strict AppLock server rejecting anonymous NK while accepting the official KK client.
- This does **not** prove the deployed `sgt.vipreem.my.id` server has `SLOWDNS_APP_LOCK` enabled. The companion source is corroborating implementation evidence, not a read of the running server environment. Another server-side admission/reassembly issue remains possible.

### Consequence for C

The C repository already has the KK client/session entry point, but it requires a separate authorized 32-byte client static private identity. The URI `slowdnskey` is the **server** public key and the SSH password is unrelated. Do not derive, extract, or reconstruct the 1FTunnel app private identity from the APK. A C KK live test is possible only after an authorized client identity is provisioned for C and the server is configured with its matching app public key, or the server operator confirms NK compatibility is enabled. Do not repeat the same NK probe or alter the XQ/Noise framing.

## C KK live preflight — authorized client identity secret is not configured — 2026-12-28

[Run #1 / 52174404430](https://github.com/winpotatoaja/slowdnsC/actions/runs/52174404430) built `build/engineb-xq-probe` successfully. Its protected KK preflight read the repository Actions secret `ENGINEB_CLIENT_STATIC_KEY`; GitHub injected an empty value. The workflow therefore recorded `c_live_kk_probe=not_run_missing_authorized_client_identity` and exited before sending any KK packet. No private key value was printed, stored, or uploaded. The artifact [engineb-c-live-kk-profile-key](https://github.com/winpotatoaja/slowdnsC/actions/runs/52174404430/artifacts/18001212239) contains only the non-secret preflight status.

This run is **not** a KK handshake failure and provides no evidence that the server rejects KK. It establishes that the repository currently has no provisioned C client identity secret. The C KK implementation can be tested live only after the Engine B server operator provides an authorized 32-byte client static private identity that matches a public identity accepted by that server, and the corresponding secret is provisioned as `ENGINEB_CLIENT_STATIC_KEY`. The SSH account password and profile `slowdnskey` cannot replace it.

Current evidence state:
- C NK using the exact supplied profile server public key reaches XQ Control and seq=0 ACK, then receives authoritative XQ REJECT for seq=1.
- Official Android with the same profile progressed through responder Noise and reached SSH authentication; static XQ call-site/source evidence indicates it selects KK when the baked identity gate yields a valid pair.
- The Android UID/path prerequisites observed in Run #72 were met (UID 10148 and APK under `/mnt/expand/`), but the full signer/ownership gate and runtime-selected pattern were not directly logged.
- The C KK live path was not exercised because the server-authorized client identity is absent.

Do not repeat the same C NK probe, send a random/unregistered KK key, extract the APK-baked app private identity, or modify XQ/Noise framing. The next useful input is either (a) a server-operator-provisioned C client identity and confirmation that its public key is accepted, or (b) server-side configuration/log evidence showing the active `SLOWDNS_APP_LOCK` and NK fallback policy. Until one of those is available, the live C M2 gate is externally blocked.


## Direct SSH authentication using the protected profile URI — 2026-12-28

A separate direct SSH test now consumes the existing repository Actions secret `ENGINEB_PROFILE_URI`. The workflow parses the URI in memory, masks the full URI and password, and invokes OpenSSH password/keyboard-interactive authentication only; it does not print or upload the profile or password.

Evidence:
- The earlier TCP reachability probe [Run #1](https://github.com/winpotatoaja/slowdnsC/actions/runs/52177987029) resolved `sgt.vipreem.my.id` to `129.226.95.101`, connected to TCP/22, and read an OpenSSH 8.9 Ubuntu banner.
- The direct authentication probe [Run #1](https://github.com/winpotatoaja/slowdnsC/actions/runs/52178771908) successfully read the `ENGINEB_PROFILE_URI` secret and attempted password authentication for the URI's SSH user against its host and port.
- The SSH server advertised `publickey,password`, but the password-only attempt ended with `Permission denied (publickey,password)`. No SSH authentication succeeded.

Interpretation:
- Host resolution, TCP/22 reachability, and the SSH protocol banner are confirmed.
- This runner's direct SSH attempt with the profile credentials was rejected. That is consistent with an incorrect/expired credential or a server-side account/source-policy restriction; the client-side result alone does not distinguish these causes.
- This was a direct SSH test, outside the SlowDNS/XQ tunnel. It does not establish whether the same credentials behave differently when the official app connects through its tunnel. It also does not change the earlier C Noise gate result or provide the authorized KK client identity.
- Do not classify the account as expired solely from this result. The server-side SSH authentication log or operator confirmation is needed to identify the rejection reason.

The reusable workflow `.github/workflows/engineb-direct-ssh-auth.yml` is restored to manual-only (`workflow_dispatch`). The temporary push trigger and marker were removed. No production C protocol/framing code was changed.


## Reopened official-client identity analysis — baked Noise app key and server policy — 2026-12-28

The official native library was re-opened from the Run #72 Android diagnostic artifact, and its static disassembly artifact was re-inspected. This is the exact ARM64 library pulled from the installed official 1FTunnel v0.7.26 (build 152) package; its SHA-256 is `d4159e146a04cf8a9f1efa06efdcb41b6194effa30b1c8ecfb0e0db62c6c6527`. The APK itself was not re-downloaded in this pass; the installed APK's native library and the previously captured DEX/profile analysis were used.

### Confirmed client-side mechanism

The binary function map contains `noise.scReconstructKey`, `noise.scClientStaticKeypair`, `noise.scMatchesSigner`, `noise.scOwnApkPath`, `noise.scOwnApkPathFromExe`, `noise.scParseOwnApkCertSha256`, `noise.scParseApkCertSha256`, `noise.scOwnsSandbox`, and `noise.init.0`. The source-line map ties these functions to the client AppLock/key-binding code. Static control-flow inspection of `noise.init.0` shows it checks the Android sandbox predicate and then performs the signer-matching path before making the embedded identity available.

The companion client source at [commit b1d0604](https://github.com/BeatricKiersten/slow/blob/b1d0604eddaaf8c112af214d0c836a8f79e19414/re/dnstt-build/www.bamsoftware.com/git/dnstt.git@v1.20260501.0/noise/sc_applock.go) documents the key behavior:
- The client has a build-time-injected static Curve25519 private identity and its public half. The private half is XOR-obfuscated in the native library and reconstructed internally; it is not generated anew for every connection.
- `SetClientAppLock(true)` activates the client lock only when a valid 32-byte baked private key exists.
- `NewClient` selects Noise_KK and installs the static client keypair when that gate succeeds; otherwise it remains on Noise_NK.
- The key is a separate long-term client identity. It is not the URI's `slowdnskey` (server Noise public key), and it is not the SSH username/password.

The binary's signer/sandbox routines are additional client-side restrictions around use of the baked identity. The Run #72 runtime evidence met the first visible sandbox conditions (UID 10148 and installed APK under `/mnt/expand/`), but no runtime event records the final signer-gate result or selected Noise pattern. The PCAP proves that the official session received the responder Noise message and progressed to SSH authentication; it does not, by itself, distinguish KK from NK.

### Confirmed server-side policy semantics, but not the live host setting

The companion server implementation at [sc_applock_server.go](https://github.com/BeatricKiersten/slow/blob/b1d0604eddaaf8c112af214d0c836a8f79e19414/re/dnstt-build/www.bamsoftware.com/git/dnstt.git@v1.20260501.0/dnstt-server/sc_applock_server.go) applies strict AppLock for `SLOWDNS_APP_LOCK=1|on|true|yes` only when the server binary also has the app public key baked in. When strict mode is active, the server omits anonymous Noise_NK fallback and accepts the app-identity Noise_KK path. When strict mode is off, its Noise server tries KK first and then still allows anonymous NK. A server build without the baked app public key cannot activate this lock and stays on the NK-compatible behavior.

This explains the key distinction:
- AppLock is not an SSH/port-22 setting. It authenticates the client at the Noise layer before smux/SSH.
- The server does not cryptographically inspect the Android APK signer. It verifies proof of possession of the pre-shared client static key in Noise_KK. The APK signer/sandbox checks are local controls intended to restrict when the official client releases/uses that embedded identity.
- A non-official C client is not inherently impossible. It can use NK if the deployed server allows NK fallback, or use a separately provisioned client identity if the server is configured to trust that identity.
- If the deployed server is strict and pins only the official app public identity, a C client without the corresponding authorized private identity cannot complete KK. A different C key will not match that pinned identity unless the server is changed/rebuilt to authorize it (the inspected companion implementation has one baked app public identity, not a generic multi-client allowlist).

### Applied to current C evidence

The C profile-key NK live attempt reached XQ control and ACKed DATA seq=0, then got XQ REJECT at DATA seq=1. That is consistent with a strict AppLock server rejecting anonymous NK, but the REJECT carries no policy reason and the running server's environment/binary has not been inspected. It is therefore **not proof** that `SLOWDNS_APP_LOCK` is enabled. The different resolver path between the Android guest and the direct-authority C probe also remains a comparison variable.

The C implementation already has a KK session entry point, but it requires a legitimate 32-byte client static private identity whose public half is accepted by the server. The repository's `ENGINEB_CLIENT_STATIC_KEY` preflight was empty, so no KK packet was sent. Do not extract, reconstruct, print, or repurpose the APK-baked private identity; do not send a random KK key; do not repeat the identical NK probe or change XQ framing without new evidence.

### Current decision

1. The official APK does contain a build-time app static identity with local signer/sandbox restrictions; this is no longer merely a generic AppLock hypothesis.
2. The exact live value of `SLOWDNS_APP_LOCK` on `sgt.vipreem.my.id` remains unknown.
3. The next useful evidence is a server-operator confirmation of the active flag and whether the deployed server binary contains the matching app public key, or an operator-provisioned alternate C client identity accepted by the server.
4. The supplied SSH account is confirmed by the user to be expired. No more SSH password/authentication probes are needed; that fact is independent of the Noise/XQ compatibility gate.

No production C protocol/framing code was changed by this analysis.


## C live NK via Cloudflare recursive resolver — same XQ REJECT boundary — 2026-12-28

[Run #1 / 52182939462](https://github.com/winpotatoaja/slowdnsC/actions/runs/52182939462) rebuilt the native C probe successfully and repeated the profile-key Noise_NK session using Cloudflare recursive DNS `1.1.1.1:53`, QTYPE 64/SVCB (`1F`), suffix `ns-sgt.vipreem.my.id`, one path, and the same supplied profile server public-key fixture. No SSH credentials or client static key were used.

Observed sequence:
1. Recursive DNS returned a valid NOERROR SVCB response for the XQ control query; XQ gate opened.
2. Client DATA seq=0 containing the two-byte Noise length prefix `00 30` received cumulative ACK=1.
3. Client DATA seq=1 containing the 48-byte Noise_NK first flight was retransmitted.
4. The corresponding recursive-DNS SVCB response decoded to XQ flags `0x04` (REJECT). C then failed while waiting for the responder Noise message. No smux or SSH banner was reached.

### Interpretation

The direct-authority C NK run and this Cloudflare-recursive C NK run reach the same boundary: control succeeds, seq=0 is ACKed, and seq=1 is rejected. This makes the choice between direct authoritative DNS and the tested recursive resolver an unlikely explanation for the observed rejection. The recursive resolver successfully transported ordinary Engine B SVCB/XQ responses, so the failure is not simply inability to query the zone through a recursive resolver.

This still does **not** prove that the deployed server has strict `SLOWDNS_APP_LOCK` enabled. The XQ REJECT is a generic protocol-level response with no policy reason. Strict AppLock rejecting anonymous NK remains consistent with the official-client identity findings, but server-side runtime configuration or an authorized KK session is needed to establish that cause. No KK packet was sent because no authorized C client identity is provisioned.

No production C protocol/framing code was modified. Do not repeat the same NK probe against another ordinary resolver or alter XQ/Noise framing without new distinguishing evidence. Next gate remains external: operator confirmation of server AppLock/NK fallback policy, or an operator-provisioned C static identity whose public key is accepted by the server. Keep the work focused on DNS/XQ/Noise; the SSH account is confirmed expired and does not need further authentication tests.

The temporary push trigger for this diagnostic workflow was removed immediately after the run started; `.github/workflows/engineb-c-live-recursive-resolver.yml` is now manual-only (`workflow_dispatch`).


## Noise KK with fresh X25519 identity — live server rejects unregistered key — 2026-12-28

[Run #1 / 52184210480](https://github.com/winpotatoaja/slowdnsC/actions/runs/52184210480) built the C probe and generated a fresh one-run X25519 client keypair using OpenSSL `genpkey -algorithm X25519`. The private scalar was written to a mode-0600 temporary file, consumed by the C KK API, and never printed, committed, cached, or uploaded. The public-key fingerprint (not the key) was recorded in the runner log. The profile's server public key was used; DNS path was Cloudflare recursive `1.1.1.1:53`, QTYPE 64/SVCB, suffix `ns-sgt.vipreem.my.id`, one path.

### Observed result

- Native C build: PASS.
- Fresh Curve25519/X25519 keypair generation and 32-byte private-key file preparation: PASS.
- XQ control: NOERROR; gate opened.
- DATA seq=0 Noise length prefix `00 30`: ACK=1.
- DATA seq=1: client sent a 48-byte Noise_KK first message; after retry the server returned XQ `REJECT` (`flags=0x04`).
- No responder Noise message, Noise authentication, smux, or SSH banner was received.

The run was a real KK attempt, unlike the earlier missing-secret preflight. It proves the C KK path transmitted a first flight with a newly generated identity, but it does **not** prove that the server supports or authorizes that identity. Since the public key was generated randomly for this one run and was not registered with the operator, rejection is expected if the server pins the official app identity. The generic XQ REJECT still does not reveal the active server policy and does not conclusively prove strict `SLOWDNS_APP_LOCK`.

### Key generation versus the official app identity

The C path uses standard X25519 via OpenSSL EVP:
- the temporary keypair is generated by OpenSSL's X25519 key generator;
- `src/noise.c` consumes a 32-byte raw client private key using `EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, ...)`;
- its public half is derived with `EVP_PKEY_get_raw_public_key`;
- the KK first message uses the static-static DH result with the profile's server static public key.

This is the standard Curve25519/X25519 mechanism; the probe did not use a custom or incompatible curve/key encoding.

The official APK is different: its companion implementation describes a fixed build-time-injected application keypair. The private half is XOR-obfuscated in the native library and reconstructed internally; a sandbox/signer gate controls whether the client uses it. It is not a fresh key derived from the APK signer or generated for every connection. The APK's signer check is an authorization gate; it is not a reproducible key-derivation recipe. Reproducing the official identity would require the actual embedded private identity, not merely copying the X25519 algorithm.

Do not extract, reconstruct, expose, or reuse the official app's private identity, and do not attempt to bypass its signer/sandbox checks. A fresh C key can be used with KK only when its public key is explicitly accepted by the server. The current test public key was not registered and is not retained after the runner job.

### Decision

- The generated-key KK trial is now exercised and rejected at the same XQ DATA seq=1 boundary as NK.
- No further random KK key trials are useful; each new random key would still be unknown to a server that pins one identity.
- Because the user has client-only access, a server operator must either permit NK fallback or authorize a separately generated C public key. If neither is offered, an independent C client cannot authenticate to a server that strictly pins the official app identity.
- No production C protocol or key-generation code was changed. The generated-identity workflow is manual-only (`workflow_dispatch`).


## 7. AppLock identity path — source audit update (2026-12-28)

A focused source read of the companion AppLock control flow and the current C call graph confirms:

- 1FTunnel's conditional client identity is a build-time static Curve25519 keypair. Its private half is reconstructed in memory from XOR-obfuscated build material and used only when the client AppLock/signer/sandbox gates allow it. The expected pattern is KK when the identity is available; otherwise the client remains on NK.
- The C probe already supports an independently provisioned client identity using `--noise-mode kk --client-static-key-file PATH`. The key file must be regular and private (no group/other permission bits); the secret is not passed in argv. C derives its public half internally, performs KK, and opens smux only after the responder message authenticates.
- The profile's `slowdnskey` is the server public key, not the client identity.
- The local C/Go KK oracle is already covered by previous passing validation. The generated-key live probe [Run #52184210480](https://github.com/winpotatoaja/slowdnsC/actions/runs/52184210480) was rejected before Noise message 2 because the new client identity was not known to the server; do not treat that run as a KK algorithm failure or proof of server strict mode.

**Implementation decision:** no speculative change to `noise.c`, XQ framing, or the existing KK key loader is justified. Do not extract/reconstruct the official app private identity or repeat random live KK probes.

**Local integration gap: CLOSED for the probe path.** [Run #52226380509](https://github.com/winpotatoaja/slowdnsC/actions/runs/52226380509) passed the C XQ → Noise_NK → smux handoff and the same C XQ → Noise_KK → smux handoff using a temporary test-only identity provisioned to the local responder. Both reached the synthetic SSH banner and verified the C SSH identification. This proves the C components compose correctly against that independent local responder; it is not a real Engine B session.

**Remaining useful validation:** obtain server-operator confirmation of NK fallback/AppLock policy, or a separately provisioned C client identity accepted by the deployed server. No client-side test can infer the deployed server's private AppLock setting from a generic XQ REJECT.

## Local integrated DNS/XQ/Noise/smux harness — 2026-12-28

**Status: PASS — [GitHub Actions Run #52226380509](https://github.com/winpotatoaja/slowdnsC/actions/runs/52226380509).**

The manually scoped loopback integration test ran the actual C Engine B XQ runtime against an independent responder. It did not contact the production Engine B endpoint.

### Verified in both Noise modes

- C built successfully with the test-only SD_XQ_TESTING resolver-port override. The production executable and default DNS port were not changed.
- The first control-only XQ exchange returned NOERROR/SVCB and opened the C runtime's transmit gate.
- DATA seq=0 carried the two-byte Noise length prefix 00 30 and received cumulative ACK=1.
- DATA seq=1 carried the 48-byte Noise M1. The responder decoded the C carrier and observed the payload labels split as 63+40.
- The independent Go Noise responder authenticated M1 in NK and KK modes and returned a 48-byte M2. The C client logged NOISE_NK_AUTHENTICATED and NOISE_KK_AUTHENTICATED.
- The responder decrypted subsequent Noise transport records and received smux v2 client stream ID 1.
- It returned a synthetic SSH-2.0-EngineB-Local-Test banner. The C probe printed ENGINEB_XQ_SMUX_SSH_BANNER_OK, and the responder verified the client's SSH identification.
- Both cases ended with their explicit PASS markers, followed by ENGINEB_XQ_LOCAL_NK_AND_KK_DNS_NOISE_SMUX_INTEGRATION_PASS.

### What this proves — and what it does not

This closes the local integration gap for the current C probe: the DNS/SVCB carrier, XQ stream delivery/reassembly for the handshake, Noise NK/KK state machines, encrypted record transport, smux stream handoff, and SSH identification framing work together against an independent test responder.

The responder is not the deployed Engine B server. Its KK identity is generated for the test and explicitly configured on that responder; this does not imply that the production server authorizes the C identity. The synthetic SSH banner is not a real SSH authentication or application-traffic test. Therefore M2/M3/M4's live-server requirements and the M5 real Engine B acceptance gate remain open.

Run manually from the repository root with make -C Slow-Dns-C test-engineb-xq-integration, or use the manual-only workflow [Engine B local XQ DNS Noise smux integration](https://github.com/winpotatoaja/slowdnsC/actions/workflows/engineb-xq-local-integration.yml). The workflow was temporarily push-triggered only to start Run #52226380509; the temporary push trigger was then removed. The committed workflow now has only workflow_dispatch and is not part of the default make test target.


## Run #76 — Frida target-process attach race and client-side continuation (2026-12-28)

**Run:** [#52231289193](https://github.com/winpotatoaja/slowdnsC/actions/runs/52231289193)  
**Conclusion:** cancelled after diagnostic output was collected. The app session had already reached SSH authentication after SlowDNS transport.

### What the artifact proves

- Frida server started and the Python observer reached `instrumentation_ready=true`.
- The observer status recorded `target_process_seen=false`, with an empty host log and no hook events. Therefore no AppLock/Noise branch observation was made.
- The native process monitor later recorded PID 3960 named `libdnstt.so`, parent PID 3480 named `com.oneftunnel.app`, running from the adopted APK path under `/mnt/expand/`.
- The prior observer enumerated processes once before the Connect action, then waited only for Frida spawn notifications. It did not perform another process scan after the app launched its native child.

**Interpretation:** Run #76 is an observer attach-timing failure. It does not establish NK or KK, and it does not invalidate the statically verified hook addresses or the successful official-app transport/Noise-to-SSH milestone.

### Client-side correction committed

The host observer in `.github/scripts/engineb-noise-mode-instrument.py` now polls the Frida device process list throughout the connection attempt and attaches when the exact `libdnstt.so` process appears. Spawn-gated processes are resumed only when they were actually delivered as suspended spawn events; a process discovered by polling is already running and is not spuriously resumed. Status records distinguish target-process discovery, PID/name, hook installation, and the actual NK/KK branch event.

The runtime note is updated at `research-artifacts/apk-inspection/engine-b/runtime-noise-mode-instrumentation.md`. The exact library SHA guard and the safe observation whitelist remain unchanged. No key material, private-key buffer, signer digest, or x0-x5 register contents are read. No production C protocol source has been changed.

### Next execution

Run the corrected observer once with the same official APK build and profile. A valid result requires all of:
1. the exact target process is discovered;
2. `hooks_installed` is recorded for that PID;
3. the AppLock atomic and `keypair_branch` events are recorded for that PID;
4. the same app session reaches SSH authentication/connected state.

If this corrected observer still cannot observe the branch, preserve the PCAP/process diagnostics and switch to a different safe client-side observation point. Do not repeat the same one-shot process scan, do not change XQ/Noise framing without new wire evidence, and do not extract or reconstruct the APK's embedded private identity.

### Client-only execution constraint

This current work plan proceeds using evidence and instrumentation available from the client APK, client runtime, C source, PCAPs, and local independent responders. Earlier historical notes that list asking an operator for configuration/logs or a client identity are not the next action for this work. Do not instruct the user to contact an operator, send a message, or request operator confirmation. When a fact cannot be observed from the client side, mark it unknown and continue with the remaining client-side analysis rather than turning it into an operator-contact task.


### Corrected observer validation — Run #77

The corrected client-only observer workflow was launched as [Run #52250102542](https://github.com/winpotatoaja/slowdnsC/actions/runs/52250102542) from test commit `9d0dc1c2461d2e3639385342abce84dc8380ec56`. At the time this note was written, the run and its Android QEMU job were both `queued`; no runtime result is claimed yet.

The temporary push trigger was removed immediately after dispatch. The workflow file on `main` is restored to `workflow_dispatch` only. The optional native-process metadata monitor and exact-key C probe are disabled for this run; the Frida observer performs repeated process enumeration itself.


### Run #77 — Frida bootstrap failure before Android launch

[Run #52250102542](https://github.com/winpotatoaja/slowdnsC/actions/runs/52250102542) failed at workflow step **Prepare matching Frida ARM64 server and host client**. The downloaded release metadata and asset name were resolved, but the binary download returned HTTP 403. Android SDK installation, emulator boot, app installation, and the corrected process-polling observer were therefore not executed. The run gives no result about the observer correction.

The workflow now pins Frida server and Python client to **17.32.3**, the exact version recorded as successfully prepared in Run #76. The official frida-server-17.32.3-android-arm64.xz release asset exists. This removes the moving latest release lookup from the bootstrap path. The next run is intended to validate the fixed bootstrap and the previously committed late-process polling together; no production C protocol change is involved.


### Corrected observer plus pinned Frida — Run #78

Run [#52251755488](https://github.com/winpotatoaja/slowdnsC/actions/runs/52251755488) was started from test commit `246212bd53570d43c2e101d7bd7df12e70bd9bf3`. It combines the repeated Frida process polling with the pinned Frida 17.32.3 server/client. At the initial status check the Android QEMU job was `in_progress`; no emulator or Noise-mode result is claimed yet. The workflow on `main` has already been restored to `workflow_dispatch` only.

## 2026-12-28 — Optional Noise observer made fail-soft

The Frida runtime Noise-pattern observer is diagnostic-only. A Frida download/setup error,
observer attach error, timeout, or missing NK/KK branch observation now skips that observer,
cleans up its local/Android Frida processes, and allows the Android profile import, Connect
attempt, DNS capture, and diagnostic artifact upload to continue. The Frida preparation step
has continue-on-error plus a 10-minute cap; download has a 90-second cap. The host observer
has a bounded startup wait/run time and TERM/KILL cleanup. Missing Noise evidence is explicitly
recorded as SKIPPED_NON_FATAL, never as PASS, and no longer exits the capture script with
status 26. Core Android emulator/ADB/SlowDNS failures remain failures.

### Fail-soft observer validation — Run #79

Run [#52256364877](https://github.com/winpotatoaja/slowdnsC/actions/runs/52256364877) was triggered from test commit `0a1b3470f3e9c2c739774fbcb2012894274ecb90` to validate the optional Frida Noise observer's fail-soft behavior. The temporary push trigger was immediately removed; the workflow on `main` is restored to `workflow_dispatch` only. The run was initially queued. Its result is pending; no runtime pass/fail is claimed here.

## Run cancellation verification — 2026-12-28

- The Android QEMU workflow previously used `cancel-in-progress: false`, so a newer run could remain pending rather than replacing an active run.
- Changed the workflow concurrency policy to `cancel-in-progress: true` for group `engineb-android-qemu-arm64-tcg`.
- Triggered a one-shot no-op Run [#52264729497](https://github.com/winpotatoaja/slowdnsC/actions/runs/52264729497) with its Android job guarded by `if: false`. This entered the same concurrency group and caused the active Android capture Run [#52256364877](https://github.com/winpotatoaja/slowdnsC/actions/runs/52256364877) to finish with conclusion `cancelled`.
- The no-op run itself completed with conclusion `skipped`; it did not boot another emulator.
- The temporary push trigger and marker file were removed. The workflow is restored to `workflow_dispatch` only, with `cancel-in-progress: true` retained.
- A repository-wide Actions run check returned no active queued, pending, waiting, or in-progress runs at verification time.

## Run #79 artifact diagnosis and Frida attach retry — 2026-12-28

Artifact [engineb-android-qemu-diagnostics](https://github.com/winpotatoaja/slowdnsC/actions/runs/52256364877) was downloaded and inspected after Run #79 was cancelled. It confirms:

- Frida server/client version 17.32.3 was prepared successfully; the 85,826,152-byte ARM64 server was pushed to Android successfully.
- The observer enabled spawn gating and completed its process inventory.
- It discovered the exact `libdnstt.so` target as PID 3675 and recorded `target_process_seen=true`.
- The sole attach attempt failed with `target_attach_failed:ProcessNotRespondingError`. The observer did not install the JS hook, and no AppLock or NK/KK branch event was emitted. The host log was empty.
- Android transport capture independently reached SSH authentication. Run #79 was later cancelled, with its diagnostic artifact successfully uploaded.

**Interpretation:** the remaining Frida failure is at the target-process attach/injection stage, after process discovery and Frida bootstrap. It is not evidence of an invalid Noise branch address or a C transport failure.

**Client-side observer refinement committed:** retry only `ProcessNotRespondingError` up to three times with bounded backoff, checking that the same PID still exists before retrying. Preserve the exception message/type per attempt. During cleanup, save the Frida server runtime log and a restricted `/proc/<pid>/status` field set (Name/State/Pid/PPid/Uid/Gid/Threads/TracerPid) before terminating the server. Do not capture process command lines, environment variables, memory, or key material.

The next full Android attempt should be deferred until the updated Python/shell syntax validation passes. If attach still fails, the saved server log and target process state should distinguish a transient attach race from an injection/permission failure. Do not change C Noise/XQ or repeat random KK probes based on this observer error.

### Bounded Frida attach retry validation — Run #81

The observer now retries only `ProcessNotRespondingError` up to three times after the initial attach, using 0.5s, 1s, and 2s delays and verifying the same PID still exists before each retry. Each attempt's exception type and bounded error text are recorded. Cleanup preserves `frida-server-runtime.log` and a restricted `/proc/<pid>/status` field set before stopping Frida.

The revised retry function passed local Python syntax validation and two fake-device simulations: transient failure followed by success on attempt 3, and bounded exhaustion after 4 failed attempts with the diagnostic failure captured. The shell cleanup function passed local `bash -n`. These are targeted function tests; the full helper and observer syntax checks remain in the workflow's **Validate Android instrumentation scripts** step.

Run [#52266161078](https://github.com/winpotatoaja/slowdnsC/actions/runs/52266161078) was triggered from test commit `87e82ecf8446b278d8354603fc3e8a2083eaabcf`. At the time of this note it is queued. The temporary push trigger has been removed; `main` is restored to manual-only, with `cancel-in-progress: true` retained.

## Run #81 connection summary and diagnostic follow-up — 2026-12-28

The user-provided Run #81 summary again records:

- `ssh_auth_failure_after_slowdns_transport=true` and `slowdns_transport_and_noise_exchange=app-reached-ssh-authentication`. The session therefore completed the SlowDNS transport/Noise exchange sufficiently to reach SSH authentication; SSH login itself remained unsuccessful.
- The VPN consent UI snapshot reported `ui_test_automation_null_root`. The capture script treats this as a nonfatal UI hierarchy failure and continues. The next helper revision now preserves bounded `dumpsys activity lastanr` and `dumpsys window windows` output when this occurs.
- Noise mode still was not observed and the optional diagnostic remained `SKIPPED_NON_FATAL`. The summary supplied by the user did not include attach attempt/error details, so it does not prove whether the bounded retries exhausted or another observer failure occurred.

The Android QEMU Run [#52266161078](https://github.com/winpotatoaja/slowdnsC/actions/runs/52266161078) was still reported by GitHub as `in_progress` at the time of inspection, with the emulator/capture step active and no artifact yet available. The just-committed expanded summary fields therefore apply to the next checkout, not retroactively to this run.

The helper now prints the target PID, whether Frida attached, retry attempt sequence, retry trace, bounded exception detail, and final instrumentation error into the same Noise validation summary. This avoids needing to infer the cause from `instrumentation_result=FAIL` alone. No new Android run was started while Run #81 remained active, because concurrency is configured to cancel an older run when a new one enters the same group.

## Run #81 artifact — Frida attach succeeded; first hook installation failed (2026-12-28)

Run [#52266161078](https://github.com/winpotatoaja/slowdnsC/actions/runs/52266161078) was manually cancelled by the user after the capture reached the SSH-authentication milestone. The artifact was uploaded successfully before cancellation.

Evidence from `noise-mode-instrumentation-status.txt` and `noise-mode-observation.jsonl`:

- Frida server/client 17.32.3 started and the exact `libdnstt.so` process was discovered as PID 4302.
- `target_hook_attached=true` and `target_attach_attempts=1`: device attach and script load succeeded on the first attempt. The bounded attach retry was not used.
- The Frida JS runtime then emitted `unable to intercept function at 0x644c118750; please file a bug`. Because the old hook script called `Interceptor.attach(newClientEntry)` first and did not catch that exception, the JS script aborted before it attempted the keypair branch or KK template hook.
- No AppLock/Noise branch event was recorded. This is a JS interceptor-installation failure, not a Frida process-attach failure and not evidence that the static branch offsets are wrong.
- The app log independently records selector `1F`, SlowDNS connected, SSH connect/authentication, and SSH login failure. This confirms the carrier reached SSH authentication.
- `vpn-consent-or-connecting` UI hierarchy capture returned UiTestAutomationBridge null root. The window-focus capture listed an Android SystemUI ANR dialog window, but `dumpsys activity lastanr` reported no ANR since boot and MainActivity remained resumed. Treat this as a separate UI automation/SystemUI capture limitation, not a transport failure.

**Observer redesign committed after this run:** do not intercept the Go `NewClient` entry at VA `0x6e8750`. Install the conditional keypair branch at VA `0x6e88b8` and the KK template-copy point at VA `0x6e88c0` independently, each inside its own try/catch. A failure at one site must not prevent installation of the other. Read only the keypair-availability bit, selected template VA, and low AppLock atomic byte. The selected template value from the branch is sufficient to distinguish NK (`0x8600a0`) from KK (`0x860100`); the KK copy hook is supplemental.

The Python observer now records each hook installation result/error separately. The shell summary now reports branch hook state, per-hook failures, selected template VA, and process attach details. Existing bounded retry for transient `ProcessNotRespondingError` remains as a separate fallback. No C transport/Noise source code was changed.

## Independent Noise-branch hook validation — Run #82

Run [#52274847125](https://github.com/winpotatoaja/slowdnsC/actions/runs/52274847125) was triggered from test commit `a452f06f8a1ece579adc35c6fdd2f5b5a81892e7` to validate the revised Frida observer that skips the Go `NewClient` entry hook and installs the keypair-branch and KK template-copy hooks independently. The run was initially queued. The workflow was restored immediately to `workflow_dispatch` only with `cancel-in-progress: true` retained. The optional exact-key C probe remains disabled unless explicitly selected.

The user manually cancelled this run after it remained active without new log output. The artifact was uploaded and inspected:

- The workflow's shell/Python/JavaScript instrumentation preflight passed.
- The app connected through SlowDNS and reached SSH authentication (ssh_auth_failure_after_slowdns_transport=true).
- The revised observer discovered PID 5316 as libdnstt.so, but Frida's first attach failed with ProcessNotRespondingError: "process with pid 5316 either refused to load frida-agent, or terminated during injection". The same PID had disappeared before the bounded retry check. No JS hook was installed and no NK/KK or AppLock observation was emitted.
- This is an attach/injection failure, not a hook-address result and not a transport failure. The Run #81 hook-installation issue and this Run #82 attach failure are separate failure points.
- The workflow log reached noise_mode_frida_server_cleanup=complete at 10:55:47 UTC, then emitted no further script output until cancellation at 11:14:36 UTC. In the helper, the next packet-capture cleanup called sudo kill -INT "$CAPTURE_PID" followed by an unbounded wait "$CAPTURE_PID". The tcpdump.log contained only its listening line, and the PCAP was finalized at cancellation. This identifies the unbounded packet-capture wait as the likely workflow hang.

**Cleanup fix committed:** ab9dd877ed2cbee3a526e4472385bb2f0060dc54 updates .github/scripts/run-engineb-android-configfile.sh to locate the exact tcpdump process by its unique PCAP path, signal that process (rather than only the sudo launcher), poll for graceful exit, and use bounded TERM/KILL fallbacks before reaping the background job. The fix is isolated to CI capture cleanup; no C protocol source was changed.

The workflow remains workflow_dispatch only. Do not repeat the full Android QEMU run just to retest the already-known SlowDNS→SSH milestone. First validate the bounded cleanup change and then address Frida's process attach/injection behavior as a separate observer problem. No NK/KK conclusion is established by Run #82.


## Frida observer continuation after transient native-process attach failure — 2026-12-28

Run #76 artifact [#52231289193](https://github.com/winpotatoaja/slowdnsC/actions/runs/52231289193) was also compared. It confirms Frida 17.32.3 and the ARM64 server bootstrap worked, but that observer run saw no target spawn before its observer window ended. Across Runs #76, #81, and #82, target discovery/attach is intermittent: no target spawn in #76, successful attach followed by a JS hook-entry relocation failure in #81, and ProcessNotRespondingError during attach in #82.

**Run #82 code-path finding:** the Python observer set its global fatal_error event for any target attach failure. Its main loop then exited immediately, so one dead/transient PID prevented later process polling from discovering a replacement libdnstt.so PID during the same app connection. This is independent of the Frida JS hook offsets.

**Observer continuation fix committed:**

- Commit `31aa9f8c26087a0603dcd02a7f7dd39738cf66fd` makes target attach failure nonfatal per PID. The failed PID, final attempt count, and error type are recorded; the observer continues scanning and can attach a later libdnstt.so process with a new PID. Fatal observer errors remain reserved for Frida script/runtime or invalid evidence conditions.
- Each target observation records its discovery source (`spawn-gating`, `initial-enumeration`, or `process-poll`).
- Commit `2095aae0059f7d0d005f50697adf14e676fd51ec` extends the observer timeout from 120 to 240 seconds and adds per-PID attach failure/discovery-source fields to the SSH-session validation summary.
- The prior bounded tcpdump shutdown fix remains in place at commit `ab9dd877ed2cbee3a526e4472385bb2f0060dc54`.

No Android QEMU rerun was started for these changes. The existing workflow's pre-emulator validation step (`bash -n`, `python3 -m py_compile`, `node --check`) will provide syntax validation on the next dispatched run. Until then, these latest observer edits are committed but not yet runner-validated. The next run should be one bounded integrated validation of the updated observer and capture cleanup; do not rerun live server tests or modify C protocol code based solely on Frida instrumentation failures.

### Integrated validation — Run #83 queued

Run [#52285340160](https://github.com/winpotatoaja/slowdnsC/actions/runs/52285340160) was triggered on 2026-12-28 from head commit `6b5e983c1b0f9b3bd504626b3132f3f7af15590d`. It includes the nonfatal per-PID Frida observer change, 240-second observation window, discovery/failure summary fields, and bounded packet-capture cleanup. At the first post-trigger check, the Android QEMU job was `queued`; no runtime or syntax-pass result is claimed yet.

The temporary push trigger was restricted to one marker path, used once to create this run, then removed. The marker file was deleted. The workflow on `main` is verified back to `workflow_dispatch` only with `cancel-in-progress: true`. This is the single integrated validation run for the current observer/cleanup changes; do not start another run while it is pending or active.

### Run #83 attempt 1 queue termination and targeted retry

The first attempt of Run [#52285340160](https://github.com/winpotatoaja/slowdnsC/actions/runs/52285340160) ended with run conclusion `failure`, while its sole Android job concluded `cancelled`. The job record had `runner_id=0`, an empty runner name, and `steps=[]`; no artifact existed and the job log endpoint returned BlobNotFound. Therefore, the updated scripts were **not executed** in attempt 1. This is not evidence of a Python/shell syntax error, Frida failure, or Android/QEMU test failure. The exact external cause for the queue termination is not exposed by the available job record.

A targeted retry of the cancelled Android job was requested via GitHub Actions job rerun. Attempt 2 is now queued under the same Run [#52285340160](https://github.com/winpotatoaja/slowdnsC/actions/runs/52285340160), with new job ID `161711108511`. The current workflow on `main` remains `workflow_dispatch` only; no new push trigger was added. Wait for the existing attempt 2 outcome; do not create another run while it is queued.


### Run #83 attempt 2 completed — transport confirmed; Frida attach still too late

Run [#52285340160](https://github.com/winpotatoaja/slowdnsC/actions/runs/52285340160) attempt 2 completed successfully on 2026-12-28 (Android job 161711108511, head commit 6b5e983c1b0f9b3bd504626b3132f3f7af15590d). The job ran on a macOS ARM64 runner. Shell, Python, and JavaScript instrumentation preflight all passed. The diagnostic artifact was uploaded as [engineb-android-qemu-diagnostics](https://github.com/winpotatoaja/slowdnsC/actions/runs/52285340160/artifacts/18048123610).

Observed results:

- Official APK v0.7.26 / build 152 and the previously verified libdnstt.so hash were used. Frida server/client 17.32.3 started.
- The stable app process was PID 3040. After Connect, the native helper appeared as libdnstt.so, PID 3724; the observer discovered it through process-poll.
- Frida attach to PID 3724 failed once with ProcessNotRespondingError: "unexpectedly timed out trying to sync up with agent". The PID had disappeared by the first retry liveness check. The observer correctly treated this as a per-PID, nonfatal failure and retained the rest of the capture.
- noise-mode-observation.jsonl is empty. Neither hook was installed, and no AppLock or keypair-branch event was observed. NK versus KK remains unknown.
- Android reports no ANR since boot; the app's MainActivity remained resumed. The artifact does not establish whether the attach timeout is caused by QEMU scheduling, process startup/exec timing, or an Android/Frida injection limitation.
- The app log records SlowDNS selection 1F, transport connected, SSH connect/authentication, then SSH login rejected. The PCAP contains the expected QTYPE 64/SVCB queries to the configured suffix. Packet capture stopped gracefully. This independently preserves the SlowDNS-to-SSH-authentication milestone; it does not validate the observer's Noise-mode result.

**Next observer change:** the helper is launched by the still-running app process, so the next implementation attaches Frida to the known app PID before Connect and enables Frida Session child gating. Frida's child-added event can then hold an app child while the observer attaches the Noise hooks before resuming it. Fork-origin intermediate children will receive child gating too, so a later exec transition can be caught. The existing process enumeration remains a fallback. This is an observer-timing change only; do not alter C XQ framing, Noise framing, keys, or the expired SSH account based on this attach failure.

The child-gating approach follows Frida's documented behavior: children are held suspended until explicitly resumed, and the Python example instruments them from the child-added callback ([Frida API](https://frida.re/docs/frida-core/method.Session.enable_child_gating.html), [official Python example](https://github.com/frida/frida-python/blob/main/examples/child_gating.py)).

The implementation is committed on main:
- 4d2038b22ce6ba02b7da2aad23f1ea98b9be9399: add app-parent PID and child-gating observer.
- 63fed1167dca6a337902115190396dd4558fe798: retain the independent Frida spawn-gating callback.
- a77e59629ec93a7a22ab6f37fb6072621abaea4b: pass the captured app PID from the Android helper and include child-gating diagnostics.
- 5fabae2caf0cee82c59608e9765f2a8a31fa1762: initialize the optional parent argument safely when the app PID is unavailable.

No production C source changed.


### Integrated child-gating validation — Run #84 queued

Run [#52409161499](https://github.com/winpotatoaja/slowdnsC/actions/runs/52409161499) was triggered on 2026-12-28 from marker commit a755fbdf8b0a8973290b7afa50f18d2b054fd170. It checks the Frida observer changes that attach to the stable 1FTunnel app PID before Connect and use Frida child gating to instrument the native helper while suspended. Existing spawn gating and repeated process enumeration remain fallback paths.

The one-shot path filter was removed immediately after Run #84 was created. The temporary marker file was deleted and the workflow on main was verified restored to workflow_dispatch only, with cancel-in-progress true. At the time of this note, Run #84 is queued; no runner, script preflight, child event, or Noise NK/KK result is claimed yet.

This is one integrated Android validation run. Do not start another run while it is queued or active.


Run #84 attempt 1 ended with the same queue-shaped record seen in Run #83 attempt 1: the Android job was cancelled, its step list was empty, no artifact was uploaded, and its log endpoint returned BlobNotFound. This does not validate or reject the newly added parent child-gating code. The cancelled job was explicitly retried with the GitHub job rerun action. Attempt 2 is now queued under the same Run [#52409161499](https://github.com/winpotatoaja/slowdnsC/actions/runs/52409161499), with new job ID 162124866982. No runner assignment or test result is available yet. No further run has been created.


Run #84 attempt 2 also ended with conclusion cancelled. The full attempt-specific job record confirms runner_id=0, runner_name empty, and steps=[]; the job was created and completed without a hosted runner ever being assigned. No artifact exists. The job log endpoint returned BlobNotFound. Thus neither attempt 1 nor attempt 2 executed the child-gating observer or its syntax preflight. This is a GitHub Actions runner-queue termination, not a child-gating code failure. The same no-runner pattern has now occurred on both attempts of Run #84; do not keep retrying this queued job indefinitely. Retain the child-gating code as unvalidated and do not change protocol C based on this result.


### Frida callback dispatch correction — 2026-12-29

Frida's official Python child-gating example confirms that `child-added` is a `Device` signal and that `Session.enable_child_gating()` holds new children until they are resumed. The example schedules child instrumentation outside the signal callback. This confirms the existing `device.on("child-added", ...)` registration was correct; changing the signal name would have been the wrong fix.

The observer previously performed synchronous `device.attach()` work directly inside the `spawn-added` and `child-added` callbacks. It now snapshots only PID/path/origin metadata in those callbacks and schedules attach/resume work on a single worker. Initial enumeration and recurring process polling enqueue into that same worker, preventing concurrent attach attempts for the same target PID. During shutdown, event handlers are detached and queued worker work is drained before gating is disabled and sessions are detached. The fail-open callback path resumes a gated child if a callback arrives during worker shutdown.

- Observer change: commit [6559cc35a12bd89dd45fdd43f13a30cde7e98ae1](https://github.com/winpotatoaja/slowdnsC/commit/6559cc35a12bd89dd45fdd43f13a30cde7e98ae1).
- Added a real local Frida fork/exec child-gating smoke harness at `.github/scripts/frida-child-gating-smoke.py` (commit [a71ebcde5d5a4ff3eb78a1fd3b2b7e7fb8513552](https://github.com/winpotatoaja/slowdnsC/commit/a71ebcde5d5a4ff3eb78a1fd3b2b7e7fb8513552)).
- Added a Linux `ubuntu-24.04` smoke workflow pinned to Frida 17.32.3. It was triggered once by a path-filtered push and immediately restored to `workflow_dispatch` only. Workflow definition is at [frida-child-gating-smoke.yml](https://github.com/winpotatoaja/slowdnsC/blob/main/.github/workflows/frida-child-gating-smoke.yml).
- Smoke run [#52433014628](https://github.com/winpotatoaja/slowdnsC/actions/runs/52433014628) completed successfully on 2026-12-29 (job `162197024862`). Logs confirm Frida 17.32.3, `child_added_observed=true`, `child_origin=exec`, `child_path_basename=sleep`, attach worker `frida-child-event-smoke_0`, `worker_attach_error=none`, and `frida_child_gating_smoke=PASS`. The same job passed Python bytecode compilation for both observer scripts and `node --check` for the JS hook.

This Linux smoke validates local Frida child-event/worker attach-resume semantics only. It does not prove that Android's Engine B helper will be delivered through the same child event, and it does not establish the APK's NK/KK selection. The next Android observer capture remains gated on a successful smoke result and availability of a runner; the repeated Run #84 no-runner cancellation must not be misreported as an observer failure. No production C source or XQ/Noise protocol behavior was changed.


### One integrated Android capture after smoke PASS — Run #85 queued

After the Linux Frida child-gating smoke passed, one integrated Android QEMU capture was triggered on 2026-12-29 as [Run #52433201321](https://github.com/winpotatoaja/slowdnsC/actions/runs/52433201321). It uses the same official Engine B APK and the updated observer, with the one-time runner label `macos-15` (Apple Silicon ARM64) rather than immediately repeating the previously queue-terminated `macos-26` attempts. The workflow event was created from trigger commit `3d781284c24d19f8f084f550dae6706b45bc020f`, whose workflow version selected `macos-15`. At first status check, the Android job was `queued`; no Android runtime observation is claimed yet.

The `macos-15` label is documented as an Apple Silicon ARM64 standard runner alongside `macos-26` by GitHub's [hosted runner reference](https://docs.github.com/en/actions/reference/runners/github-hosted-runners). The temporary path-filtered push trigger was removed immediately after run creation, the marker file was deleted, and the workflow on `main` is verified back to `workflow_dispatch` only with `runs-on: macos-26`. This is one bounded attempt; do not repeatedly retry if GitHub again cancels it without assigning a runner.

This run is intended to capture only the official app's Noise NK/KK branch boolean and the permitted low byte of AppLock. It does not read or log any private-key material. Existing expired SSH account rejection is not a transport criterion. No production C source, XQ framing, Noise framing, or key-handling behavior was modified.


### Run #85 completed — Android reached an earlier config error; NK/KK still unknown

Run [#52433201321](https://github.com/winpotatoaja/slowdnsC/actions/runs/52433201321) completed on 2026-12-29, attempt 2, with GitHub Actions conclusion `success` and Android job `162230107151` also `success`. It ran on a macOS 15 ARM64 runner; Android 15 API 35 ARM64 booted, the official APK v0.7.26/build 152 was installed on adopted storage, and the captured `libdnstt.so` SHA256 exactly matched the previously verified build. Shell/Python/JS preflight passed, the diagnostics artifact is [#18113907403](https://github.com/winpotatoaja/slowdnsC/actions/runs/52433201321/artifacts/18113907403).

The *workflow* succeeded because the optional Noise observer is nonfatal and the capture script records a missing SlowDNS carrier as a diagnostic result. The Android connection experiment itself did **not** reach the DNS carrier:

- The 1FTunnel backup import completed and the selected profile spinner showed `bansos5 (SSH)`.
- The app's internal log recorded only `ERR Invalid config.` after Connect; the UI remained `Menyambung`. It never logged the previous successful sequence (`VPN siap`, SlowDNS auto resolver, `Memulai transport SlowDNS`, `Transport SlowDNS tersambung`).
- The PCAP contained system/OS DNS traffic but no query containing the configured SlowDNS suffix `ns-sgt.vipreem.my.id`; the capture summary is `no_slowdns_name_observed`.
- The observer started correctly, attached to main app PID 3567, and enabled parent child-gating. However, it received no `child-added` events, saw no `libdnstt.so` target PID, and installed no branch/KK hooks. The JSONL observation file is empty. Consequently, NK versus KK remains unknown.
- MainActivity remained resumed, no native process exit/tombstone was recorded, and the Frida observer ended without an instrumentation error. This is not an Android ANR or Frida attach timeout; the target helper never appeared in the observer inventory.

**Controlled comparison with Run #83:** the checked-in backup `Slow-Dns-C/bansos5.1ftnl` has the same Git blob SHA in Run #83 and Run #85 (`11fb9082de8a40e05bfeec6d31ebedbacb12e7e7`). Run #83 imported the same backup with the same APK and reached `Transport SlowDNS tersambung` followed by SSH authentication failure. Thus the account's known expiry cannot explain Run #85's earlier `ERR Invalid config`, and the backup file bytes did not change. The 24 commits between the two trigger commits changed the observer to attach to the app parent and enable child gating, added the Linux Frida smoke harness, modified only observer invocation/summary fields in the Android helper, changed the temporary runner label from macOS 26 to macOS 15, and updated documentation/temporary triggers. The new parent attach/child-gating path and the runner change are therefore variables; available evidence does not yet prove which one caused the earlier app error.

**Next controlled action:** preserve the worker-queued observer and global spawn-gating, but disable only the optional parent-PID attach/child-gating path for one integrated Android capture, keeping the same profile, APK, and runner label. This isolates whether attaching to the MainActivity process changes app behavior. Do not modify production C or infer an NK/KK mode from Run #85. If the carrier returns, retain that capture and pursue earlier helper instrumentation without reading key material; if the invalid-config error remains, compare runner/runtime differences before changing protocol code.

No C source, XQ framing, Noise framing, or key material handling was changed by Run #85.


### Isolated capture with parent child-gating disabled — Run #86 queued

To isolate the Run #85 regression candidate, the Android helper now makes parent-process attachment/child-gating explicitly opt-in. The worker queue, global Frida spawn-gating, and repeated process polling remain enabled regardless. A manual workflow input `instrument_parent_children` defaults to false; enabling it is no longer implicit.

- Helper change: [7a7fa8423e12cbd3a1d2a6716c6c7e563e867728](https://github.com/winpotatoaja/slowdnsC/commit/7a7fa8423e12cbd3a1d2a6716c6c7e563e867728).
- Workflow input/env wiring: [a815cec50b30779638cafb458cd219179fce959b](https://github.com/winpotatoaja/slowdnsC/commit/a815cec50b30779638cafb458cd219179fce959b).
- One integrated Android run [#52449937779](https://github.com/winpotatoaja/slowdnsC/actions/runs/52449937779) was queued on 2026-12-29 from trigger commit `c238ebab5d3ff3fb648d3908aa301f74f8faf9d9`, using the same `macos-15` ARM64 runner class as Run #85. On the triggering commit, parent child-gating is disabled; Frida global spawn-gating and worker-side attach/resume remain enabled.
- The temporary path-filtered push trigger and marker file were removed immediately after run creation. The workflow on `main` is verified restored to `workflow_dispatch` only, `runs-on: macos-26`, with `instrument_parent_children=false` by default.

At first status check, Run #86 was queued; no runtime result is claimed yet. This is one controlled capture to isolate the parent attach/child-gating variable. Do not add another attempt while it is queued or active. No production C source or XQ/Noise protocol behavior was changed.


### New active Vipreem profile selected for the next Android capture

The user supplied a newly active Engine B account that was independently confirmed to connect successfully in the official Android app. The repository backup is `Slow-Dns-C/slowdns-vipreem.my.id.1ftnl`; the capture helper is now configured to import that file, expect the profile label `aduhh`, and detect the DNS suffix `ns-id.vipreem.my.id`. The Android emulator is launched with its system DNS resolver explicitly set to `8.8.8.8` via the emulator `-dns-server` option. The previous expired `bansos5.1ftnl` profile and its suffix are no longer used by this capture path. The new SSH credentials and server public key are intentionally not copied into logs or documentation. Run #86 was cancelled before producing a usable Android capture; it is not a protocol failure. No production C protocol code has been changed.


### Run #87 — active Vipreem profile import was successful; label detection was wrong

Run #87 (2026-12-29; Actions run 52453095465) exited with code 13 at the profile-selection guard, before Connect. The backup was staged in the app-private import directory with a matching SHA-256 and the official app opened the native backup URI successfully. The UI snapshot `native-backup-import-result.xml` showed the imported profile title `slowdns-vipreem.my.id`, endpoint `id.vipreem.my.id:443`, and a `Gunakan Config` action. More importantly, `home-after-import.xml` showed the home selector already displaying `slowdns-vipreem.my.id (SSH)`; the same profile was present in `config-spinner.xml`. There was no Android ANR and no SlowDNS DNS traffic was expected because Connect was never pressed.

Root cause: the helper guessed `CONFIG_LABEL=aduhh` from the account username, while 1FTunnel derives the visible profile name from the backup filename and displays `slowdns-vipreem.my.id`. Thus the profile was imported and selected, but the automation rejected it due to a false label mismatch. The helper now expects the observed display label `slowdns-vipreem.my.id`. No credentials or server key are documented. Next capture should re-use the same backup and DNS resolver, verify the observed selector label, then proceed to Connect and capture DNS/XQ/Noise. No C protocol code was changed.


### Restore the Run #83 Android capture baseline (2026-12-29)

The user asked to restore the workflow that had already reached SSH authentication after the SlowDNS transport. Run #83 (Actions run 52285340160) is the verified baseline: the log records `config_import_state=profile_persisted_and_selectable`, `connect_button_pressed=true`, `ssh_auth_failure_after_slowdns_transport=true`, `slowdns_nameserver_seen_in_pcap=true`, and `capture_result=slowdns_transport_reached_ssh_authentication`.

Run #88 was cancelled while the Android guest repeatedly displayed an ANR dialog during native backup import; it did not reach profile selection or Connect, and therefore says nothing about DNS/XQ/Noise/authentication. To return to the proven path, restore the Run #83 versions of `.github/workflows/engineb-android-qemu.yml` and `.github/scripts/run-engineb-android-configfile.sh`. Preserve only the current known-good account-specific capture settings: backup `Slow-Dns-C/slowdns-vipreem.my.id.1ftnl`, visible profile title `slowdns-vipreem.my.id`, suffix `ns-id.vipreem.my.id`, and emulator DNS resolver `8.8.8.8`. The workflow is manual-only (`workflow_dispatch`); the temporary push trigger and later parent-child Frida gating inputs/code are absent. No new capture was started as part of this restoration. No C protocol implementation was changed.


### Run #89 — ANR before import, then bounded cold-process recovery added

Run #89 (Actions 52490287666) used the restored Run #83 workflow baseline, the active Vipreem backup, and resolver 8.8.8.8. The app reached the home UI after language selection, but the subsequent `ACTION_VIEW` import opened a second `MainActivity` while the previous app process was still alive. Android reported an input-dispatch ANR on the new activity; repeated Wait taps did not recover it. No Connect press or DNS transport occurred. This is not an SSH authentication failure and not evidence against the account or SlowDNS protocol.

Run #87's import preview confirms the new backup parses and displays the profile title and endpoint, and its home snapshot shows the new profile in the selector; the previous failure there was only the guessed label mismatch. The helper now uses the actual title. For the next integrated capture, the helper additionally force-stops 1FTunnel after staging and before ACTION_VIEW, verifies the process is gone, and thus asks Android to cold-start one MainActivity for the import intent rather than adding a second activity to an active task. ANR recovery is bounded to one Wait; if the dialog persists, the run captures diagnostics and exits instead of repeating the same ineffective tap many times. Backup, profile title, nameserver, 8.8.8.8 resolver, APK, and XQ/Noise implementation remain unchanged.


### Run #90 — successful Engine B session and first full SVCB/XQ PCAP (2026-12-29)

Run [#52496250394](https://github.com/winpotatoaja/slowdnsC/actions/runs/52496250394) completed successfully on 2026-12-29. The Android diagnostics artifact is [#18134583046](https://github.com/winpotatoaja/slowdnsC/actions/runs/52496250394/artifacts/18134583046) (4,269,018 bytes; expires 2027-01-01). The uploaded ZIP contains the raw PCAP, tcpdump-decoded output, redacted Android logcat and app log, import/connect UI snapshots, Frida observer output, native runtime metadata, and the exact APK `libdnstt.so` extracted from the installed ARM64 package.

The active Vipreem profile imported and was selectable. The app log records the complete success sequence:
- `VPN siap`
- `SlowDNS memilih 1F`
- `Transport SlowDNS tersambung`
- `Mengautentikasi`
- `SSH fingerprint trusted`
- `Server SSH siap`
- `SSH tersambung`
- `Forwarding SSH siap`
- `UDPGW siap`
- `Engine aktif`
- `Rute VPN aktif` / `Rute VPN siap`
- `Connection is ready` and `Tersambung`

The `Multi Login BANNED!!` phrase is part of the server's welcome/terms banner; it is not an authentication failure in this run. The later explicit SSH connected, forwarding-ready, engine-active, route-ready, and connection-ready messages confirm that the session succeeded.

#### Raw PCAP findings

The raw file `engineb-android-qemu-dns.pcap` is 548,679 bytes. It contains 2,623 captured UDP DNS packets; tcpdump reported zero packets dropped by the capture kernel. The tunnel portion spans approximately 10:10:32–10:16:17 UTC (344.6 seconds).

Independent parsing of the DNS wire format confirms:
- 1,216 outgoing tunnel queries use QTYPE 64 (SVCB), class IN, sent directly to resolver `8.8.8.8:53`.
- Every one of those 1,216 queries carries an EDNS OPT record advertising UDP payload size 4096.
- Every tunnel QNAME ends with the marker and suffix `.0.ns-id.vipreem.my.id`. Encoded data is carried in one or more labels; the longest labels reach the DNS 63-octet label limit and longer names are split across labels.
- 1,203 matching DNS responses were captured. 1,201 are NOERROR SVCB answers; each contains private SvcParam key 65280 (`0xff00`). The SVCB records use priority 1, root target, and TTL 60. The private parameter value lengths range from 3 to 922 bytes (RDLENGTH 10 to 929 bytes), giving both small control/ack-like values and larger payload-bearing responses for offline XQ framing analysis.
- Two other responses are SERVFAIL with EDNS Extended DNS Error code 22 (No Reachable Authority). Thirteen query IDs have no matching response in this capture. The capture itself reports zero kernel drops, so those are resolver/upstream unanswered transactions rather than local tcpdump drop evidence; their precise cause is not established.
- The response OPT records advertise UDP payload size 512. Ordinary platform DNS traffic is also present in the PCAP and is distinct from the tunnel's QTYPE 64 traffic.

This is the first captured live session in this workstream that proves the official client completed the Engine B SVCB carrier, Noise/SSH setup, and full SSH/VPN readiness while using the new profile and Google DNS. The QTYPE, QNAME marker/suffix, EDNS request size, private SvcParam ID, and raw SvcParam values are now grounded by a real PCAP rather than inferred only from APK inspection.

#### Remaining gaps — do not overclaim

- Frida successfully attached to native PID 3744 and installed both the keypair-branch hook at static VA `0x6e88b8` and KK-template-copy hook at `0x6e88c0`, with no install errors. Neither hook fired; `noise_pattern_observed=false`, selected template is unknown, and NK versus KK is still **not established**. The hooks were installed around the time the transport was coming up, after the helper process already existed; a late attach is a plausible explanation, not a proven cause.
- Native process metadata capture and exact `-pubkey` argument capture were not requested. `native_pubkey_capture=skipped_not_requested`; the optional C NK parity-probe steps were skipped. Therefore this run does not demonstrate that the C client can exchange the captured response stream with the server.
- The capture script version used by Run #90 polled the connected header twelve times and did not explicitly press Disconnect in the app. It nevertheless stopped tcpdump gracefully, finalized redacted diagnostics, and uploaded the full artifact. The later early-break plus explicit app-disconnect behavior is implemented in commit [`4f0cf698`](https://github.com/winpotatoaja/slowdnsC/commit/4f0cf698846bf2499598e503c3a7a7225db2b70e); Run #90 predates that fix.
- The optional C probe in the workflow still contains the previous resolver and DNS suffix values. Before enabling it for this profile, update those inputs to `8.8.8.8` and `ns-id.vipreem.my.id`; do not run the stale `129.226.95.101` / `ns-sgt.vipreem.my.id` probe as if it were this session.
- No production C source or protocol implementation changed as part of Run #90.

Next implementation work should use this PCAP and the matching installed `libdnstt.so` as the live reference for the C DNS carrier/SVCB parser and XQ request/response framing. Keep the NK/KK selection and end-to-end C parity probe as separate unresolved gates; do not treat the successful Android session alone as proof that the C runtime is complete.


### Run #90 — detailed live PCAP to C wire-format parity (2026-12-29)

The full report is committed as [ENGINEB-RUN90-PCAP-ANALYSIS.md](ENGINEB-RUN90-PCAP-ANALYSIS.md) in commit [8e1c95e](https://github.com/winpotatoaja/slowdnsC/commit/8e1c95e4afc235a0c511e5d2afcdbd67593fd02a).

Additional offline reconstruction of the raw PCAP confirms:
- All 1,216 QTYPE 64 query QNAME payloads Base32-decode; each has the same 8-byte client-ID prefix and its following seed byte equals the low octet of the DNS transaction ID.
- Reversing the existing C SplitMix64 mask algorithm using that seed yields a structurally valid XQ packet for all 1,216 queries. Query counters are unique 1..1216; ordering in packet capture includes nine adjacent inversions, while ordering by DNS transaction ID is strictly monotonic.
- Query XQ flag counts: COUNTER=568, DATA|COUNTER=575, SACK|COUNTER=72, DATA|SACK|COUNTER=1.
- All 1,201 successful SVCB 0xff00 values parse as valid XQ packets. Response flag counts: ACK/control=816, DATA=272, SACK=106, DATA|SACK=2, DATA|STATE=5.
- Client-to-server DATA reassembly: sequences 0..549, 550 unique payloads, 26 duplicates/retransmissions, zero gaps, zero conflicting duplicate payloads; 35,685-byte stream, 172 complete 2-byte big-endian length-prefixed records.
- Server-to-client DATA reassembly: sequences 0..276, 277 unique payloads, 2 duplicates, zero gaps, zero conflicting duplicate payloads; 50,186-byte stream, 148 complete records. Both streams are fully consumed by the record parser with no partial/trailing bytes.
- The first record body in each direction is 48 bytes. The client and server each transmit the length prefix 00 30 and the 48-byte body as separate XQ DATA segments. This size is compatible with both Noise_NK and Noise_KK and does not identify the selected pattern; neither Frida mode hook fired.

Parity review of current C source:
- xq_carrier.c, xq_dns_query.c, xq_dns_response.c, and xq_packet.c already match the live wire layouts. In particular the SVCB decoder key 65280/root-target/raw-length handling matches all 1,201 successful answers.
- No production C change is justified for these four wire codecs from Run #90; avoid rewriting already matching code.
- Remaining engineering focus is sender/receiver scheduling under real out-of-order deliveries, repeated sends, SACK and unanswered queries, then a real C NK handshake against the same live endpoint.
- Before the C parity workflow is used for this profile, correct its stale probe resolver/suffix to 8.8.8.8 / ns-id.vipreem.my.id. The exact native -pubkey capture is server public-key material only; do not capture or inspect the app's private client identity.


### Prepare and trigger the first live C NK parity run for the active profile — Run #91 queued

The C NK probe defaults have been corrected from the expired profile to the active capture profile: resolver 8.8.8.8, suffix ns-id.vipreem.my.id, and QTYPE label 1F. The workflow now enables the optional native process monitor to copy only the server's public -pubkey argument into private runner temp storage; the value is not logged or uploaded, and the helper explicitly does not inspect the app's private client identity. The C probe consumes this exact public key and uses Noise_NK to test the live server, then checks for an SSH identification string over smux.

- Workflow config commit: [b1f1b4a](https://github.com/winpotatoaja/slowdnsC/commit/b1f1b4aab4fb5ebd78c4a4484344058a8afa76c6), followed by [7363296](https://github.com/winpotatoaja/slowdnsC/commit/7363296cf808835afd189ada8f581367a042dfa8) to enable the C probe on the one-shot push event.
- One-shot trigger commit: 5ebebecd3e1e972b6aa1157da69e6e20957e6403. Run [#52501750208](https://github.com/winpotatoaja/slowdnsC/actions/runs/52501750208) was confirmed created with status queued.
- The temporary push trigger and marker file were immediately removed. Workflow main was verified restored to workflow_dispatch only; the corrected resolver/suffix and C-probe default remain. Runner is set to macos-15, the Apple Silicon runner class that has already executed the Android capture successfully.
- The Android helper already contains the post-connect early-break and explicit app Disconnect action (commit [4f0cf69](https://github.com/winpotatoaja/slowdnsC/commit/4f0cf698846bf2499598e503c3a7a7225db2b70e)). Run #91 is the first integrated execution of that behavior together with the exact-key C NK live-server probe.

Do not treat a queued workflow or successful GitHub job conclusion as C transport success. The meaningful result is whether Android connects, the exact native server public key is captured privately, and the C probe reaches a valid smux-carried SSH identification. No production C protocol implementation has been changed by this workflow preparation.


### Run #92 — macOS 26 host worked; UI automation stopped before Connect (2026-12-29)

Run [#52504096092](https://github.com/winpotatoaja/slowdnsC/actions/runs/52504096092) executed on the requested macOS 26 ARM64 runner (macOS 26.7.3). Android API 35 ARM64 booted under QEMU 11 TCG, the official APK was installed on adopted private storage, and the active backup imported successfully. The app's Home screen showed the selected profile label `slowdns-vipreem.my.id (SSH)`.

The job ended in failure before Connect. Run #92's window-manager snapshot shows that the app Log menu is a separate `PopupWindow` with bounds x=109..509 on the 720px display. The Android accessibility bridge returned a null root while that popup was focused. The old helper attempted one BACK key and returned immediately when it could not select `Semua log`, leaving the popup open. Consequently the later `clearLogsButton` and `connectButton` lookups were made against the popup-only/empty accessibility hierarchy and failed. The app never connected; the PCAP contains emulator/platform DNS but no query for `ns-id.vipreem.my.id`. The exact-key C NK probe was skipped because the Android capture step failed. This is an automation/UI issue, not a protocol or account failure.

The Run #92 artifact is [#18139770111](https://github.com/winpotatoaja/slowdnsC/actions/runs/52504096092/artifacts/18139770111) (3,903,468 bytes; expires 2027-01-01). It confirms the installed `libdnstt.so` SHA-256 remains `d4159e146a04cf8a9f1efa06efdcb41b6194effa30b1c8ecfb0e0db62c6c6527`, and the native process monitor saw `com.oneftunnel.app` PID 3452. The old Noise observer only searched for a process whose basename was `libdnstt.so`; that misses the normal Android model where it is a shared library loaded into the app process. No client key material was read or captured.

#### Follow-up fixes on main

- [22a768a](https://github.com/winpotatoaja/slowdnsC/commit/22a768a6cd9064aa5c396a3e5804edc9395647c2) added log-popup dismissal and a Home/Connect hierarchy guard.
- [d7b4c36](https://github.com/winpotatoaja/slowdnsC/commit/d7b4c369b5742760fa787775fc3ddbb998f887fe) fixed the early-return path: even when the popup accessibility root is null and `Semua log` cannot be selected, the helper now sends BACK, verifies the Home hierarchy, taps outside the known popup bounds if still needed, and requires `connectButton` to reappear before proceeding.
- [b0550ac](https://github.com/winpotatoaja/slowdnsC/commit/b0550ac4433db40774e0b703bc2ac1aa8f229f22) passes the live app PID to the Noise observer; [0109435](https://github.com/winpotatoaja/slowdnsC/commit/010943565363dc1f2d2670f0b477bebd9a5213fc) fixes CR parsing of that PID.
- [5b1d231](https://github.com/winpotatoaja/slowdnsC/commit/5b1d2317c15e47021cefa037fc59bd089350556d) changes the Frida JS hook to use `Process.attachModuleObserver()`, instrumenting `libdnstt.so` when it is loaded into the app process.
- [d748cae](https://github.com/winpotatoaja/slowdnsC/commit/d748caecfea660f19040e3afabced815ca1c58f0) and [bdc21a1](https://github.com/winpotatoaja/slowdnsC/commit/bdc21a183dca3e52031f23feb35e36c7fe17dad1) attach the observer to the app process using one Frida session with child gating, avoiding a second attach to the same PID.

The Frida module-observer API is supported by the pinned Frida runtime and reports existing modules as well as later module loads. This allows the branch hook to be installed before the app calls into a newly loaded library; it does not itself prove that the hook will fire or determine NK/KK until a successful connection attempt is captured. See the [official Frida JavaScript API](https://frida.re/docs/javascript-api/) and [Frida 17.30 Android module-observer notes](https://frida.re/news/2026/11/30/frida-17-30-0-released/).

The workflow remains manual-only (`workflow_dispatch`) and selects `macos-26`. The next capture reuses the active profile, resolver 8.8.8.8, suffix `ns-id.vipreem.my.id`, QTYPE 1F and Noise NK C probe. No production C protocol source or wire codec has been changed based on Run #92.

### Run #93 — macOS ARM64 TCG stalled Android System Server before app onboarding (2026-12-29)

Run [#52509240608](https://github.com/winpotatoaja/slowdnsC/actions/runs/52509240608) completed with failure. Artifact [#18141373682](https://github.com/winpotatoaja/slowdnsC/actions/runs/52509240608/artifacts/18141373682) (718,794 bytes; expires 2027-01-01) was inspected directly.

Confirmed sequence:
- macOS 26 ARM64 hosted runner booted Android API 35 ARM64 using full-system QEMU TCG (`-accel off`). The emulator was not using HVF.
- 1FTunnel's MainActivity start returned `Status: ok`, but Android platform services then became unstable. The recorded ANR was `com.android.settings/.FallbackHome`; the focused-window snapshot also showed ANR windows for `com.android.systemui` and Settings.
- Watchdog runtime log explicitly records `Blocked in handler on main thread (main) for 67s`, followed by `WATCHDOG KILLING SYSTEM PROCESS` and `GOODBYE`. The blocked stack is inside `Log.println_native` / `Looper.showSlowLog` in `system_server`. Six subsequent Bluetooth stack SIGABRT summaries were also captured.
- The helper selected Wait repeatedly, then correctly refused to send the backup intent while the first-run UI remained unavailable. The later "first-run UI is neither language screen nor main screen" error was a secondary guard after the platform ANR, not a profile-import or SlowDNS error.
- Connect was never pressed, the nameserver was not contacted, and both the C NK steps were skipped. No evidence about the SlowDNS C protocol or active account was produced.

The earlier hypothesis that simply changing the ARM64 macOS runner to HVF would solve this was not valid. GitHub's own runner documentation states nested virtualization is not supported on arm64 macOS runners because of Apple's Virtualization Framework. GitHub's runner-images issue #13505 (closed as not planned on 2026-01-08) explicitly confirms that Hypervisor.framework remains unavailable on those hosted ARM64 VMs. GitHub's ARM64 hosted Linux runners also do not expose nested KVM according to runner-images issue #14062 (maintainer comment 2026-08-20). References: [GitHub macOS ARM64 limitations](https://docs.github.com/en/actions/reference/runners/github-hosted-runners#limitations-for-arm64-macos-runners), [runner-images #13505](https://github.com/actions/runner-images/issues/13505), [runner-images #14062](https://github.com/actions/runner-images/issues/14062).

The Run #92 UI-popup recovery and app-process Frida observer changes remain in the repository. However, they were not exercised meaningfully in Run #93 because Android did not reach a stable first-run state.

### Run #94 — switch to Intel macOS + HVF x86_64 guest with ARM64 translation (2026-12-29)

The GitHub-hosted runner matrix confirms that `macos-26-intel` is available as a 4-vCPU / 14-GB Intel runner. Unlike the ARM64 macOS runner, the Intel macOS path can use Hypervisor.framework; GitHub's runner-images issue #9460 documents the HVF limitation specifically on ARM64 macOS while its Intel macOS runners were working. References: [GitHub runner matrix](https://docs.github.com/en/actions/reference/runners/github-hosted-runners), [runner-images #9460](https://github.com/actions/runner-images/issues/9460).

The workflow and capture helper have been changed for the next run:
- Runner: `macos-26-intel`; host preflight requires `x86_64`, `kern.hv_support=1`, and a successful Android Emulator `-accel-check` showing Hypervisor.framework. Emulator launch forces `-accel on`; there is no TCG fallback.
- Android guest: API 35 `google_apis;x86_64`, with AVD name `engineb_x86_64`. Android itself runs x86_64 under HVF.
- The helper checks both `x86_64` and `arm64-v8a` ABI advertisement, `ro.dalvik.vm.native.bridge=libndk_translation.so`, `ro.dalvik.vm.isa.arm64=x86_64`, `ro.enable.native.bridge.exec=1`, and the actual `libndk_translation.so` runtime file before importing the official APK. The official ARM64 `libdnstt.so` payload is still SHA-256 checked against the known APK build.
- Frida's ARM64 branch instrumentation is disabled by default for this capture. It remains an optional manual input, but native-bridge execution can differ from ARM64-native execution and Frida hook parity is not assumed.
- The native process monitor remains enabled for the exact server public `-pubkey` capture. The C parity step still runs Noise NK with resolver 8.8.8.8, suffix `ns-id.vipreem.my.id`, QTYPE 1F, and checks for an SSH identification string over smux. It never reads the app's private client identity.
- ANR recovery is now fail-fast both at first launch and during backup import. When Android cannot recover, the helper captures diagnostics and exits without continuing into unrelated UI checks.

This is an execution-model change, not a production C protocol change. ARM64 libraries will be translated by Google's x86_64 Android native bridge rather than executed natively. OWASP warns that ARM binary translation can change behavior or cause crashes; therefore a successful run will prove the Engine B flow under this documented translated environment, but should not be conflated with a native ARM64 device result. Reference: [OWASP MASTG — ARM binary translation on x86 emulators](https://mas.owasp.org/MASTG/0x05b-Android-Security-Testing/).

Run [#52528814597](https://github.com/winpotatoaja/slowdnsC/actions/runs/52528814597) (Run #94; job `162516657101`) reached the requested GitHub-hosted Intel macOS runner. The run log confirms `emulator_host_arch=x86_64`, `macos_hypervisor_support=1`, and `android_emulator_acceleration=HVF`: the hardware virtualization preflight passed. The failure was solely in SDK provisioning: the manager reported `Failed to find package 'emulators;latest'` and exited before starting Android. No AVD boot, app install/import, DNS activity, or C NK probe occurred.

The SDK package name was then corrected from the Emulator Preview channel package `emulators;latest` to the normal stable SDK package `emulator`, pinned to channel 0. Google's Android Emulator container helper explicitly distinguishes the stable `emulator` package path from Preview packages `emulators;latest` and `emulators;<build-id>`; this is the reason for the correction. See [AOSP emulator package catalog](https://github.com/google/android-emulator-container-scripts/blob/master/emu/emu_downloads_menu.py). The stable launcher path is now preferred as `$NEW_SDK/emulator/emulator`, with the Preview path retained only as a fallback.

The temporary path filter and marker were removed after Run #94 was recorded; the workflow remains `workflow_dispatch`-only and still targets `macos-26-intel`. No production C transport or codec source has been modified.

### Run #95 — retry Intel HVF after switching to the stable Emulator SDK package (2026-12-29)

Run #94's host proof is now durable: GitHub assigned an x86_64 Intel macOS 26 runner and the preflight confirmed `kern.hv_support=1`; the Android Emulator command itself was not reached because the runner's SDK manager did not publish the Preview package ID `emulators;latest`. The workflow has since switched to the stable channel-0 package `emulator` and now resolves the stable launcher path first. API 35 Google APIs x86_64, HVF preflight, `-accel on`, and the runtime ARM64 bridge checks are retained.

Run [#52529354245](https://github.com/winpotatoaja/slowdnsC/actions/runs/52529354245) (Run #95; job `162518510303`) is now in progress using the corrected stable SDK package. The temporary push marker was removed after GitHub recorded the run; main was restored to `workflow_dispatch`-only with `macos-26-intel`. The host setup, checkout, and Intel Hypervisor.framework preflight steps have completed successfully, which confirms `macos_hypervisor_support=1` on this runner. The stable Emulator SDK install, Android guest boot, profile import, DNS capture, and C NK probe have not yet completed at this update. Frida branch instrumentation remains disabled by default. No production C implementation has been modified.


### Run #95 — Intel HVF guest booted, then capture helper exited before app installation (2026-12-29)

Run [#52529354245](https://github.com/winpotatoaja/slowdnsC/actions/runs/52529354245) (job `162518510303`) passed Intel macOS host verification, Hypervisor.framework acceleration checks, stable Emulator SDK installation, and Android API 35 Google APIs x86_64 image installation. The emulator process reported HVF acceleration and the guest eventually reached `sys.boot_completed=1`. Android startup took approximately 15 minutes; the emulator reported a 951,045 ms boot duration. Guest ABI advertisement was `x86_64,arm64-v8a`.

The artifact [#18149416975](https://github.com/winpotatoaja/slowdnsC/actions/runs/52529354245/artifacts/18149416975) records severe guest scheduling pressure near startup: ActivityManager reported CPU pressure near 100% over the recent interval, the SystemUI service was recorded as the last ANR service, and Android logged a failed startup for `com.android.phone`. No Engine B APK installation, profile import, Connect attempt, Engine B DNS capture, server public-key capture, or C Noise NK probe occurred. This is an emulator/automation setup failure, not evidence of a SlowDNS C or account failure.

The helper exited while checking the ARM64 translation library. The old implementation ran `find /system /vendor -name libndk_translation.so` as the unprivileged shell user under `set -euo pipefail`; the captured logcat shows SELinux `getattr` denials from `find` while traversing protected system binaries. The artifact does not contain the expected `guest-abi-check.txt`, consistent with the assignment failing before the diagnostic file was written. This is the most likely cause, though the original run did not preserve a direct shell exit trace proving that exact command was the final failing instruction.

#### Run #95 corrective changes

- Replace broad filesystem traversal with bounded probes of the standard native-bridge library paths under `/system/lib[64]` and `/vendor/lib[64]`; tolerate a missing candidate and always write the bridge properties to `guest-abi-check.txt` before applying the explicit validation gate.
- Make cosmetic animation-setting commands non-fatal so a transient Settings service delay cannot terminate capture before the actual bridge check.
- Reduce the guest from four to two vCPUs on the four-logical-CPU Intel hosted runner, leaving scheduler capacity for macOS, ADB, packet capture, and emulator device services. Guest RAM remains 4 GiB.
- Continue to require all native-bridge properties and a readable bridge library before APK installation. Do not treat ABI advertisement alone as proof of ARM64 translation.

The C transport, DNS carrier, XQ codec, and Noise implementation remain unchanged.


### Run #96 — ARM64 native bridge verified; Android storage reset prevented APK install (2026-12-29)

Run [#52538943188](https://github.com/winpotatoaja/slowdnsC/actions/runs/52538943188) (job `162551409473`) passed the corrected explicit ARM64 bridge probe on Intel macOS + HVF:
- Android API 35 guest reported `x86_64,arm64-v8a`.
- `ro.dalvik.vm.native.bridge=libndk_translation.so`, `ro.dalvik.vm.isa.arm64=x86_64`, and `ro.enable.native.bridge.exec=1` were present.
- The library was found at `/system/lib64/libndk_translation.so`; `x86_64_hvf_guest_with_arm64_native_bridge_verified=true` was recorded.

The failure moved forward into adopted-storage preparation. The AOSP virtual disk appeared as adoptable (512 MiB) and the mount service and virtual-disk property checks passed. The helper initially observed `emulated;0` as mounted, but it did not remain mounted through the post-settle quiet window. Android repeatedly reset vold / ExternalStorageService, unmounted the emulated FUSE volume, and emitted multiple process-start ANRs (including `com.android.phone`, Google services, and Settings). During the reset cycle, vold also logged `sgdisk failed to scan` on the still-unpartitioned virtual disk. The helper correctly stopped before `sm partition`, app installation, profile import, Connect, DNS capture, public-key capture, or the C NK probe. This is an Android guest/storage lifecycle failure; it is not a SlowDNS/XQ/Noise result.

A comparison with Run [#52496250394](https://github.com/winpotatoaja/slowdnsC/actions/runs/52496250394) is relevant: that ARM64 guest had three vCPUs, passed the same adopted-storage setup, partitioned the same 512 MiB AOSP virtual disk, installed Engine B on the private volume, imported the profile, and emitted the expected SlowDNS DNS traffic. Run #96's guest was explicitly restricted to two vCPUs. The CPU allocation is therefore the leading variable to correct, not a proven sole cause.

#### Run #96 corrective changes

- Restore the Intel HVF guest to four vCPUs in both AVD config and emulator launch, matching the Run #95 allocation that reached guest boot and avoiding the two-vCPU starvation observed in Run #96.
- Extend the pre-partition post-settle stability window from 10 to 45 observations. A transient vold/FUSE reset can then complete and be followed by three consecutive mounted observations; the helper still fails safely if the volume never stabilizes.
- Keep the explicit, bounded ARM64 bridge-path probe from Run #96. That check is now proven to work and must not be replaced with a broad filesystem traversal.
- Keep the production C transport, DNS carrier, XQ codec, and Noise implementation unchanged.

Run #97 will re-run the integrated capture and exact-key C NK probe. The meaningful result remains the Engine B DNS/XQ/Noise exchange and the C probe's SSH identification over smux, not merely a successful Actions job.


### Run #97 — Android guest did not reach boot-complete; remove runtime pubkey capture (2026-12-30)

Run [#52549391516](https://github.com/winpotatoaja/slowdnsC/actions/runs/52549391516), job `162587443283`, passed Intel macOS/HVF preflight, stable Emulator SDK installation, and Android API 35 x86_64 image setup. ADB initially registered the emulator, but `sys.boot_completed` never reached `1`. The watchdog-setting diagnostic repeatedly returned `Can't find service: settings`; the final ADB device state was `offline`, and the guest kernel log showed failed Binder transactions to the system-server process before shutdown. The helper stopped at guest boot and skipped APK install, profile import, DNS capture, and C NK. No conclusion about the Engine B account or C protocol can be drawn from this run.

Correction: the Run #97 artifact does not support the earlier suggestion that adopted storage reset was its cause. That storage-reset diagnosis belonged to Run #96. Run #97's supported finding is Android framework/guest boot instability; its root trigger is still unproven.

The workflow no longer needs runtime public-key capture. The user supplied the current 64-hex server public key directly, and comparison showed it differed from the old test fixture. The fixture `Slow-Dns-C/testdata/engineb-profile-server-pubkey.hex` has been refreshed with the supplied public key. The Android workflow now disables native-process metadata capture and, when its optional C step is run, reads the supplied fixture instead of collecting `-pubkey` from the app process.

### Run #98 — direct C-only NK probe against the supplied active profile (2026-12-30)

To avoid making C validation depend on the unstable Android guest, the dedicated C live-profile workflow now uses the supplied profile server public key, suffix `ns-id.vipreem.my.id`, resolver `8.8.8.8`, QTYPE label `1F` (SVCB/QTYPE 64), one XQ path, and Noise NK. It builds `build/engineb-xq-probe` on Ubuntu and checks Noise authentication, smux stream creation, and the returned SSH identification banner.

This probe deliberately does not use the SSH username/password: the current executable stops at the SSH identification banner and does not implement SSH user authentication or a full local TCP forwarding runtime. Credentials must not be embedded in workflow YAML, fixtures, or logs. The next gate after Noise+smux is implementing/running a real SSH client through the smux stream; only that stage can test username/password authentication.

Run [#52571591143](https://github.com/winpotatoaja/slowdnsC/actions/runs/52571591143), job `162664838440`, was triggered through a one-shot marker and the workflow was immediately restored to `workflow_dispatch` only; the marker was deleted. At the latest inspection, checkout had passed and native build dependency installation was in progress. No protocol result is available yet.


### Run #98 — C built; live NK rejected at first 48-byte Noise message (2026-12-30, final result)

Run [#52571591143](https://github.com/winpotatoaja/slowdnsC/actions/runs/52571591143), job `162664838440`, completed with failure. This was the C-only workflow on Ubuntu 24.04; it did not depend on Android or QEMU. Native dependencies installed and `Slow-Dns-C/build/engineb-xq-probe` compiled successfully with `-Werror`.

The probe used the newly supplied active profile server public key from `Slow-Dns-C/testdata/engineb-profile-server-pubkey.hex`, resolver `8.8.8.8`, suffix `ns-id.vipreem.my.id`, Engine B label `1F` (QTYPE 64/SVCB), one path, and Noise NK.

The authoritative progression in the C trace:
1. Startup control request: QTYPE64, 74-byte DNS query; response was NOERROR with one answer and the XQ gate opened.
2. Client DATA seq=0 carried the two-byte Noise record length `00 30`; server returned a valid response with cumulative ACK=1.
3. Client DATA seq=1 carried a 48-byte Noise message 1.
4. The same 48-byte DATA seq=1 was retransmitted once after approximately 1.13 seconds.
5. The DNS response to the retransmission was NOERROR/SVCB at the DNS layer but carried XQ flags `0x04` (REJECT), with no DATA and no ACK. C logged `Noise NK C handshake failed at stage: read responder Noise message` and the session stopped before receiving a Noise responder message.

This is a protocol-level result, not a build or Android-emulator failure. It localizes the current discrepancy to the server's treatment of the first 48-byte Noise message, or to the context/format that accompanies it. It does not by itself prove that the supplied public key is wrong, that the account is invalid, or that Noise NK is unsupported. The SSH username/password are not used by this probe; it stops before SSH authentication.

The comparison reference is Run #90, [#52496250394](https://github.com/winpotatoaja/slowdnsC/actions/runs/52496250394), where the official Android app using this active profile and the same `8.8.8.8` / `ns-id.vipreem.my.id` / QTYPE64 carrier completed SSH and VPN readiness. Its PCAP recorded 1,216 outgoing tunnel queries, 1,201 successful SVCB responses carrying private SvcParam 65280, and fully reassembled bidirectional XQ DATA streams with no gaps. The Noise NK/KK mode remains unknown because the optional branch hooks did not fire. The APK inspection evidence that the app uses KK when its AppLock identity is present remains a hypothesis relevant to this discrepancy, not proof that Run #90 used KK.

Do not repeat an unchanged NK test, alter already parity-confirmed DNS/XQ codecs without evidence, capture/extract the app's private identity, or contact a server operator. The next step is independent review of the Run #90 PCAP conclusions, Run #98 XQTRACE, Noise pattern requirements, and C implementation to identify one discriminating client-side explanation/experiment before further edits.

### Run #90 vs Run #98 — startup scheduling/gate mismatch found in offline audit (2026-12-30)

The Run #90 PCAP and Run #98 C XQTRACE show a major difference that the first Gemini review did not account for.

**Official Android, Run #90:**
- CONTROL query DNS ID 34269 at 10:10:32.923921 (74 DNS bytes).
- DATA seq=0, prefix 00 30, DNS ID 34270 at 10:10:33.105216 (80 DNS bytes).
- DATA seq=1, 48-byte M1, DNS ID 34271 at 10:10:33.105281 (155 DNS bytes).
- The seq=1 query was sent only 65 microseconds after seq=0.
- The CONTROL response did not arrive until 10:10:33.233293, after both DATA queries had already been sent.
- Responses for the first DATA pair arrived at 10:10:33.312485 (server DATA seq=1, 48-byte M2) and 10:10:33.312541 (server DATA seq=0, prefix 00 30).

Therefore Android pipelines the initial control and the two DATA writes: it does not wait for the control response before sending seq=0/seq=1, and it does not wait for the seq=0 ACK before sending seq=1.

**C, Run #98:**
- CONTROL query was sent, then C waited for its response and only then opened its DATA gate.
- DATA seq=0 was sent at monotonic time 298964274863 and its DNS response arrived at 299415657283.
- DATA seq=1 was not sent until 299415742623: approximately 451.468 ms after seq=0, and about 85 microseconds after the seq=0 response.
- No XQTRACE RX_UDP entry exists for DNS ID 3 (the original seq=1 request). The socket reader logs raw UDP datagrams before DNS ID correlation, so the artifact contains no evidence that any UDP response for that request reached this C socket. The later tail-probe DNS ID 4 received an XQ REJECT response.

The current source explicitly waits for the startup CONTROL response before releasing outbound DATA (src/xq_tunnel.c, sender pump around the !gate_open branch). Its current scheduler also emits the prefix and body in two separate write pump opportunities. The actual Android PCAP contradicts the source comment that the official app waits for the CONTROL response before sending the prefix.

This timing/gating discrepancy is a strong alternative explanation for the live REJECT and must be tested before concluding strict AppLock/KK policy. In particular, the C client leaves roughly 451 ms between the Noise length prefix and its body, while Android sends the body 65 microseconds after the prefix. A server waiting to complete a length-prefixed Noise record could treat these schedules differently. This is a hypothesis supported by timing evidence, not proof of a server read timeout.

**Next discriminating client-side experiment:** change only the startup scheduling to match Run #90: issue CONTROL first, then transmit DATA seq=0 and seq=1 back-to-back without waiting for the CONTROL response or seq=0 ACK. Preserve QTYPE/SVCB, carrier bytes, prefix/body framing, Noise_NK, and the supplied responder key. Capture a C-side UDP PCAP or equivalent raw-query/response trace for this one integrated run. If the server returns M2, the earlier rejection was caused by launch scheduling/gating rather than a required KK identity. If it still rejects, the strict-NK/AppLock or responder-key hypothesis becomes stronger. Do not extract the app's client private identity and do not repeat the unchanged NK probe.

A separate observed non-match is the DNS transaction-ID initial value: Android began at 34269 (carrier mask seeds 0xdd, 0xde, 0xdf); C Run #98 began at IDs 1, 2, 3 (seeds 0x01, 0x02, 0x03) because t->dns_id starts at zero. This should be randomized for Android parity, but the timing/gate change is the primary discriminator.


### Gemini second review — confirmed startup scheduler defect and minimal C fix (2026-12-30)

The second independent review correctly traced why Run #98's DATA seq=1 followed the seq=0 ACK rather than immediately following the prefix. The original scheduler used `gate_open` both as lifecycle/endpoint state and as a transmit gate. In addition, the initial CONTROL branch and the ordinary pump epilogue called `sd_xq_tunnel_complete_write_locked()` even when the waiting outbound stream write had not yet been sent. This let the two separate Noise `io.write()` calls be marked complete while their chunks remained queued behind the gate.

The fix is limited to `src/xq_tunnel.c`:
- Add an independent `startup_control_sent` state.
- Send exactly one startup CONTROL request before DATA, but do not complete the waiting stream write in the CONTROL branch.
- Keep the write request pending so the next pump pass gets its baseline send and emits DATA seq=0.
- Allow outbound DATA after the startup CONTROL has been sent, without waiting for `gate_open` / the CONTROL response. Keep `gate_open` for lifecycle, NXDOMAIN support detection and startup timeout handling.
- Randomize the initial 16-bit DNS transaction ID with the existing OpenSSL RNG before sequential allocation, matching the official client's random initial ID behavior more closely.

The change is [commit f2a00b7](https://github.com/winpotatoaja/slowdnsC/commit/f2a00b7fc0ae80fb43f23075d7ded089796bdc3f). No Noise framing, carrier, Base32, DNS, SVCB, or XQ packet codec was changed. The source comment at the gate now explicitly records the Run #90 observed schedule.

The dedicated live C workflow was expanded to first run the complete local DNS/XQ/Noise/smux integration in both NK and KK modes, then execute one active-profile NK probe with a private raw UDP/53 PCAP captured to the workflow artifact. Workflow update: [commit aa5e7b9](https://github.com/winpotatoaja/slowdnsC/commit/aa5e7b989ac72eda41f6b4d53b77ba68394057b9).

**Validation still pending:** no real-server conclusion is claimed until the local integration step passes and the live C trace/PCAP confirms:
1. CONTROL counter=1 is the first query.
2. DATA seq=0 (counter=2, prefix 00 30) follows without waiting for CONTROL response.
3. DATA seq=1 (counter=3, 48-byte M1) follows without waiting for seq=0 ACK.
4. Server response to M1 (M2) is actually visible in the raw capture / XQ response.
5. Noise authentication, smux stream and SSH identification banner succeed.

If the corrected schedule still receives REJECT with no M2, strict NK/AppLock policy and responder-key mismatch remain unresolved independent hypotheses. A 48-byte Noise record is not evidence that the official app chose NK or KK.


## Run #99 and Run #100 — corrected C schedule passes locally; recursive DNS comparison reaches XQ REJECT (2026-12-30)

### Run #99 — scheduler correction
[Run #99](https://github.com/winpotatoaja/slowdnsC/actions/runs/52599948188) tested the minimal startup scheduling correction in commit [f2a00b7](https://github.com/winpotatoaja/slowdnsC/commit/f2a00b7fc0ae80fb43f23075d7ded089796bdc3f).

- Native C build passed.
- The integrated local DNS/XQ/Noise/smux responder passed for both NK and KK.
- The live profile-only NK attempt sent CONTROL counter 1, DATA seq=0/counter 2 (Noise length prefix 00 30), and DATA seq=1/counter 3 (48-byte M1) back-to-back without waiting for the CONTROL or seq=0 response.
- Google Public DNS returned RCODE=2 / SERVFAIL for the dynamic seq=1 carrier query. Its EDNS Extended DNS Error was code 22, identifying no reachable authority at the reported ns-id.vipreem.my.id delegation. The raw PCAP confirms that this was a DNS resolver failure, not a Noise authentication result.

### Run #100 — Google versus Cloudflare recursive resolvers
[Run #100](https://github.com/winpotatoaja/slowdnsC/actions/runs/52601005315) passed the native build and local NK/KK integration again. Its live outcomes differed by recursive resolver:

- Google 8.8.8.8: the CONTROL and DATA requests received RCODE=2 / SERVFAIL with EDE 22. No XQ reply was available for those failed DNS transactions.
- Cloudflare 1.1.1.1: the dynamic carrier requests received DNS NOERROR and SVCB answers. The answer correlated with client DATA seq=1 decoded as an XQ packet with REJECT flag 0x04; it did not contain the responder Noise message.
- Apex NS/SOA/A queries for ns-id.vipreem.my.id returned NXDOMAIN through both recursive resolvers. The parent zone vipreem.my.id returned Cloudflare nameservers. Apex NXDOMAIN is recorded as diagnostic context only; the decisive live carrier result is the correlated SVCB answer carrying XQ REJECT.

**Interpretation:** the C startup scheduler mismatch is fixed and validated against the local integration responder. The real recursive-DNS path is now proven to deliver the carrier query to a service that returns an XQ REJECT when the C profile-only NK client submits its first 48-byte Noise message. Neither the Noise responder flight nor Noise authentication, smux, or SSH banner was reached. The generic XQ REJECT does not encode its reason, so it does not by itself prove a wrong server key, an expired SSH account, or strict AppLock.

The APK/source audit remains relevant but conditional: the inspected Android build enables its AppLock identity path and selects KK when that identity is available, while the standalone C NK probe has no such client identity. A prior protected C-KK preflight confirmed that the ENGINEB_CLIENT_STATIC_KEY Actions secret is not configured. Do not repeat the same recursive NK probe, generate an unregistered KK identity, extract/reconstruct the APK's embedded private identity, or alter XQ/Noise framing without new wire evidence.

### Next discriminating check
The workflow was updated in commits [c95538c](https://github.com/winpotatoaja/slowdnsC/commit/c95538ccf783d29bef853d05ee293aac3eba6e5e) and [bec3ec0](https://github.com/winpotatoaja/slowdnsC/commit/bec3ec0ca8bd27f1bf3f85ad5eea2b6d39ffe211) to discover the parent zone's published Cloudflare nameservers, resolve their IPv4 addresses, and run one captured C NK session directly against each authoritative nameserver rather than through a recursive resolver. This distinguishes recursive-resolver behavior from the authoritative service response without changing client protocol bytes.

If the direct authoritative response is also XQ REJECT at DATA seq=1, the client-side evidence will have exhausted the useful resolver-path differential. M2 then remains blocked on a server admission/Noise identity condition or a separately verified profile/service endpoint; a real Noise reply is required before changing the C Noise or smux layers. The workflow remains manual-only after its one-shot test trigger is removed.


### Run #106 — Intel/HVF Android x86_64 guest never completed boot (2026-12-30)

[Run #106](https://github.com/winpotatoaja/slowdnsC/actions/runs/52767305050), job `163322855754`, completed with failure before the Android capture phase. The macOS Intel host checks, Frida 17.32.3 setup, Android Emulator Preview-independent SDK installation (stable emulator + API 35 Google APIs x86_64 image), script syntax checks, and Hypervisor.framework preflight all passed. ADB initially registered `emulator-5554` as `device`, but Android never returned `sys.boot_completed=1` during the full bounded boot window. The `settings` service was repeatedly unavailable, and the final ADB state was `offline`. The workflow exited at `Android API 35 guest did not finish booting` (exit 6).

Because boot did not complete, the helper never installed/imported the Engine B profile, never started the DNS capture, never started the Frida observer against the app, and never pressed Connect. Both optional C NK steps were skipped. The artifact contains only emulator/boot diagnostics; there is no Engine B DNS traffic or Noise-mode event. This run is an Android guest/framework boot failure, not a C build, XQ, Noise, AppLock, or account result.

#### Comparison and next execution configuration

The earlier [Run #90](https://github.com/winpotatoaja/slowdnsC/actions/runs/52496250394) used a `macos-26-arm64` runner, Android API 35 `arm64-v8a` image, Android Emulator Preview/QEMU 11 with TCG, and three guest vCPUs. It completed guest boot, imported the active profile, and its app log recorded SlowDNS transport connected, SSH connected, forwarding ready, and VPN routes ready. Run #90's Noise hooks were installed in the already-running native helper, but no branch event fired; that is not NK/KK evidence.

Run #106 changed the host/guest combination to `macos-26-intel` + x86_64 guest + ARM64 native bridge + HVF and failed before Android framework boot completed. There is no evidence that this architecture change alone caused the failure, but the proven ARM64/TCG configuration is the better controlled baseline.

Next attempt: retain the current parent-process Frida observer and branch-only hooks (which are started before Connect and observe the later `libdnstt.so` module load), but restore the proven `macos-26-arm64` + API 35 ARM64 guest + Emulator Preview/QEMU 11 TCG configuration. Keep the active profile, DNS resolver `8.8.8.8`, and suffix `ns-id.vipreem.my.id`. Keep the C NK parity step disabled for this run; the only objective is to capture a valid official-client session and record the NK/KK branch in that same session. Do not inspect or export private-key memory. No production C source, DNS/XQ codec, Noise framing, or smux code was changed by Run #106.


### Run #107 — Android ARM64 booted; obsolete x86_64/native-bridge guard blocked capture (2026-12-30)

[Run #107](https://github.com/winpotatoaja/slowdnsC/actions/runs/52774525708) completed with failure, but Android itself booted successfully on the intended `macos-26-arm64` runner. The guest was Android 15 / API 35, `sdk_phone64_arm64`, with ABI list `arm64-v8a`; `android_guest_boot_completed=true` was recorded. The ARM64 Frida 17.32.3 server and matching host Python package were downloaded and validated, and the observer script syntax checks passed.

The capture helper then exited with code 21 at its ABI preflight. A guard left over from the former x86_64 + `libndk_translation.so` architecture required both `x86_64` and `arm64-v8a` in the guest ABI list, plus the translation bridge. Those conditions are intentionally absent from a direct ARM64 guest. This is a workflow preflight regression, not an Android boot failure, app failure, Frida attach result, or Engine B protocol result. The helper stopped before downloading/importing the APK, starting Frida in Android, pressing Connect, or capturing a session. No Noise pattern was observed.

The configuration was compared against [Run #90](https://github.com/winpotatoaja/slowdnsC/actions/runs/52496250394): Run #90 used the same `default/arm64-v8a` API 35 image and also reported only `arm64-v8a`; it successfully ran the official app through SlowDNS, SSH connection, forwarding, and VPN readiness. Therefore the direct ARM64 configuration is the evidence-backed baseline. The ABI preflight must accept a native ARM64 guest without requiring a translation bridge, while retaining the x86_64 + ARM64-bridge check only for that alternate architecture.

No production C, DNS carrier, XQ framing, Noise, smux, or SSH code was changed.

### Run #109 — direct ARM64 guest and Frida server pass; UiAutomation lost after profile import (2026-12-30)

[Run #109](https://github.com/winpotatoaja/slowdnsC/actions/runs/52800636804) confirmed that the corrected ABI preflight works. Android 15 / API 35 booted on the native `arm64-v8a` guest, and the helper recorded `direct_arm64_guest_verified=true`. The official APK SHA-256 was verified, the adopted private app storage was mounted, the APK installed, and the profile import reached `profile_persisted_and_selectable`. The matching Frida 17.32.3 ARM64 server started successfully.

The run then stopped before Connect with exit code 15. The captured import screen was the app's Config tab and contained the imported profile plus the `Beranda` navigation item. The helper successfully tapped `nav_home`, but the subsequent `uiautomator dump` of the Home page timed out after 30 seconds. Logcat at the same time records `UiAutomation service owner died`; the earlier first-run System UI ANR was recovered with Wait. Because the Home hierarchy was unavailable, the helper could not find `configSpinner` and conservatively skipped Connect. The Frida server was running, but the parent-process observer had not yet been started; no Noise branch, DNS carrier request, M1, M2, or tunnel result exists in this run. The PCAP contains no DNS tunnel exchange.

#### Run #109 recovery

The existing successful [Run #90](https://github.com/winpotatoaja/slowdnsC/actions/runs/52496250394) provides a direct Home-layout baseline for the same 720x1600 ARM64 API 35 guest: the profile selector occupies y=270..366 and Connect occupies y=398..502. The helper now has a tightly gated coordinate fallback for the exact failure seen in Run #109. It activates only when profile import was already confirmed, the Home navigation tap succeeded, the display reports 720x1600, and Android's current focused window remains 1FTunnel MainActivity. It captures a pre-connect screenshot, then can tap the known Connect-button center without depending on a dead UiAutomation service. Normal accessibility-based control remains preferred when a valid hierarchy is available.

This is an Android UI automation failure after successful profile import, not an ABI regression, Frida runtime failure, XQ/Noise rejection, or server/account result. No production C, DNS carrier, XQ framing, Noise, or smux code was changed.


### Run #110 — Home was restored; log-options popup closed the app task before Connect (2026-12-31)

[Run #110](https://github.com/winpotatoaja/slowdnsC/actions/runs/52882021339) passed the direct ARM64 guest preflight, booted Android 15 / API 35, verified the official APK, installed it on the adopted private volume, and imported the profile. Frida 17.32.3 was provisioned and its Android server started. The profile was confirmed persisted and selectable.

Unlike Run #109, the Home accessibility hierarchy was available and valid. `home-before-connect.xml` contains `configSpinner` with the imported profile and an enabled `connectButton` at bounds `[56,398][664,502]`. The helper did not need the coordinate fallback.

The failure was caused by the optional log-filter UI path, not by profile import or the home navigation. The helper opened `logsMenuButton`, selected `Semua log`, then unconditionally sent BACK and an outside tap while attempting to dismiss the popup. The subsequent hierarchy snapshots show Android Launcher rather than 1FTunnel. Logcat records the MainActivity task being destroyed and removed; ActivityManager exit-info shows a user-requested force-stop, with no native crash tombstone or app fatal exception. The run stopped with exit code 15 at `Home screen was not restored after closing the log options popup`. Connect and the parent-process Noise observer were never started; no DNS tunnel packets or Noise branch events were produced.

#### Run #110 recovery

The pre-connect menu interaction is now removed. When the Home hierarchy is available, the helper validates the existing `home-before-connect.xml`, reuses it as `ready-to-connect.xml`, and captures the current `logText` view from that same snapshot. It no longer opens the log-filter popup, sends BACK, taps outside the popup, or clears logs before Connect. The existing connection polling continues to capture the app's internal log view after Connect. The tightly gated coordinate fallback remains available only for the earlier UiAutomation-loss case.

This was an Android app-navigation automation failure. It is not evidence of an Engine B server, DNS carrier, XQ, Noise, smux, SSH, or credential failure. No production C or tunnel protocol implementation was changed.


### Run #111 — known Home geometry was valid; an unnecessary screenshot gate blocked Connect (2026-12-31)

[Run #111](https://github.com/winpotatoaja/slowdnsC/actions/runs/52886233972) repeated the proven Run #90 ARM64/TCG guest, APK installation, adopted-storage setup, and native backup import. The profile reached `profile_persisted_and_selectable`. The Android guest remained at 720x1600, the successful `nav_home` action returned, and WindowManager reported the focused window as `com.oneftunnel.app/com.oneftunnel.app.MainActivity`.

The added Home fallback correctly detected those conditions but then imposed a new mandatory screenshot check before enabling the coordinate tap. The artifact contains no fallback PNG and no pull transcript; the screenshot command chain failed before the pull stage. Its stderr had been redirected to `/dev/null`, so the exact screencap error was not preserved. This was not evidence that the Home tab or Connect position was wrong. The helper stopped with `connect_skipped=profile_not_on_home` before Connect, and the Frida observer never attached to the app process.

The comparison baseline is the successful [Run #90](https://github.com/winpotatoaja/slowdnsC/actions/runs/52496250394): its `home-before-connect.xml` records the same 720x1600 layout, with the enabled Connect button at `[56,398][664,502]` (center `360,450`). Run #111 had already confirmed the same screen dimensions, successful Home-tab tap, and MainActivity focus. Therefore screenshot availability was an unnecessary new condition. The fallback now uses the Run #90 Connect bounds once those preconditions hold; screenshot capture is retained only as a non-blocking diagnostic, with its output preserved.

This failure was caused by the test helper's added screenshot gate, not a difference in DNS/XQ/Noise, server response, profile contents, or credentials. No production C or tunnel protocol code was changed.


### Run #113 — mobile-baseline attempt stopped by an unavailable Android phone service (2026-12-31)

[Run #113 / workflow run 52919143468](https://github.com/winpotatoaja/slowdnsC/actions/runs/52919143468) booted the Android API 35 ARM64 guest and passed SDK installation, host checks, and instrumentation syntax validation. Frida preparation was skipped as intended. The capture helper reached the network preflight before APK installation or profile import.

The preflight successfully issued `svc wifi disable`, but then attempted `svc data enable`. Android returned `cmd: Can't find service: phone`, and the helper stopped with exit code 16. The postmortem `connectivity-redacted.txt` recorded `Active default network: none` and had no `TelephonyNetworkFactory[0]` provider. Logcat recorded two startup ANRs for `com.android.phone`, each with reason `failed to complete startup`, followed by process restarts. No APK was installed, no profile was imported, Connect was not pressed, and no DNS/Noise/XQ exchange was captured.

The failure was caused by the newly added `svc data enable` call running before Android's phone service was available. It does not indicate a SlowDNS, Engine B, XQ, Noise, or server failure. The previous [Run #112](https://github.com/winpotatoaja/slowdnsC/actions/runs/52913802077) proves that this Android image can expose both `WIFI CONNECTED` and `MOBILE[HSPA] CONNECTED`; WIFI was selected as the default while cellular was already connected.

#### Run #113 recovery

The helper no longer calls `svc data enable`. It now waits with Wi-Fi still enabled until ConnectivityService reports a connected `MOBILE` network. Only after cellular is available does it disable Wi-Fi, then verify that MOBILE becomes the active default and no WIFI network remains connected. The wait is bounded and records the phone-service state, process ID, and relevant connectivity providers before failing safely. This avoids disabling the only working network or mistaking a missing phone binder service for a protocol failure.

The change is confined to the Android test helper and roadmap. No production C, DNS carrier, XQ framing, Noise, smux, or SSH implementation was changed.
