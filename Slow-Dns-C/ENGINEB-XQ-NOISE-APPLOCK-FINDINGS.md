# Engine B XQ Noise mode and 1FTunnel app-lock findings

**APK:** 1FTunnel v0.7.26 build 152  
**APK SHA-256:** `518d5ff51d47542d7cb7f44f6ba9426aafcddcfb858ebb7954eec5c227214819`  
**ARM64 `libdnstt.so` SHA-256:** `d4159e146a04cf8a9f1efa06efdcb41b6194effa30b1c8ecfb0e0db62c6c6527`

This note distinguishes the normal anonymous Noise handshake from the optional 1FTunnel application identity mode. It deliberately does not reproduce the application's private key or its obfuscation material.

## 1. Cipher suite and prologue

The native client uses the Noise cipher suite:

`Noise_25519_ChaChaPoly_BLAKE2s`

The protocol-name string and transcript prologue are selected independently. The prologue remains the exact byte string:

`dnstt 2020-04-13`

The ordinary client pattern is `Noise_NK_25519_ChaChaPoly_BLAKE2s`.

## 2. Conditional app-lock mode is KK, not IK

The native `noise.NewClient` function calls `scClientStaticKeypair()`. If that helper reports an available client static keypair, the function changes the handshake pattern to `noise.HandshakeKK` and installs that keypair as the initiator's static key. If the helper reports false, the initial `HandshakeNK` configuration remains in use.

The matching app-lock source implementation identifies the static key as a 1FTunnel application identity:
- the app client has a 32-byte Curve25519 static private key, stored in the native library in XOR-obfuscated form;
- the matching application static public key is configured on the server side;
- both static keys are Noise pre-messages, so their public values are mixed into the transcript before handshake messages;
- the app-lock client derives an additional static-static DH value and authenticates with Noise_KK.

This is **Noise_KK**, not Noise_IK. The private key is not a field in the SSH SlowDNS URI and is not the value of `slowdnskey`. The latter remains the server's Noise public key used by the base NK configuration.

**Profile-key implication for the C client:** the ordinary Engine B profile carries the server's public Noise key only; it does not carry the app-lock client private identity. The inspected Android app obtains that separate identity from its own native build. The repository secret `SERVER_PUBKEY` therefore belongs only in the responder-public-key input. It must never be reused as the C client's static private key. A profile-only C run can use NK without a client private key; a matching KK run is possible only when the exact authorized app identity is available through a separate legitimate provisioning path. The APK identity is not extracted or reconstructed as part of this project.


The helper is gated by a separate client app-lock boolean. Section 3 establishes the value in the inspected v0.7.26 XQ path: `xqDial` calls `SetClientAppLock(true)` before `noise.NewClient`, and the baked 32-byte key enables the gate. The selection is a native app-build behavior, not a profile option.

## 3. App-lock activation in the inspected Android XQ path

The ARM64 source-line map and disassembly now resolve the activation path, rather than leaving it as an unknown UI boolean:

- `main.xqDial` in the inspected native library maps source line 761 to the inlined `noise/sc_applock.go` `SetClientAppLock` path. The inline expansion maps through `scAppPrivkey` and then `SetClientAppLock` itself (source lines 26, 29, 30, and 41).
- The corresponding call is made with app-lock enabled. The inline implementation reconstructs the app private key from the baked XOR representation and applies the 32-byte key-length gate before storing the atomic client-lock flag.
- The following `xqDial` source line proceeds to Noise client creation. `noise.NewClient` calls `scClientStaticKeypair()`; when the gate is true and the baked public/private pair is valid, it selects `HandshakeKK`.
- Therefore the **normal XQ path in the inspected 1FTunnel v0.7.26 build 152 uses Noise_KK when its baked app key is present**. This is no longer an unverified optional UI setting for that build. It does not depend on `slowdnskey` or on the profile's record type.

The relevant function-map entries are `main.xqDial` (source range beginning at line 753), `noise.NewClient`, and `noise.scClientStaticKeypair`. The exact source-line mapping is in the static disassembly artifact previously checked against the APK SHA-256 above. The private key and XOR bytes are intentionally not reproduced.

The server-side companion source implements app-lock mode first and retains anonymous NK as a compatibility fallback unless strict mode is enabled. In that implementation the strict switch is `SLOWDNS_APP_LOCK`; the default atomic strict flag is false. This is corroborating source for the server design, not proof of every deployed server's environment configuration. Consequently:
- C Noise_KK is the path that matches the inspected 1FTunnel client.
- C Noise_NK can still connect to a server using the compatibility fallback.
- A strict app-lock server requires the matching client app identity; the C repository does not contain that private key.

## 4. KK wire layout

The Noise_KK pattern is:

- initiator pre-message: `S`;
- responder pre-message: `S`;
- message 1: `E, es, ss`;
- message 2: `E, ee, se`.

For an empty handshake payload:
- NK message 1 is 32-byte initiator ephemeral public key plus a 16-byte AEAD tag: 48 bytes;
- KK message 1 is also 48 bytes;
- the two 32-byte static public keys are pre-messages, not extra bytes on the wire. The additional `ss` operation mixes DH output into the handshake key schedule and changes the tag/transcript, not the frame length;
- the empty-payload responder message 2 is also 48 bytes in both patterns. Its authentication material differs because KK additionally mixes `se`.

Therefore frame length alone cannot distinguish NK from KK. A captured 48-byte message 1 is not evidence that app-lock is disabled.

Both patterns retain the same two-byte big-endian Noise-message length prefix, the same prologue, and the same cipher suite. After the handshake, the existing encrypted record framing remains unchanged: two-byte big-endian ciphertext length and a 16-byte ChaChaPoly tag.

## 5. C implementation

The experimental C Noise module now provides two explicit client entry points:

- `sd_noise_client_handshake()`: ordinary Noise_NK, unchanged as the default.
- `sd_noise_client_handshake_kk()`: Noise_KK using a caller-supplied 32-byte client static private key. The implementation derives the public half itself and does not print or persist the key.

The Engine B session layer also exposes:
- `sd_engineb_xq_session_open()` for NK;
- `sd_engineb_xq_session_open_kk()` for the optional KK app-lock path.

No application private key, XOR pad, or reconstructed key bytes are committed to this repository. A caller must supply the correct key from an authorized, secure source, and the server must be configured with its matching app public key. KK will fail authentication when either side does not have the corresponding identity material.

## 6. Remaining evidence boundaries

- The static client control flow confirms the existence of the conditional NK/KK selection.
- The source-level app-lock implementation in the related dnstt reconstruction documents a server that tries KK first and can retain NK compatibility unless strict app-lock mode is enabled. That source-side policy is useful corroboration, but does not independently prove the exact configuration of every deployed Engine B server.
- The exact activation result above is specific to the inspected v0.7.26 build 152 binary. Do not generalize it to other versions without checking their call-sites and embedded key material.
- The C KK implementation and independent Go responder oracle are included in the manual Noise CI workflow. GitHub Actions run [#3](https://github.com/winpotatoaja/slowdnsC/actions/runs/51711138419) **passed**: C compilation, NK handshake/record round-trip, KK app-lock handshake/record round-trip, and smux v2 keepalive regression all succeeded.
- GitHub Actions run [#4](https://github.com/winpotatoaja/slowdnsC/actions/runs/51712473295) **passed** and compiled the complete experimental Engine B XQ runtime (`engineb-xq-runtime`) after the NK/KK oracle and smux regression steps. This is an integrated compile result, not a live-server interoperability result.
- This verifies C KK interoperability with the independent Go Noise implementation. It does not prove live Engine B server interoperability or that a deployed server is configured with the matching app public key.

The XQ/Noise experiment remains host-side and is not linked into `build/slowdns`, OpenWrt packages, or production DNSTT/KCP.


## Live C comparison — Run #6 (2026-12-27)

[Run #6](https://github.com/winpotatoaja/slowdnsC/actions/runs/52141846186) used the profile-only C Noise_NK path against the same `1F` / QTYPE64 SVCB suffix and one resolver/path. The corrected initial XQ sequence is now accepted: control counter 1 receives a valid response, then DATA seq=0 / counter 2 / payload `00 30` receives ACK=1. The subsequent 48-byte DATA seq=1 / counter 3 does not receive a correlated answer in the job log; its retry receives a DNS NOERROR/SVCB answer whose XQ payload is REJECT `0x04`. The client therefore does not receive or authenticate Noise message 2.

This live result is consistent with, but does not prove, the app-lock distinction documented above: the inspected Android build's normal XQ path selects KK when its baked application identity is present, whereas this C attempt used NK. The server's deployed strict/fallback setting remains unknown, and the first seq=1 transaction's response is absent from the C log. Server-side diagnostics are needed to establish whether the REJECT is due to strict KK identity policy or another endpoint/retry condition.

A profile-only C client can proceed only if anonymous NK fallback is enabled. A KK attempt requires a matching client static identity through a legitimate authorized provisioning path. The server public key is not the client identity. Do not extract or reconstruct the APK-baked private identity.


## Run #70 adoptable-storage preconditions and C KK readiness — 2026-12-28

The complete Run #70 Android diagnostics artifact was rechecked, including `native-runtime-info.txt`, `native-process-monitor.txt`, and the captured PCAP.

### What the Android artifact proves

- The package UID was `10148`, satisfying the `uid >= 10000` prerequisite in the inspected `scOwnsSandbox()` function.
- Package Manager reported the installed APK at `/mnt/expand/<adopted-volume>/app/.../base.apk`, satisfying the function's `/mnt/expand/` path-prefix prerequisite.
- The native `libdnstt.so` process was actually launched as a child of `com.oneftunnel.app`, with the same ARM64 library SHA-256 recorded above.
- The official Android session completed the XQ/Noise exchange and proceeded to SSH authentication.

These observations establish that the two visible UID/path preconditions were met in Run #70. They do **not** expose the final return value of `scOwnsSandbox()`, the result of the subsequent APK path/ownership/signer validation, or the selected Noise pattern in that process. The runtime monitor intentionally redacts command-line values and did not capture private key material or a pattern-selection event. Thus this artifact still does not prove that the baked app static identity was activated for that particular session.

### Existing C KK session path is ready

A source review confirms that no additional C wiring is needed to attempt an authorized KK session:

- `sd_engineb_xq_session_open_kk_with_timeout()` passes the caller-supplied client static private key into the actual Engine B XQ session.
- `sd_engineb_run_handshake()` executes `sd_noise_client_handshake_kk()` over the XQ byte stream, then passes the established Noise transport into `sd_smux_session_open_transport()`.
- The CLI accepts the client key only through `--client-static-key-file`; the file must be regular, opened without following symlinks where supported, and not accessible to group/other users. The secret is not placed in argv.
- The probe clears its key buffer; the handshake worker also clears its private-key copy after completion.
- The manual live workflow already supports `noise_mode=kk`. It reads the separate `ENGINEB_CLIENT_STATIC_KEY` Actions secret, writes a temporary key file under the runner temp directory with mode 0600, unsets the environment variable, and deletes the file through an EXIT trap. The value is never printed.

The local C KK-to-reference-Go handshake/record test passed in source-integrated Run #10. This verifies the local KK state machine and framing; it does not prove that the live Engine B server has the matching authorized client identity.

### Decision

No additional C source or workflow change is justified at this point. Re-running NK or changing the XQ/Noise frame format would not answer the remaining question. The only decisive external facts are:

1. Whether the active server is running strict `SLOWDNS_APP_LOCK` and has the expected app-lock public key.
2. Whether the official client in Run #70 passed its complete signer/key-loading gate (or, alternatively, an authorized identity provisioned for the C client).
3. If NK fallback is enabled, the server's receive/reassembly/admission reason for DATA seq=1 from the direct-authority C attempt.

M2 remains blocked on those external facts. No APK private key or obfuscation material was extracted, reconstructed, printed, or stored.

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


## Reopened official-client binary review — static identity is baked and gated — 2026-12-28

The exact ARM64 `libdnstt.so` pulled from the installed official 1FTunnel v0.7.26 (build 152) package was rechecked via the Run #72 artifact and the static disassembly artifact. SHA-256: `d4159e146a04cf8a9f1efa06efdcb41b6194effa30b1c8ecfb0e0db62c6c6527`. The APK file itself was not re-downloaded in this pass; analysis used the native library from the installed APK plus the earlier DEX/profile findings.

### Binary-level observations

The ARM64 function map contains:
- `noise.scReconstructKey` and `noise.scClientStaticKeypair`;
- `noise.scMatchesSigner`, `scOwnApkPath`, `scOwnApkPathFromExe`;
- `scParseOwnApkCertSha256` and `scParseApkCertSha256`;
- `scOwnsSandbox` and `noise.init.0`.

The source-line map ties them to `sc_applock.go`, `sc_applock_bind.go`, `sc_applock_key.go`, and `sc_owner_android.go`. The inspected `noise.init.0` control flow calls the sandbox check and then the signer-match path before allowing the embedded app identity to be used. The sandbox function's visible early predicates include Android app UID >= 10000 and an installed executable/APK path under `/mnt/expand/`; Run #72 met those two preconditions (UID 10148 and APK under `/mnt/expand/`). The final signer check was not separately logged at runtime.

### Companion-source behavior

The matching companion source [sc_applock.go](https://github.com/BeatricKiersten/slow/blob/b1d0604eddaaf8c112af214d0c836a8f79e19414/re/dnstt-build/www.bamsoftware.com/git/dnstt.git@v1.20260501.0/noise/sc_applock.go) explicitly documents a build-time-injected Curve25519 client static keypair. Its private half is XOR-obfuscated in the native library and reconstructed internally. It is a persistent app identity, not a fresh key generated per connection. The client activates AppLock only when that private key is present and 32 bytes long; its Noise client then chooses KK. If the gate is unavailable, the client uses NK.

This app identity is distinct from the profile's `slowdnskey`, which is the server public key. It is also distinct from SSH credentials. The signer/sandbox binding is a client-side protection around use of the embedded identity; the Noise server authenticates possession of the client static key, not the APK certificate itself.

The companion server's [AppLock policy](https://github.com/BeatricKiersten/slow/blob/b1d0604eddaaf8c112af214d0c836a8f79e19414/re/dnstt-build/www.bamsoftware.com/git/dnstt.git@v1.20260501.0/dnstt-server/sc_applock_server.go) confirms that `SLOWDNS_APP_LOCK` only takes effect when set to `1/on/true/yes` and the server binary has the app public key baked in. Strict mode rejects anonymous NK; non-strict mode retains NK fallback after trying KK. This source describes the implementation, not the current runtime configuration of `sgt.vipreem.my.id`.

### What this means for compatibility

- It is **not inherently necessary** to run the official APK to speak to an Engine B server.
- A client can connect with NK if that server allows anonymous NK fallback.
- If the deployed server is strict and authorizes only the official app static public key, a C implementation without the matching authorized private identity cannot complete KK.
- A C-specific identity can work only if the operator authorizes its public key server-side. The companion server implementation currently has one built-in app public identity; supporting multiple client identities may require a server-side allowlist/rebuild change.
- The current C NK REJECT is consistent with strict AppLock, but it does not prove the live setting: no server configuration/log is available, and the direct-authority C test used a different resolver path from Android's device-DNS run.
- Android Run #72 proves successful responder Noise traffic and progression to SSH, but it did not log the selected Noise pattern or the final signer-gate result. KK is the expected official-client path when the gate succeeds, not a directly runtime-logged fact for that run.

Do not extract or reconstruct the official APK's private identity, attempt to bypass the signer/sandbox restrictions, or send an arbitrary client key. Do not repeat the identical NK probe or alter XQ/Noise framing without new server-side or packet-level evidence. No production C code was modified.

The user has confirmed that the SSH account in the test profile is expired. Stop SSH credential testing; keep the investigation at the DNS/XQ/Noise transport layer.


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


## C-side AppLock call-graph audit — 2026-12-28

A fresh read of the current `main` source confirms that the Engine B C client already has the complete *client-side API path* for a separately authorized Noise_KK identity. This is a source audit; no application private-key bytes or obfuscation arrays were read, copied, printed, or stored.

### Official client identity selection

The companion source snapshot at commit `b1d0604eddaaf8c112af214d0c836a8f79e19414`, file `noise/sc_applock.go`, documents this control flow:

1. The native build injects an app static keypair; the private half is stored as XOR-obfuscated build material.
2. The client-side helper reconstructs an in-memory private-key buffer from that build material.
3. `SetClientAppLock(true)` only enables the client lock when the reconstructed private key has the Curve25519 key length (32 bytes).
4. `scClientStaticKeypair()` returns the pair only when the lock is enabled and both private/public halves have the required length.
5. `NewClient` uses Noise_KK when that pair is returned; otherwise its initial pattern remains Noise_NK.

This confirms that the application uses a build-time static identity when the gate succeeds; it does not generate a new client static identity for each session. The app's signer/sandbox checks gate local use of that identity. The server authenticates possession of the matching static private key through Noise, not the Android signing certificate itself.

### Existing C client path

The corresponding path in the current `winpotatoaja/slowdnsC` `main` branch is already wired:

- `src/engineb_xq_probe.c:read_client_static_key_file()` opens the supplied key file with `O_CLOEXEC` and `O_NOFOLLOW` where supported, requires a regular file with no group/other permission bits, accepts 32 raw bytes or 64 hexadecimal characters, and clears temporary buffers.
- The CLI requires `--noise-mode kk` and `--client-static-key-file PATH` together. It does not accept the key in argv and does not accept the file in NK mode.
- The KK branch calls `sd_engineb_xq_session_open_kk_with_timeout()`.
- `src/engineb_xq_session.c` copies the caller key into the handshake worker, calls `sd_noise_client_handshake_kk()`, and clears the worker's private-key copy after completion.
- `src/noise.c` derives the client static public key from the supplied private key. It computes the KK `es` and `ss` contributions for message 1; after receiving message 2 it processes `ee` and `se`, then verifies the responder AEAD tag. Only a successful Noise handshake is handed to `sd_smux_session_open_transport()`.

The 48-byte first Noise message is expected for an empty KK payload: the static keys are KK pre-messages and are not transmitted as extra message bytes. Consequently, a 48-byte M1 or an XQ ACK alone cannot establish that the server accepted the client identity.

### Test interpretation and next gate

The C/Go Noise_KK reference-oracle round-trip already passed in the prior local validation. The fresh generated-identity live probe [Run #52184210480](https://github.com/winpotatoaja/slowdnsC/actions/runs/52184210480) sent a real KK M1 but received XQ REJECT before a responder Noise message. Because that generated public identity was not provisioned on the target server, this result is not a valid test of whether the C KK implementation is correct or whether the server's strict AppLock setting is enabled.

No additional C key loader or KK handshake code is indicated by this audit. Do not repeat random live KK attempts. The meaningful next test is an integrated local/reference XQ responder configured with the public half of a newly generated *test-only* client keypair; this can validate KK over the XQ stream and the subsequent smux handoff. Passing that local test would still not replace the real-server gate. A real-server KK attempt requires the operator to authorize the C client's public key (or to confirm/configure anonymous NK fallback).

The profile's `slowdnskey` remains the **server** Noise public key. It cannot serve as, or derive, the client's static private identity.
