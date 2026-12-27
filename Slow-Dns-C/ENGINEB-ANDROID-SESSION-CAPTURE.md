# Engine B Android handshake packet capture

This document records the official Android session capture used to compare the native C XQ implementation. The originally planned M2 Android evidence gate was reached in Run #70; see the dated results below. Any further capture should target a specific unresolved C-versus-Android difference rather than repeat the same successful Android path.

**A successful SSH login or a CONNECTED indicator is not required.** The existing test profile may have expired SSH credentials. That is still useful: capture one connection attempt and preserve the packets up to the point where the app reports an authentication/expiry error or disconnects. SSH authentication occurs after the DNS/XQ/Noise/smux layers; do not use SSH login success as the M2 handshake gate.

Do not change the profile, resolver, or network between the Android attempt and the C-side comparison. Do not share SSH passwords, private keys, or account credentials.

## Capture point

Capture on the OpenWrt router/gateway that carries the Android phone's Wi-Fi traffic. Prefer the LAN bridge (usually `br-lan`) rather than `any`: the previous C diagnostic used `any`, which recorded duplicate observations of packets on multiple virtual interfaces.

1. Connect the Android phone to that router's Wi-Fi. Temporarily disable mobile data so the session cannot silently use the cellular route.
2. On the router, identify the phone's current LAN address from the neighbor/DHCP table:

   ```sh
   ip neigh show dev br-lan
   cat /tmp/dhcp.leases
   ```

   Check the MAC/IP pair against the Android device. Do not guess the address.
3. Confirm the capture interface exists:

   ```sh
   tcpdump -D
   ```

   Use the bridge that actually carries the phone's traffic. If this router uses a different bridge name, substitute it below.
4. Start a short capture, replacing `PHONE_IP` with the confirmed address:

   ```sh
   tcpdump -ni br-lan -s0 -B 4096 -U \
     -w /tmp/engineb-android-session.pcap \
     "host PHONE_IP and (udp port 53 or tcp port 53 or tcp port 853)"
   ```

   While it is running, make exactly one connection attempt in the official Engine B Android app using the same profile under investigation. **Do not wait for CONNECTED.** Keep capturing until the app reports failure/expiry/disconnect, then leave the capture running for another 3–5 seconds and stop tcpdump with Ctrl-C. A failure after the Noise/smux stages is expected to be useful evidence.
5. Check that the capture is non-empty:

   ```sh
   ls -lh /tmp/engineb-android-session.pcap
   tcpdump -nn -r /tmp/engineb-android-session.pcap | head -60
   ```

6. Copy the PCAP from the router to a trusted computer using SCP, then attach the PCAP file here. Delete the temporary router copy after confirming the transfer.

If there are no DNS packets, first verify that the phone is using this router and that the selected interface sees its traffic. Do not broaden the capture to all devices as the first reaction. The filter includes DNS over TLS on TCP/853 but not DNS-over-HTTPS on TCP/443; if the app uses DoH or another resolver transport, note that and preserve the app log instead of treating an empty UDP/53 capture as proof that the DNS carrier did not run.

## What the comparison will extract

The comparison is about protocol behavior, not account credentials. The PCAP will be decoded for:

- source/destination IP and port, resolver/authoritative destination, packet direction and timing;
- DNS transaction ID, QNAME labels (including the AUTO and normal carrier-label `0` distinction), QTYPE, QCLASS, RD, EDNS UDP size and response RCODE/answer data;
- decoded Base32 carrier envelope, ClientID, mask seed and XQ packet flags/counter/ACK/SACK/DATA sequence;
- the order of Android requests, retries, acknowledgements and server responses around the two-byte Noise length-prefix write and the separate Noise message-body write.

The existing C-side reference is the single-flight capture from [Run #51821465397](https://github.com/winpotatoaja/slowdnsC/actions/runs/51821465397), artifact `engineb-xq-singleflight-51821465397`. The decisive comparison is whether Android sends the same first XQ sequence and how the server responds after the 48-byte Noise message 1 body.

Interpret results by layer:

- If AUTO succeeds and XQ exchanges begin, the expired SSH credential does not prevent us from analyzing the M2 handshake.
- If XQ sequence 0/1 and a Noise reply are observed, analyze the reply and test whether C authenticates it.
- If the app fails before any XQ DATA/Noise exchange, record the exact app log and DNS evidence; that attempt does not establish a successful handshake.
- If the app proceeds to smux/SSH and only then reports expired credentials, that is sufficient for M2 even though SSH authentication fails.

## Privacy and handling

The capture filter records only DNS/DoT traffic from/to the selected phone IP, not the phone's SSH/TCP payloads. DNS tunnel QNAMEs contain encoded protocol payloads and should still be treated as private diagnostic material. Capture only one short attempt and review the file before sharing it. Never include profile exports, passwords, client private keys, or GitHub secret values.


## Run #70 — official Android ARM64 session reached SSH authentication (2026-12-27)

Run [#70](https://github.com/winpotatoaja/slowdnsC/actions/runs/52122773462) used the official 1FTunnel v0.7.26 build 152 APK on an Android 15 / API 35 ARM64 guest. The profile import succeeded and the app launched the native ARM64 `libdnstt.so` process. The run was manually cancelled during post-capture cleanup after the connection polling finished, but the `engineb-android-qemu-diagnostics` artifact was uploaded successfully.

### Confirmed carrier selection and DNS response

The app's internal log records:

```text
[14:53:47] SlowDNS auto resolver using 1 device DNS path(s).
[14:53:47] Memulai transport SlowDNS.
[14:53:51] SlowDNS memilih 1F.
[14:53:51] Transport SlowDNS tersambung.
[14:53:52] Mengautentikasi.
[14:53:59] ERR Login SSH gagal. Periksa akun.
```

The record selector is therefore `1F`, which maps to **QTYPE 64 / SVCB**. In the captured PCAP, excluding two unrelated `_dns.resolver.arpa` SVCB lookups, the guest made 78 Engine B QTYPE 64 queries and received 78 corresponding responses. All 78 responses had RCODE=NOERROR and one answer. The SVCB RDATA contained the Engine B private SvcParam key **65280 (0xff00)** carrying the raw XQ response bytes.

The normal tunnel QNAME includes the ordinary carrier label `0` immediately before the configured suffix `ns-sgt.vipreem.my.id`. The observed query EDNS UDP payload size was 4096. This is distinct from AUTO discovery: AUTO uses a separate randomized QNAME without the `0` carrier label and probes TXT then NULL with its own EDNS size. A TXT/NULL AUTO preflight is not a valid gate for a normal `1F` session.

### First Noise-flight boundary and server response

The PCAP was decoded from the Base32 carrier envelope, unmasked using the transaction-ID low byte, and parsed as XQ. The first exchange was:

| Direction | XQ flags | Counter / sequence | Cumulative ACK | DATA |
|---|---:|---|---:|---|
| Client → server | COUNTER | counter 1 | 0 | Control packet |
| Server → client | — | — | 0 | Empty/control response |
| Client → server | COUNTER + DATA | counter 2, seq 0 | 0 | 2-byte Noise length prefix: `00 30` |
| Server → client | — | — | 1 | ACK of seq 0 |
| Client → server | COUNTER + DATA | counter 3, seq 1 | 0 | 48-byte Noise message 1 |
| Server → client | DATA | server seq 0 | 2 | 2-byte Noise length prefix: `00 30` |
| Server → client | DATA | server seq 1 | 2 | 48-byte Noise message 2 |

The server therefore did not REJECT the official app's 48-byte Noise message body. It returned the 48-byte second Noise flight through XQ, and subsequent bidirectional XQ traffic continued. This is a decisive difference from the earlier C probe trace that saw XQ REJECT after its seq=1 retry, but that C trace used an earlier endpoint/service state and AUTO TXT/NULL path; it must not be treated as a direct comparison with Run #70.

The C response decoder already has an SVCB/HTTPS branch for private SvcParam key 65280 in `src/xq_dns_response.c`. The C live workflow previously hardcoded `AUTO`, so it did not exercise the exact record selector observed in this official session. It has now been changed to default to `1F` (QTYPE 64/SVCB), while retaining `AUTO` as an explicit alternate choice.

### What this establishes — and what remains open

- The official Android path resolves the Engine B carrier through QTYPE 64/SVCB and receives valid-looking SVCB answers containing XQ packets.
- The official client sends the two-byte Noise length prefix and 48-byte message body as separate XQ DATA sequences.
- The server responds to both parts, including a 48-byte second Noise flight; the app continues far enough to start SSH authentication.
- The app then reports the generic error `ERR Login SSH gagal. Periksa akun.`. This does **not** distinguish an expired account from invalid credentials, server-side account policy, or another SSH-authentication rejection.
- This capture does not identify whether the official Android session selected Noise NK or KK. The inspected app can select KK when its app-lock identity is available. Do not extract or reconstruct that private identity.
- It does not prove that the C client authenticates the received Noise response, or that the C smux/SSH path works.

**M2 Android evidence gate: SATISFIED. M2 native-C live-server gate: STILL OPEN.** The next comparison is one C session against the same confirmed suffix, matching `slowdnskey`, and explicit `1F` selector. Begin with the existing profile-only NK mode; classify DNS/SVCB, XQ, Noise authentication, smux and SSH separately. Do not change the QTYPE or Noise framing based only on the SSH login error.

### Artifact and privacy

The evidence came from the uploaded Run #70 artifact `engineb-android-qemu-diagnostics`. The PCAP was captured on the macOS runner interface and observed the Android guest's DNS exchanges through the emulator DNS forwarder. The decoded carrier payloads, client ID, profile credentials, and key material are not reproduced here. Keep the original artifact private and do not publish full tunnel QNAMEs or payload bytes.


### Initial XQ control and DATA packet ordering — decoded from Run #70 PCAP

A follow-up decode of the first normal QTYPE64/SVCB exchanges makes the startup order explicit:

| Client request | XQ flags | Counter | Cumulative ACK | DATA sequence | DATA payload |
|---|---:|---:|---:|---:|---|
| Startup control | `0x10` (COUNTER) | 1 | 0 | — | none |
| Noise length prefix | `0x11` (COUNTER|DATA) | 2 | 0 | 0 | `00 30` |
| Noise message 1 | `0x11` (COUNTER|DATA) | 3 | 0 | 1 | 48 bytes |

The corresponding server responses first return control ACK 0, then cumulative ACK 1 for client DATA sequence 0. After client sequence 1, the server responds with DATA sequence 0 carrying its two-byte length prefix, followed by its 48-byte Noise responder message in server DATA sequence 1. This confirms that the control-only request precedes the two distinct client Noise writes; the two-byte prefix and 48-byte body are not coalesced.

The decoded ClientID's device-tag digest prefix is consistent with the C stamp rule in `src/xq_tunnel.c`. The packet sequence and field values are recorded here without reproducing the full ClientID, encoded QNAMEs, or Noise payload.


## Run #6 C comparison — control and prefix ACK pass; Noise message 1 is rejected (2026-12-27)

[Run #6](https://github.com/winpotatoaja/slowdnsC/actions/runs/52141846186) tested the corrected C client against the same suffix and QTYPE 64/SVCB with one resolver and one path.

The C trace confirms the exact initial sequence already recovered from this Android capture:

1. C sent control-only COUNTER packet 1 and received a valid control response.
2. C sent DATA seq=0, counter 2, payload `00 30`; the server acknowledged seq=0 with ACK=1.
3. C sent DATA seq=1, counter 3, containing a 48-byte Noise message body.
4. No correlated reply to the first seq=1 transaction appears in the C job log. A retransmission/tail probe with counter 4 received a valid DNS/SVCB answer carrying XQ REJECT `0x04`.

Thus the control-first startup mismatch is resolved and live-validated. The remaining rejection occurs at or after the first Noise message body; C did not receive a responder Noise flight and did not reach smux or SSH.

The separate static APK analysis in [ENGINEB-XQ-NOISE-APPLOCK-FINDINGS.md](ENGINEB-XQ-NOISE-APPLOCK-FINDINGS.md) confirms that build 152 enables its baked app-lock identity on the normal XQ path and uses Noise_KK when that identity is available. Run #6's C probe used anonymous Noise_NK. This makes strict KK/app-lock policy a leading hypothesis, not a confirmed server-side diagnosis: the XQ REJECT packet has no reason field, and the first seq=1 query's reply is absent from the job log. The deployed server may allow anonymous NK fallback or may require KK; its runtime setting is unknown.

Do not repeat the same NK test without new server-side evidence, and do not alter XQ framing or SVCB decoding. The next investigation is the server's anonymous-NK fallback policy. If it is disabled, use only a matching client identity delivered through an authorized provisioning route; the APK-baked private key must not be extracted or reconstructed.


## Run #70 deeper C-parity and app-lock-gate review — 2026-12-28

The Run #70 artifact `engineb-android-qemu-diagnostics` was downloaded again and its PCAP decoded independently. This provides a more direct comparison with the latest C traces.

### Android client request fields decoded from the PCAP

The first three Engine B requests decode as follows (encoded QNAMEs, full ClientID and Noise payload bytes are deliberately omitted):

| Request | QTYPE | DNS wire length | XQ fields | DATA |
|---|---:|---:|---|---|
| Control | 64 | 75 bytes | COUNTER, counter 1, ACK 0 | none |
| Noise length prefix | 64 | 81 bytes | DATA+COUNTER, counter 2, ACK 0, seq 0 | `00 30` |
| Noise message 1 | 64 | 156 bytes | DATA+COUNTER, counter 3, ACK 0, seq 1 | 48 bytes |

The PCAP confirms RD=1, one question, QCLASS=IN, one empty EDNS OPT record advertising UDP payload 4096, and the normal carrier label `0` before the configured suffix. The base32 carrier envelope decodes to an eight-byte ClientID plus a seed equal to the low byte of the DNS transaction ID, followed by the masked XQ packet.

The observed ClientID's first three bytes are a process tag; the next two bytes match the first two bytes of SHA-256(`sc-slowdns-device-v1` || tag). This confirms the exact device-tag stamp rule implemented by `sd_xq_stamp_device_tag()`; the remaining ClientID bytes are per-session random material and are not reproduced.

### Server response after the body

The answer to the client seq=1 request carried server XQ DATA seq=0 with cumulative ACK=2 and the two-byte Noise response length prefix `00 30`. The next client poll received server XQ DATA seq=1 with cumulative ACK=2 and the 48-byte responder Noise message. Subsequent bidirectional XQ traffic continued. This is the successful boundary that the C live probe has not reached.

### Comparison against the C live probe

The current C trace and source use the same external packet contract:
- QTYPE 64 / SVCB and private SvcParam key 65280;
- normal `0` carrier label and base32 envelope with ClientID + DNS-ID seed + masked XQ packet;
- control-only COUNTER packet 1;
- DATA+COUNTER packet 2, seq=0, two-byte Noise length prefix;
- DATA+COUNTER packet 3, seq=1, 48-byte Noise message 1;
- matching device-tag ClientID stamp formula and EDNS UDP size 4096.

Run #10's C direct-authority trace also recorded a 75-byte control DNS query, matching Android's first request length. The C implementation's generated Noise 48-byte message is naturally different per run because its ephemeral key and authentication tag are freshly generated; size equality alone does not prove the handshake pattern is equal. The generic XQ REJECT occurs after this body request, while the local C NK and KK reference oracles both pass.

No XQ carrier, DNS envelope, counter, sequence, or packet builder change is supported by this comparison.

### New app-lock context from the same Android artifact

The same Run #70 diagnostics report:
- package path under `/mnt/expand/<adopted-volume>/app/.../base.apk`;
- app UID `10148`;
- exact APK checksum matching the inspected 1FTunnel v0.7.26 build 152.

The inspected ARM64 binary's `scOwnsSandbox()` precondition checks a UID of at least 10000 and an APK path beginning with `/mnt/expand/`, before later APK path/ownership/signer validation. Run #70 therefore satisfies the UID and path-prefix prerequisites for the app-lock identity initialization. The binary's `main.xqDial` call-site enables `SetClientAppLock(true)`; when its baked client static keypair has been accepted/loaded, `scClientStaticKeypair()` selects Noise_KK.

This makes it materially more likely that Run #70 used the app's Noise_KK identity, and that the C profile-only NK probe is not testing the same Noise pattern. It is **not yet definitive**: the Android artifact does not log the result of the APK signer/ownership gate or the actual selected Noise pattern, so this review cannot claim that the app private key was definitely activated in that run.

### Updated conclusion and next gate

The control/XQ framing and ClientID stamp are now strongly cross-checked against the official capture. The remaining live discrepancy is most plausibly at the Noise identity/pattern boundary or the deployed server's admission policy, not the common DNS/XQ envelope.

Do not change the C XQ or Noise framing. Do not extract or reconstruct the APK's baked client private identity. To prove the live mode and unblock C:
1. The server operator must confirm whether strict `SLOWDNS_APP_LOCK` is enabled and whether the running server has the corresponding app public key.
2. If strict KK is required, the matching client identity must be provided through an authorized provisioning channel before the existing workflow's KK mode can be used.
3. If the server confirms NK fallback is enabled, obtain the server XQ/Noise log for the direct-authority seq=1 attempt and investigate the endpoint's rejection reason or session state.

M2 remains blocked; this analysis changes documentation only.


## Run #71 — repeated official Android session reached SSH authentication; exact-key handoff not completed — 2026-12-28

Run [#52158765174](https://github.com/winpotatoaja/slowdnsC/actions/runs/52158765174) repeated the official Android v0.7.26 build 152 profile import and one live connection attempt. The user cancelled the run after the UI remained at `Gagal`; the workflow artifact [engineb-android-qemu-diagnostics](https://github.com/winpotatoaja/slowdnsC/actions/runs/52158765174/artifacts/17996333707) uploaded successfully. The workflow conclusion is `cancelled`, not a test assertion failure.

### Android log stage

The captured app-internal log shows this sequence:

```text
SlowDNS auto resolver using 1 device DNS path(s).
Memulai transport SlowDNS.
SlowDNS memilih 1F.
Transport SlowDNS tersambung.
Menyambungkan SSH.
Mengautentikasi.
ERR Login SSH gagal. Periksa akun.
```

Thus the visible terminal `Gagal` state occurred **after** the app reported that the SlowDNS transport had connected and SSH authentication had begun. The message is generic; it does not prove the account is expired and does not identify whether username/password, expiry, account policy, or another SSH authentication rule caused rejection.

### PCAP decode

The uploaded PCAP contains 150 matching DNS packets over 8.13 seconds: 75 client queries and 75 responses. All 75 queries use QTYPE 64/SVCB; all 75 responses have RCODE=NOERROR and one answer. The first XQ/Noise exchange is:

| Direction | XQ flags | ACK | DATA seq | Payload |
|---|---:|---:|---:|---|
| Client → server | COUNTER | 0 | — | Control; counter 1 |
| Client → server | DATA+COUNTER | 0 | 0 | `00 30` Noise length prefix; counter 2 |
| Client → server | DATA+COUNTER | 0 | 1 | 48-byte Noise message 1; counter 3 |
| Server → client | SACK | 0 | — | SACK acknowledges the received sequence |
| Server → client | DATA | 2 | 0 | `00 30` responder Noise length prefix |
| Server → client | DATA | 2 | 1 | 48-byte Noise message 2 |

After this exchange, the capture shows continued bidirectional XQ DATA. The client advances beyond DATA seq=1, and server DATA advances beyond its Noise response. This independently confirms that the official Android session passed the same critical seq=1 boundary that blocked the earlier C NK attempts. The subsequent application log proceeds to SSH authentication.

The capture is from the emulator DNS path (guest `192.168.64.16` to emulator DNS forwarder `192.168.64.1`), not a direct authoritative-side PCAP. The responses carry SVCB private parameter 65280.

### Why the C exact-key comparison did not run

The step summary confirms:
- Android emulator boot, APK installation to adopted storage, profile import, and the Android capture step all started successfully.
- The final app header status was `Gagal`.
- The user cancellation terminated the Android capture step.
- The OpenSSL setup step and **Run C NK with the exact server public key used by Android** step were both skipped.
- The artifact does not contain `native-pubkey-capture-status.txt`; therefore the exact `-pubkey` value was not confirmed as transferred from the device to runner temp, and the C exact-key probe did not execute.

The device-side monitor did observe the native `libdnstt.so` process and its `-pubkey` argument (64 hex characters). Its collector is designed to place the value in a mode-restricted temporary file, but the final host-side retrieval/status step was not reached before cancellation. The actual key value is not included in the artifact.

### Updated interpretation

- The Android official path again proves the DNS/SVCB carrier, XQ reliability exchange, Noise handshake response, and continuation into SSH authentication.
- The SSH `Gagal` state is not evidence of DNS, XQ, or Noise failure; nor does it prove an expired account.
- This run does not resolve NK versus KK because both patterns have a 48-byte empty-payload first flight and the artifact does not log the selected pattern.
- This run does not test C with the exact Android server public key. The intended discriminating C step was skipped because the capture script did not finish.
- The current Android capture script waits through all 12 header-status polls even when the app already logs `Mengautentikasi` followed by `ERR Login SSH gagal`. That wastes time and makes cancellation likely before the exact-key handoff.

### Next action

Adjust the Android capture script so that `Transport SlowDNS tersambung` followed by `Mengautentikasi` and the generic SSH login failure is treated as a **successful transport/handshake evidence gate**, not as a reason to keep waiting for `Connected`. Stop the process monitor and DNS capture immediately, retrieve the exact 64-hex server public key from its private runner-temp file, then continue to the existing C NK exact-key probe. Preserve the key suppression and cleanup behavior. Do not require a successful SSH login. Do not switch to KK or extract the app's private client identity.

This run adds repeatable Android-side confirmation but does not change the M2 C live gate.


## Run #73 follow-up — SSH-auth gate detected; post-gate ADB stall fixed — 2026-12-28

[Run #52164169575](https://github.com/winpotatoaja/slowdnsC/actions/runs/52164169575) used the early-stop detector. Its console reached:
- `ssh_auth_failure_after_slowdns_transport=true`;
- `connection_state=ssh-authentication-failed-after-slowdns-transport`;
- `slowdns_transport_and_noise_exchange=app-reached-ssh-authentication`.

Thus the new gate worked; the remaining stall occurred after classification. Source inspection found an unbounded `adb shell dumpsys activity activities` immediately before process-monitor shutdown and public-key transfer. Optional finalization also ran several non-bounded Android diagnostics and postmortem collection.

Follow-up changes in commits `4dd600f00a6a17c40cae807dab076cd020a3e57f` and `9e4221c08ee7a306a7c824e808a40d47d5152353`:
1. Stop the process monitor and transfer `engineb-native-pubkey.raw` to a mode-0600 runner-temp file immediately after the SSH-auth gate, before optional activity dumps or log finalization.
2. Bound the optional activity dump and ADB transfer/cleanup operations.
3. Skip optional app-service, connectivity, and tombstone postmortem collection once the app has reached SSH authentication; still redact and retain the essential app/logcat/PCAP artifacts.
4. Keep the key outside the upload directory, suppress its value, and delete the device-side and runner-side temporary copies after the C probe.

The existing run uses the older checked-out script revision and cannot benefit from these later commits. It must be cancelled before the next attempt. No C production source or protocol framing was changed. The next valid run must show `native_pubkey_capture=success`, then execute the exact-key C NK step.


## Profile public key supplied directly; Android key capture retired for this probe — 2026-12-28

The user supplied the full test profile directly, including its `slowdnskey` field. The 64-hex `slowdnskey` is the server public key needed by the existing C NK live probe; there is no need to launch Android solely to observe `libdnstt.so -pubkey`. Only that public-key field was copied into `Slow-Dns-C/testdata/engineb-profile-server-pubkey.hex`. SSH username/password were not copied into the repository, workflow, log or artifact.

The Android capture workflow's `native_pubkey_capture=not_found` output means its process monitor did not observe a native process command line containing the public key during that attempt. It does not invalidate the user-supplied profile key or require another Android capture. The former Android-only exact-key handoff is no longer the blocker for this C NK probe.

A separate C-only workflow was added: [Engine B C live NK probe with supplied profile server key](https://github.com/winpotatoaja/slowdnsC/actions/workflows/engineb-c-live-profile-key.yml). Run [#1 / 52172585606](https://github.com/winpotatoaja/slowdnsC/actions/runs/52172585606) was started against direct authority `129.226.95.101:53`, profile suffix `ns-sgt.vipreem.my.id`, QTYPE `1F`, one path, Noise NK. The C probe reports whether Noise authenticates, smux becomes active, and an SSH server identification banner is received. This phase intentionally does not use SSH credentials or attempt SSH account login. Key values are masked in Actions output and are not copied into artifacts.

The workflow is manual-only after the trigger commit. No C production implementation or protocol framing was changed for this key-source correction.


## C live probe using the supplied profile key — NK still rejected at XQ seq=1 — 2026-12-28

Run [#1 / 52172585606](https://github.com/winpotatoaja/slowdnsC/actions/runs/52172585606) completed after building `Slow-Dns-C/build/engineb-xq-probe` successfully on Ubuntu 24.04. The C-only probe used the exact 64-hex `slowdnskey` supplied in the user's profile, direct authority `129.226.95.101:53`, `ns-sgt.vipreem.my.id`, QTYPE 64/SVCB (selector 1F), one path, Noise NK.

The authoritative trace:
- Control request received authoritative NOERROR; C opened the gate.
- Client DATA seq=0 carrying `00 30` received the server's XQ ACK=1.
- C sent its 48-byte Noise NK first flight at DATA seq=1.
- The initial response was not correlated before retry. The retry received authoritative SVCB NOERROR with XQ flags `0x04` (REJECT).
- C stopped at `read responder Noise message`; Noise did not authenticate and smux/SSH banner were not reached.

This rules out the earlier hypothesis that the C live probe was simply using a different repository `SERVER_PUBKEY`: the current C probe uses the profile's own `slowdnskey`. It does **not** prove why the server rejects the NK first flight. Compare with Android Run #71, which used the same imported profile and progressed through its responder Noise message to SSH authentication. The leading unresolved distinction is client authorization/pattern: Android may be selecting KK under an AppLock policy while C is using NK. This remains a hypothesis because the Android app does not log its selected Noise pattern and generic XQ REJECT carries no reason.

Do not confuse the profile's `slowdnskey` (server public key) or SSH password with the client static private identity required for KK. The SSH password cannot satisfy that Noise identity requirement. Do not extract the baked private identity from the APK. Next evidence should be a server-side AppLock/NK-vs-KK configuration or log, or a non-secret runtime/static determination of which pattern the official Android client selects. Do not repeat the same C NK live probe or change XQ/Noise framing based on this generic REJECT alone.

Artifact: [engineb-c-live-nk-profile-key](https://github.com/winpotatoaja/slowdnsC/actions/runs/52172585606/artifacts/18001601174). Its logs contain the trace but not the public-key value or SSH credentials.

## AppLock pattern follow-up — companion source confirms the conditional KK client path — 2026-12-28

A cross-check against the companion implementation snapshot at [BeatricKiersten/slow commit b1d0604](https://github.com/BeatricKiersten/slow/tree/b1d0604eddaaf8c112af214d0c836a8f79e19414/re/dnstt-build/www.bamsoftware.com/git/dnstt.git@v1.20260501.0) makes the pattern logic explicit: the normal XQ path calls `SetClientAppLock(true)`; when the app's baked static keypair is available, `noise.NewClient` switches from default NK to `HandshakeKK`. The matching server implementation tries KK first and only includes anonymous NK when `SLOWDNS_APP_LOCK` strict mode is disabled.

This is implementation-level corroboration for why the official Android client can pass the same XQ seq=1 boundary that C NK fails. It does not prove the active `sgt.vipreem.my.id` server's environment setting, nor does the Run #72 UI log directly record a selected pattern. Run #72 did confirm the official native client process ran under UID 10148 from the adopted `/mnt/expand/` installation and reached SSH authentication.

The older static note's temporary IK interpretation has been corrected in `research-artifacts/apk-inspection/engine-b/noise-binary-static-verification-20261224.md`; the established conditional app-lock pattern is KK, not IK.

No client private identity or XOR-obfuscation bytes were extracted or recorded. The `slowdnskey` supplied in the profile is the server public key; it is not the app-lock client identity required for KK.
