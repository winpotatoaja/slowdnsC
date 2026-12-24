# Engine B — Deep Reverse Engineering Dossier

**Input:** Engine-B.apk (1FTunnel v0.7.26 build 152)  
**APK SHA-256:** 518d5ff51d47542d7cb7f44f6ba9426aafcddcfb858ebb7954eec5c227214819  
**Primary transport binary:** lib/arm64-v8a/libdnstt.so (Go 1.27.3, Android ARM64)  
**Embedded source lineage:** www.bamsoftware.com/git/dnstt.git/dnstt-client  
**Embedded dependency:** github.com/flynn/noise v1.0.0, plus kcp-go/v5 v5.6.8 and smux v1.5.24  
**Build metadata revision:** 4fb2bfdd89836f31a70e4fa2c85c1afa905ace19; vcs.modified=true.

This dossier records static evidence from the supplied APK, DEX metadata, ELF symbols/strings, Go pclntab, and ARM64 disassembly. It distinguishes verified facts from runtime-dependent conditions. It does not include reconstructed private-key material.

## 1. APK inventory and component boundaries

The APK contains two DEX files and native libraries for ARM64 and ARM32. Relevant native components:

| Component | Role established by inspection |
|---|---|
| libdnstt.so | Go DNSTT client fork; includes classic DNS transport and XQ/AutoSC code. |
| libhev-socks5-tunnel.so | HEV SOCKS5/TUN component; separate from DNS carrier encoding. |
| liboneftunnel-security.so | JNI helpers for app configuration sealing/encryption, lock mode, and environment flags. |
| libdatastore_shared_counter.so | AndroidX DataStore shared-counter helper. |
| libxray.so | Bundled Xray core; separate proxy engine. |

The app includes a license asset stating that its SlowDNS engine is DNSTT v1.20260501.0 plus AutoSC record extensions.

The DEX call sites for NativeSecurity relate to configuration encode/decode and functions such as sealMask, lockMode, and environmentFlags. They are not in the observed QNAME, XQ packet, or Noise handshake call chain. The DataStore shared-counter helper likewise does not appear in the XQ send/receive path. Their presence in the APK should not be mistaken for evidence that they construct DNS carrier packets.

The DEX defines SlowDnsConfig fields for nameserver, public key, record type, and resolver. SlowDnsRecordType exposes AUTO plus 14 explicit DNS RR types.

## 2. Two separate transport stacks exist inside libdnstt.so

The binary contains both stacks. They share Noise and smux, but use different lower transports.

### A. XQ / AutoSC stack

Call chain identified by disassembly:

1. main.scRunXQ at 0x719790
2. main.xqDial at 0x719360
3. main.newXqTunnel at 0x7163b0
4. XQ endpoint build/parse and main.(*xqTunnel) Read/Write
5. noise.NewClient at 0x6e8750
6. github.com/xtaci/smux.Client at 0x6ddf80

The XQ tunnel is the reliable stream presented to Noise. KCP is not inserted between XQ and Noise. XQ has its own packet counter, cumulative ACK, SACK, DATA sequence and retransmission logic.

### B. Classic DNSTT stack

The other path uses:

1. main.NewDNSPacketConn at 0x70fdf0
2. DNSPacketConn send/receive loops
3. kcp-go/v5.NewConn2 at 0x6dbbd0
4. noise.NewClient at 0x6e8750
5. smux.Client at 0x6ddf80

KCP is present in this classic DNSPacketConn route. The fact that kcp-go appears in Go build metadata is not evidence that XQ itself runs KCP.

The top-level main function contains calls associated with both main.scRunXQ and the classic DNSPacketConn/main.run route. These are separate implementations. The exact runtime selection/fallback behaviour should not be inferred solely from the fact that both are present.

## 3. Major missed condition: Noise can be NK or IK

The previous live probes implemented only Noise_NK_25519_ChaChaPoly_BLAKE2s. That is not sufficient to represent every possible Engine B runtime.

### Pattern selection

At noise.NewClient (0x6e8750):

- The local handshake config is initially copied from HandshakeNK.
- The function calls noise.scClientStaticKeypair (0x6e8f50).
- If this routine reports a valid client static keypair, NewClient switches Config.Pattern to HandshakeIK and supplies the local static keypair.
- If no valid keypair is available, the default NK pattern remains selected.

This selection depends on whether the local static keypair can be produced. It is not directly selected by a QTYPE or AUTO option.

### First-message sizes

The embedded github.com/flynn/noise v1.0.0 pattern definitions establish:

| Pattern | First initiator message, empty payload | Structure |
|---|---:|---|
| NK | 48 bytes | 32-byte ephemeral public key + 16-byte AEAD tag |
| IK | 96 bytes | 32-byte ephemeral public key + 48-byte encrypted initiator static field + 16-byte AEAD tag |

The two-byte big-endian stream length prefix is outside the Noise message. The Noise stream wrapper writes that prefix separately from the message body.

Both patterns use a 48-byte responder message for the empty-payload case. Thus, the old probe's 48-byte first flight is only correct when Engine B selects NK. If the installed app selects IK, the probe sends the wrong initial Noise flight even if the server public key is correct.

## 4. What gates the client static keypair?

Relevant routines identified in disassembly:

- noise.init.0 at 0x6ea530
- noise.scOwnsSandbox at 0x6ea680
- noise.scOwnApkPath at 0x6e94e0
- noise.scOwnApkPathFromExe at 0x6e9540
- noise.scHostCertAccepted at 0x6e92c0
- noise.scMatchesSigner at 0x6e9320
- noise.scHostCertSha256 at 0x6e9470
- noise.scParseApkCertSha256 at 0x6e9be0
- noise.scReconstructKey at 0x6e9100
- noise.scClientStaticKeypair at 0x6e8f50

The static startup path checks these conditions:

1. Process UID is an Android application UID (UID >= 10000).
2. The executable path resolves to the app's own libdnstt.so, from which the routine derives the owning base.apk path.
3. The APK path is under /mnt/expand/ (adopted/external storage), with expected path structure and file ownership matching the process UID.
4. The APK signer certificate SHA-256 matches an embedded allowlist.
5. Key reconstruction returns exactly 32 bytes; only then is the static keypair available to NewClient.

The supplied APK signing certificate digest was independently compared with the digest embedded in libdnstt.so; they match. This confirms that the inspected APK has the signer identity accepted by that gate. It does not prove that the user's installed process passes the storage path, ownership, and key-reconstruction checks.

Consequences:

- An ordinary installation under /data/app/ is expected to fail the /mnt/expand/ gate and remain on NK.
- An eligible adopted-storage installation may produce a local static keypair and select IK.
- The actual mode on the user's device cannot be determined from the APK alone.

The reconstructed private key and key reconstruction material are intentionally not printed, committed, or included in this dossier.

## 5. SC_DEVICE_TAG and ClientID construction

The Android wrapper creates a process-local three-byte tag using SecureRandom and places its hex representation in the child process environment as SC_DEVICE_TAG.

Go-side routines:

- deviceTagFromEnv at 0x713980
- stampDeviceTag at 0x713a00
- scNewClientID at 0x713b40

The Go code trims whitespace, hex-decodes SC_DEVICE_TAG, and accepts exactly three decoded bytes. It starts with an eight-byte random ClientID, then stamps:

- ClientID[0..2] = three raw device-tag bytes
- ClientID[3..4] = first two bytes of SHA-256("sc-slowdns-device-v1" || device-tag)
- ClientID[5..7] remain from the original random ClientID

The previous research probe did implement this stamp. This was one part of the request format that is now supported by static evidence.

A correct ClientID stamp alone does not make a complete runtime clone. The Noise pattern, stream-write boundaries, and socket-path lifecycle also matter.

## 6. XQ socket topology and lifecycle

The XQ code builds a persistent UDP path pool:

- SC_XQ_SOCKET is parsed as an integer by main.xqEnvInt at 0x7159a0.
- Default is 8; accepted range is 1..16.
- main.xqPaths at 0x715b30 creates UDP socket paths with net.ListenUDP.
- Each path keeps its UDP connection and runs a receive loop (main.(*xqTunnel).recvLoop at 0x717b60).
- The tunnel selects paths for sending/retries and tracks receive/RTT state. Sockets are not opened and closed for each DNS query.
- The total path count is bounded at 16 across the resolver list.

This is materially different from the previous live probe, which opened a fresh UDP socket, sent one DNS query, received one answer, then closed the socket for every attempt. This changes the source port on each attempt and skips the runtime path selection, persistent receiver, RTT, and failover machinery.

This is a concrete probe-fidelity gap. It is not yet proven to be the cause of the no-ACK results.

## 7. Another probe-fidelity gap: separate stream writes

The embedded Noise stream wrapper writes the two-byte big-endian Noise message length using one Write call, then writes the Noise message body using a second Write call.

The XQ stream's main.(*xqTunnel).Write at 0x718cb0 appends each caller-provided write to its byte queue and invokes pumpLocked (0x717880) and scheduling/tick logic before returning.

Therefore, the runtime receives two distinct caller writes and can pump between them. The previous Python probes flattened the prefix and 48-byte NK message into one 50-byte buffer and represented it as one DATA segment. The concatenated stream contents are equivalent, but the calls, pump timing, and potential DATA packet segmentation are not.

For IK, the Noise body would be 96 bytes, making the old fixed 48-byte first-flight probe incorrect as well as incorrectly segmented.

The previous request captures show that the generated QNAMEs and XQ bytes were returned in the DNS Question section. They do not prove that we replicated the original client's write segmentation.

## 8. XQ DNS envelope and packet framing

Relevant routines include main.(*xqTunnel).sendLocked at 0x7171e0, xq.Endpoint.Build at 0x6eaea0, and xq.AppendMasked at 0x6eb5a0.

Recovered DNS request format:

- DNS ID increments per transmitted DNS query.
- Low byte of DNS ID is the one-byte XQ mask seed.
- Envelope: 8-byte ClientID || 1-byte seed || masked XQ packet.
- Envelope encoding: RFC 4648 Base32 uppercase, no padding.
- Base32 data is split into DNS labels no longer than 63 bytes, followed by the configured zone suffix.
- DNS request flags RD=1; QDCOUNT=1; a root OPT record is included with UDP payload size 4096.
- QCLASS is IN; QTYPE is the configured record type.

SplitMix64 mask:

- State starts from the one-byte seed.
- State subtracts 0x61c8864680b583eb per 64-bit block.
- Mixing uses 0xbf58476d1ce4e5b9 and 0x94d049bb133111eb with shifts 30, 27 and 31.
- Masking XORs little-endian words and the remaining tail bytes.

XQ packet layout:

    flags:u8
    optional counter:u16 (when COUNTER flag is set)
    cumulative ACK:u16
    optional SACK: length:u8, base:u16, bitmap
    optional DATA: sequence:u16, payload bytes

Known flags: DATA 0x01, SACK 0x02, reject 0x04, peer/state bit 0x08, counter 0x10. Upper three bits are reserved/invalid.

The initial counter and data sequence assumptions used in the previous probe (counter starts at 1, data sequence starts at 0) match the recovered endpoint initialization. The larger remaining runtime-fidelity gaps are Noise mode, stream segmentation, and persistent sockets.

## 9. QTYPE and carrier formats

The DEX enum and native record selection code expose AUTO plus 14 explicit QTYPEs:

| QTYPE | Code | Carrier format recovered from binary |
|---|---:|---|
| A | 1 | Indexed 4-byte address fragments |
| AAAA | 28 | Indexed 16-byte address fragments |
| CERT | 37 | Raw RDATA |
| CNAME | 5 | Base32 in DNS-name RDATA |
| HTTPS | 65 | Private SvcParam key 0xff00 |
| MX | 15 | 2-byte preference followed by Base32 DNS name |
| NS | 2 | Base32 in DNS-name RDATA |
| NULL | 10 | Raw RDATA |
| OPENPGPKEY | 61 | Raw RDATA |
| SRV | 33 | 6-byte prefix followed by Base32 DNS name |
| SSHFP | 44 | Raw RDATA |
| SVCB | 64 | Private SvcParam key 0xff00 |
| TLSA | 52 | Raw RDATA |
| TXT | 16 | Concatenated TXT character-strings |

AUTO is a record-type selection/failover strategy, not proof that only AUTO's initial candidates are supported or will succeed on every resolver and zone.

Synthetic positive vectors previously committed to the research branch validate the decoder layouts we reconstructed. They are not live server responses and have not been run against the original APK's decoder.

## 10. What the previous live tests prove — and what they do not

Relevant runs:

- #51316782538: single Noise NK first flight, all 14 QTYPEs x two resolvers.
- #51322689175: SC_DEVICE_TAG-aware Noise NK first flight.
- #51325978794: repeated polling on TXT/NULL.
- #51328572397: all 14 QTYPEs, up to six polls per resolver/QTYPE; 168 DNS requests, 158 responses, 10 timeouts.

For #51328572397, aggregate response classes were:

| Status | Count |
|---|---:|
| EMPTY_XQ_PAYLOAD | 82 |
| SERVER_SENTINEL_DNSTT_INVALID | 40 |
| DNS_RCODE_2 | 24 |
| DNS_NO_ANSWER | 12 |
| DNS_TIMEOUT | 10 |
| XQ ACK or XQ response DATA | 0 |
| Authenticated Noise reply | 0 |

The independent capture audit decoded the echoed QNAME from 158 response packets and verified the generated ClientID stamp, suffix, Base32 envelope, mask and generated XQ header.

This validates the request bytes used by our probe. It does not prove that the request reproduced the actual Android runtime's Noise pattern, stream-write boundaries, persistent socket/path strategy, or shared path state.

The previous 0-ACK result therefore does not prove all 14 QTYPEs are unsupported and does not establish that the supplied server public key is wrong.

Main gaps in the previous probes:

1. They forced NK, while the installed app may conditionally select IK.
2. They merged the separate Noise length-prefix and message-body Writes into one DATA buffer.
3. They reopened UDP sockets for every query instead of keeping the XQ path pool alive.
4. They modelled resolver/QTYPE attempts as independent sessions, not one XQ tunnel with multiple resolver paths sharing endpoint state.

## 11. What is established and what remains unknown

**Established by static inspection:**

- Engine B is a modified DNSTT client with AutoSC/XQ extensions.
- XQ uses its own reliability protocol before Noise and smux; XQ does not insert KCP.
- The classic DNSPacketConn route does use KCP before Noise and smux.
- Noise can be NK or IK, depending on availability of a client static keypair.
- The provided APK signer matches the signer digest accepted by the binary.
- Android creates SC_DEVICE_TAG and the Go client stamps ClientID accordingly.
- The XQ transport uses a persistent UDP path pool.
- The Noise stream wrapper emits the length prefix and message body through separate Write calls.
- The app exposes 14 explicit QTYPE choices.

**Not established from current artifacts:**

- Whether the user's actual installation is under /mnt/expand/ and passes the keypair gate.
- Whether the user's runtime actually selected NK or IK.
- Whether the remote server deployment for ns-sgt.vipreem.my.id supports/accepts NK, IK, or both.
- Whether the remote server received and processed our packets; a resolver's echoed Question QNAME is not proof of authoritative server processing.
- Whether persistent source-port reuse, separate stream writes, or IK mode is the decisive cause of the no-ACK result.
- Whether the deployed authoritative DNS service currently supports all 14 carrier encodings.

## 12. Best next discriminator

Determine the actual installed package path on the Android device. For example:

    adb shell pm path com.oneftunnel.app

The exact package identifier should be confirmed from the device's installed package list if it differs. If the returned APK path is under /mnt/expand/, the IK gate may be satisfied (subject to ownership, signer, and key reconstruction). If it is under /data/app/, the static gate described above is expected not to pass, leaving NK.

After determining the runtime mode, the next probe should reproduce all of these together:

1. Correct NK or IK first-flight message.
2. Separate 2-byte stream-length and Noise-body Write calls, pumping between calls as the real XQ tunnel does.
3. A single persistent XQ socket path pool rather than one fresh socket per query.
4. One XQ endpoint/session with shared counter, ACK, sequence and path state across resolver paths.
5. All 14 QTYPEs, without assuming AUTO identifies the working record type.

A further public-resolver sweep with the old flattened NK packet is not a useful discriminator.

## 13. Research scope

All findings are static research on the supplied APK and its bundled libraries. No production source, Passwall package, CORE build workflow, or release workflow was changed by this dossier. No reconstructed private key or secret key material is included.


## 14. Follow-up binary verification: Noise prologue and IK storage gate

A focused disassembly of the same APK build has now directly confirmed the prologue literal and the `/mnt/expand/` gate. See [Noise binary static verification (2026-12-24)](noise-binary-static-verification-20261224.md) for the function ranges, instruction addresses, checksums, and interpretation limits.

Key updates:

- The compiled `noise.NewClient` copies the 16-byte literal `dnstt 2020-04-13` into the Noise config. The prologue-mismatch hypothesis is therefore ruled out for this inspected APK build.
- `noise.NewClient` still has a conditional NK/IK branch through `scClientStaticKeypair`.
- `scOwnsSandbox` directly checks UID >= 10000 and an APK path beginning with `/mnt/expand/`; ordinary `/data/app/` paths do not pass this gate.
- The actual client installation path and whether all remaining signer/ownership/key-reconstruction checks pass are still runtime-dependent and unknown.
