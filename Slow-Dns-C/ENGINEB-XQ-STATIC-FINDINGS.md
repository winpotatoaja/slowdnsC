# Engine B XQ static disassembly findings

APK inspected: `1FTunnel-v0.7.26-build152.apk`  
APK SHA-256: `518d5ff51d47542d7cb7f44f6ba9426aafcddcfb858ebb7954eec5c227214819`  
ARM64 `libdnstt.so` SHA-256: `d4159e146a04cf8a9f1efa06efdcb41b6194effa30b1c8ecfb0e0db62c6c6527`  
Embedded Go build revision: `4fb2bfdd89836f31a70e4fa2c85c1afa905ace19` (build metadata reports `vcs.modified=true`).

The APK was downloaded by the static-analysis workflow and both hashes were verified. Although the ELF symbol table is stripped, `.gopclntab` remains usable: Go's `debug/gosym` recovers function names and source-line mappings. The relevant native code can therefore be inspected by function rather than relying on guessed addresses.

## Confirmed XQ packet envelope

The native `xq.Parse` and `xq.(*Packet).AppendTo` routines agree on this field order:

```text
flags:u8
[counter:u16, big-endian]                 if COUNTER (0x10)
cumulative_ack:u16, big-endian             always
[sack_len:u8, sack_base:u16, sack bytes]  if SACK (0x02)
[data_sequence:u16, data bytes...]        if DATA (0x01)
```

Known flags: DATA `0x01`, SACK `0x02`, REJECT `0x04`, STATE `0x08`, COUNTER `0x10`. Reserved upper bits `0xe0` are rejected by the parser. All u16 fields are encoded big-endian.

The packet codec committed in this branch matches this layout. Its tests establish encoder/parser consistency, not server interoperability.

## Endpoint COUNTER, STATE, and REJECT behavior

The endpoint control-flag behavior is recovered in [ENGINEB-XQ-ENDPOINT-COUNTER-STATE-REJECT.md](ENGINEB-XQ-ENDPOINT-COUNTER-STATE-REJECT.md).

- The regular `main.newXqTunnel` path calls `xq.NewEndpoint` with its boolean counter/state option enabled.
- Outbound `Endpoint.Build` adds COUNTER (`0x10`) and increments a 16-bit field before serializing each packet. The first value is 1.
- `xq.Parse` decodes an incoming COUNTER field, but `Endpoint.HandlePacket` and `xqTunnel.handleAnswer` do not use it to deduplicate, reject replays, or order packets. The server's handling of client counters is not established.
- With the endpoint option enabled, a successfully handled packet overwrites the endpoint's peer-state boolean with the packet's STATE (`0x08`) bit. A packet without STATE resets it to false. No subsequent read of that stored field was found in the inspected endpoint package functions; this state does not control the recovered ACK/DATA scheduling path.
- REJECT (`0x04`) is checked before ACK/DATA processing. The endpoint increments its reject statistic and returns an error. The enclosing tunnel handler closes the XQ tunnel when endpoint handling returns that error.

The C runtime already emits the native 16-bit outbound counter and ignores incoming counter values after parsing. It now mirrors the last valid peer STATE bit and exposes it via `sd_xq_tunnel_peer_state()`. Its REJECT path remains terminal and returns before ACK/DATA/STATE handling. The C changes are source-reviewed but not rebuilt or validated in CI in this phase.

## Conditional Noise NK / KK client authentication

The 1FTunnel native client has a conditional app-lock path in addition to its ordinary Noise NK client handshake. The exact function-level evidence and C API mapping are documented in [ENGINEB-XQ-NOISE-APPLOCK-FINDINGS.md](ENGINEB-XQ-NOISE-APPLOCK-FINDINGS.md).

- `noise.NewClient` calls `scClientStaticKeypair()`. When the helper returns an available 32-byte application static keypair, the client changes the pattern from NK to **Noise_KK** and sets that static keypair in the initiator config. When it returns false, the default NK pattern remains.
- The alternative is **KK, not IK**. Both static keys are pre-messages, so an empty-payload KK message 1 is still 48 bytes. The static-static DH changes the key schedule and authenticator; it does not append the static public keys to the first frame.
- The app private key is baked into the native library in obfuscated form and is distinct from the profile's `slowdnskey`, which remains the server's Noise public key. No application private key material is copied into the C repository.
- The inspected v0.7.26 `main.xqDial` path calls the inlined `SetClientAppLock(true)` gate before Noise client creation. It reconstructs the baked app private key and enables the client lock only when that key is 32 bytes; the following `noise.NewClient` then uses KK. Therefore the normal XQ path in this APK uses KK when its embedded app key is present.
- The C runtime has explicit NK and KK handshake/session APIs. NK remains the default for servers accepting anonymous clients; KK is opt-in with a caller-supplied external 32-byte app private key. Run #3 of the independent C/Go oracle passed both NK and KK handshakes plus encrypted-record round trips, and the smux keepalive regression also passed. Live Engine B server interoperability remains unproven.

## Confirmed inbound DNS response decoding

The client-side `dns.DecodeTunnelResponse` routine parses the complete DNS message and applies the following validations before extracting a payload:

- The DNS flags check is `Flags & 0x820f == 0x8000`: QR must be set, TC must be clear, and the low four RCODE bits must be zero. QDCOUNT must equal one, and the question QTYPE must equal the active tunnel record type.
- The question name must end with the configured XQ question suffix at a DNS label boundary. The caller handles DNS transaction-ID correlation separately through the pending map. The decoder's question check does not compare QCLASS; accepted answer records must have QCLASS=IN.
- Answer owner names are compared to the full question name case-insensitively. Non-matching answer records are skipped on the multi-record paths.

Record-specific payload formats recovered from the response decoder:

- TXT (16), NULL (10), CERT (37), SSHFP (44), TLSA (52), and OPENPGPKEY (61) use a single matching answer. TXT concatenates its DNS character strings; the other five types return RDATA directly.
- NS (2), CNAME (5), MX (15), and SRV (33) carry Base32 payload text in an RDATA domain name ending in the fixed suffix `dnstt.invalid`. MX has a two-byte prefix and SRV has a six-byte prefix before that name. Name decompression must use offsets in the original DNS message; parsing the RDATA copy alone would break compression pointers.
- SVCB (64) and HTTPS (65) use a service-binding RDATA shape: the target name is the root label, the private SvcParam key is 65280 (`0xff00`), and its two-byte length must equal the trailing payload length. The extracted payload begins after the seven-byte fixed prefix.
- A (1) and AAAA (28) return multiple indexed RDATA fragments. Each RDATA is four or sixteen bytes respectively: the first byte is the fragment index, the remaining three or fifteen bytes carry the framed stream. The concatenated fragments start with a two-byte big-endian total payload length. Identical duplicate indices are tolerated; conflicting duplicates and missing indices are rejected.

The new C host model reproduces these layouts, including name decompression and indexed fragment assembly. Its complete C regression suite and ASan/UBSan suite passed in GitHub Actions Run #34. This is validation of the host model, not proof of a live Engine B server exchange.

The corresponding ARM64 function is `www.bamsoftware.com/git/dnstt.git/dns.DecodeTunnelResponse`, mapped at `0x530010–0x530d90`. Direct inspection confirms the flags mask and one-question/QTYPE checks above; the decoder does not compare the question QCLASS, while answer records must be IN class. The fragment collector indexes on the first RDATA byte, tolerates an identical repeated fragment, rejects conflicting bytes for an existing index, and verifies the count implied by the two-byte total-length prefix. The C regression now includes the same QCLASS behavior and malformed-wire rejection checks; these checks passed in Run #35 in both normal and ASan/UBSan suites. Run #36 adds explicit A-fragment edge coverage for identical duplicates, missing indices, inconsistent and oversized declared lengths, zero-byte payloads, and output-capacity limits.

## Confirmed outbound DNS query envelope

The native newXqTunnel and xqTunnel.sendLocked disassembly establishes the following client-side query structure:

- DNS header: incremented transaction ID in network byte order, flags 0x0100 (RD=1), QDCOUNT=1, ANCOUNT=0, NSCOUNT=0, and ARCOUNT=1.
- QNAME: Base32 carrier labels (each at most 63 octets), followed by an Engine B one-character label 0, then the configured domain suffix and its root terminator.
- Question trailer: selected QTYPE in big-endian order and QCLASS=IN (0x0001).
- Additional OPT RR: exactly 11 octets — root owner name, TYPE=41, CLASS=4096 (advertised UDP payload size), TTL=0, and RDLEN=0. No EDNS option bytes are appended in this constructor path.
- The 255-octet expanded-name limit applies to the QNAME itself, not to the whole DNS message.

The host-only xq_dns_query test target assembles this layout for each QTYPE in the recovered fourteen-value allow-list and checks an exact byte vector for TXT/QTYPE 16. This validates the modeled client-side query bytes; it does not prove that the Engine B server accepts the packet or establish its server-side response behavior.

Relevant native code: newXqTunnel (0x7162b0–0x716870) prepares the 0 label, domain suffix, QTYPE/QCLASS and OPT bytes; xqTunnel.sendLocked (0x7170e0–0x7176d0) builds the header, appends the Base32 labels and precomputed suffix, and tracks the DNS transaction ID.

## Endpoint and receiver behavior visible in the binary

- `xq.(*Endpoint).Build` builds a packet with a mandatory cumulative ACK, optional counter, optional DATA, and optional SACK section. It reads outbound bytes from a queue and advances the endpoint's DATA sequence when it emits DATA.
- The build path sets DATA only when the outbound queue yields bytes. It attaches SACK when the receiver has out-of-order data to report.
- `xq.(*Endpoint).Handle` parses an incoming packet and delegates packet processing. The handler checks the REJECT flag and updates endpoint state/counters.
- `xq.(*Receiver).OnChunk` uses signed 16-bit serial distance from `nextExpected`: stale/duplicate segments are dropped; the exact next segment is delivered and advances the boundary; positive in-window distances are held in a sequence-indexed ring until gaps close. The ring grows geometrically, while a separate byte queue exposes only contiguous stream bytes.
- `xq.(*Receiver).AppendSack` normally starts its bitmap at `nextExpected + 1`. It caps the encoded bitmap at 255 bytes, pages longer ranges with a rolling cursor, and only reuses that cursor while it is strictly greater than `nextExpected + 1` and no greater than `highestSeen`. Bit zero corresponds to `SackBase`; bits are LSB-first and each later bit describes the next absolute sequence number.
- `xq.AppendMasked` implements a SplitMix64-style word-mixing sequence and XORs the generated mask over full 8-byte words and the final partial word.
- `main.(*xqTunnel).Write` enqueues stream bytes and triggers the pump. `sendLocked` creates XQ packets and the DNS QNAME carrier; `recvLoop` and `handleAnswer` process replies; `tick` performs periodic transport work. The client uses concurrent receive/timer loops rather than a simple stop-and-wait request/response loop.


## Endpoint COUNTER, STATE, and REJECT control flags

The ARM64 `Endpoint.Build` and `Endpoint.HandlePacket` paths distinguish the packet counter from the tunnel's DNS transaction ID:

- When endpoint option bit 0 is enabled (endpoint byte offset `0x10`), `Build` sets COUNTER (`0x10`), increments a 16-bit endpoint counter at offset `0x12`, and serializes that value into the packet. DATA and SACK are independently added when their respective queues have content. The Build path does not set STATE (`0x08`).
- `HandlePacket` receives and spills the parsed counter field, but the handler does not load or compare it. It therefore does not perform counter-based replay suppression, ordering, or ACK correlation in this client endpoint path. This does not establish what the Engine B server does with the field.
- The tunnel uses a separate DNS transaction ID: `sendLocked` increments the 16-bit DNS ID at tunnel offset `0xf8` and stores a send timestamp in a pending map at offset `0xf0`, keyed by that DNS ID. `handleAnswer` extracts the response DNS ID and looks up the pending entry. This is the observed client-side request/response timing correlation; it is distinct from the XQ packet COUNTER field.
- REJECT (`0x04`) is checked before normal packet processing. It increments the endpoint reject counter at offset `0x58` and returns an error immediately. It skips the normal handled-packet counter at offset `0x30`, `Sender.OnAck`, `Receiver.OnChunk`, and peer-state update.
- For a non-REJECT packet, `HandlePacket` first applies cumulative ACK/SACK to the sender, then applies DATA to the receiver when present. If endpoint option bit 0 is enabled, it overwrites the peer-state boolean at offset `0x14` with whether STATE (`0x08`) is set on this packet. Thus a normal packet without STATE clears the stored boolean; REJECT exits before this assignment.
- No read of the stored peer-state byte was found in the inspected endpoint Build/HandlePacket path. Its downstream effect in the full application is not yet established; do not assume it drives tunnel liveness or causes an outgoing STATE bit.

Relevant control-flow addresses: `Endpoint.Build` `0x6eaea0` (counter increment/write around `0x6eb0ac–0x6eb0c0`); `Endpoint.Handle` `0x6eb180`; `Endpoint.HandlePacket` `0x6eb350–0x6eb438` (REJECT gate `0x6eb390`, ACK call `0x6eb3b8`, DATA call `0x6eb3e4`, STATE store `0x6eb400`).

## Resolver socket pool and upload-window findings

The XQ tunnel does not open one UDP socket per DNS request. Its resolver layer builds persistent UDP paths and wraps them in a `multiUDPConn`:

- `xqPaths` resolves the configured resolver addresses and constructs persistent UDP path objects. `SC_XQ_SOCKET` is parsed with default 8 and accepted range 1–16. `newMultiUDPConn` wraps the resulting path slice and starts a shared receive loop; each path retains its own `UDPConn`.
- Each path stores the monotonic timestamp of its most recent received datagram at path offset `0x10`. The read loop updates this field when a response arrives. `multiUDPConn.WriteTo` builds an eligible-path list from entries whose last-response age is at most 15 seconds (the native comparison constant is 15,000,000,000 ns). Paths with a zero timestamp (no response observed yet) or an older timestamp are excluded from this preferred list.
- If that eligible list is empty, `WriteTo` calls `writeAll` and fans the datagram out to all configured paths. It also uses `writeAll` once every 16 write calls. For the other calls it selects one eligible path by a rotating/modulo index and dispatches through `writeOne`; that helper tries the selected/rotating candidates until a write succeeds. This is active-path selection based on recent replies, not a fresh socket per DNS request.
- `SC_XQ_WINDOW` is passed to endpoint construction with default 2048 and accepted range 16–8192. `SC_XQ_MAXOUT` is parsed with default 512 and range 1–4096; the current pump analysis uses it as the pending-DNS-request concurrency threshold, with the adaptive upload-window allowance applied to the upper send pass. `SC_XQ_ADDR_NAME_MAX` is used when the selected QTYPE is A or AAAA; default 240, accepted range 64–255. Other QTYPEs use a 255-byte limit in this branch.
- `xqUploadWindow.reply` keeps a batch-start timestamp and reply count; at reply 256 it evaluates the elapsed batch time against the **current call's** target interval and adjusts the allowance in 256-unit steps, clamped between 0 and `0x600` (1536). The caller supplies the tunnel's smoothed DNS transaction RTT EWMA. The embedded upload-window allowance starts at zero; it is separate from both `SC_XQ_WINDOW` and `SC_XQ_MAXOUT`.
- `SC_XQ_DEBUG` is also present in the binary; its complete effect on the XQ transport was not established in this pass.
- The startup log format reports record type, bytes per query, resolver count, and UDP socket count, confirming that resolver count and socket-path count are distinct values.

Relevant function entry points: `main.newMultiUDPConn` `0x713ad0`; `multiUDPConn.readLoop` `0x714140`; `ReadFrom` `0x714440`; `WriteTo` `0x714540`; `writeAll` `0x714850`; `writeOne` `0x714980`; `xqEnvInt` `0x7158a0`; `xqUpCapacity` `0x715930`; `xqPaths` `0x715a30`; `xqUploadWindow.reply` `0x716190`; `newXqTunnel` `0x7162b0`.

---

## Sender ACK/SACK behavior visible in the binary

- `xq.(*Sender).OnAck` validates the cumulative ACK against the outstanding `[base, end]` sequence span using signed 16-bit serial arithmetic. An ACK beyond `end` increments an out-of-window counter and is ignored. A forward cumulative ACK retires all send slots below the ACK and advances `base`; a stale ACK does not move `base`.
- For a non-empty SACK-bearing ACK, native `Sender.OnAck` first checks the exact outstanding slot at `cumulative_ack` and queues it as an implicit loss candidate when it is neither already SACKed nor already marked. This is a single ACK-edge gap, not every sequence in `[cumulative_ack, SackBase)`. The later bitmap pass is interpreted against absolute sequence values beginning at `SackBase`, with bit zero first (LSB-first): set bits are selectively acknowledged and zero-bit holes are queued for loss handling when still outstanding and not already marked. This ordering is visible in the native `OnAck` ARM64 path around `0x6ed428–0x6ed5e0`.
- `deliver` maintains a sender-level watermark consisting of the lexicographically latest `(slot.lastSentAt, slot.sequence)` pair from newly delivered slots. The fields are at sender offsets `0xe0`, `0xe8`, and `0xea` (initialized flag). The `nextWithLimit` loss path requires a candidate to be strictly older than this watermark; if no delivery has initialized it, queued losses remain queued. The delivery helper is skipped for a slot already marked SACKed when cumulative ACK later retires it.
- `nextWithLimit` does not retransmit every expired outstanding slot. It walks the sender's FIFO loss-sequence queue, discards entries that are no longer outstanding or are SACKed/cleared, retains entries that are not eligible yet, and selects the first candidate that passes the watermark, send-time, and caller-size checks.
- For normal loss retransmission, the threshold is `SRTT + 4*RTTVAR`, clamped to the native defaults: minimum 300 ms, maximum 3 s; before RTT initialization it uses a separate 1 s default. These are per-slot retransmission thresholds, not a whole-tunnel retry ceiling.
- When a loss candidate is emitted, the native path increments its 16-bit per-slot transmission counter, updates its last-send timestamp, and clears the loss-candidate flag. A later SACK report can mark the slot missing again.
- `tailProbe` is a separate path and uses `SRTT + max(SRTT/4, 2*RTTVAR)`, not the normal retransmission formula. Direct inspection of `nextWithLimit` proves that it calls `tailProbe` internally after the FIFO loss-candidate path produces no eligible retransmission; there is no separate configuration/feature-enable bit. Eligibility requires initialized RTT state, no outstanding probe, outstanding data, sender-idle interval and final-slot age meeting that threshold, an unsacked final slot, and a payload length within the caller's packet-size limit.
- After a tail probe is emitted, the sender-level pending flag at offset `0x110` is set. The delivery helper clears this flag only when a slot is newly delivered; this prevents repeated tail probes without intervening progress. The same delivery path advances the separate retransmission watermark.
- The per-client timer uses `3*SRTT` clamped to 500 ms–3 s, with a 1 s default SRTT before samples.


## Adaptive upload-window feedback and separate tuning controls

The ARM64 `xqUploadWindow.reply` body (entry wrapper `0x716190`, implementation body `0x716290`) maintains a reply batch and an additive upload-window allowance:

- The embedded state starts at zero. In `newXqTunnel`, the upload-window substructure begins at tunnel offset `0xc8`; its `window` field is at substructure offset `0x20` (absolute tunnel offset `0xe8`). The constructor does not write this field after allocating the zero-valued tunnel object. Thus the initial adaptive allowance is **0**, not 2048 or 512.
- The substructure stores a 24-byte `time.Time` batch-start value at offsets `0x00–0x17`, a reply count at `0x18`, and the window at `0x20`. There is no stored target-interval field.
- The first reply stores only the batch-start time and increments the count. On reply 256, the method calculates elapsed time from that start and compares it with the target interval passed on that **256th call**. It does not snapshot the first reply's interval.
- At the threshold: elapsed `<= 75%` of the current target adds 256; elapsed `> 100%` subtracts 256; the middle band `(75%, 100%]` holds. The window is clamped to `[0, 0x600]` (0–1536), then the batch count/start are reset.
- `handleAnswer` correlates the DNS answer ID with the send timestamp in the pending map, computes the DNS transaction RTT sample (`now - sentAt`), and updates the tunnel RTT EWMA at offset `0x120`: first sample initializes it; later samples use `(7*old + sample)/8`. After updating it, the handler passes this current EWMA to `xqUploadWindow.reply` at `0x718078`. This is the upload-feedback target interval; keep it distinct from the XQ sender's own per-slot RTT estimator.
- In `pumpLocked`, the map at tunnel offset `0xf0` is the pending DNS request-correlation map also keyed by DNS transaction ID in `handleAnswer`. Its active-entry count is compared against `SC_XQ_MAXOUT + current_upload_window` for the `sendLocked(true)` pass; a separate lower-watermark pass calls `sendLocked(false)` only while the native pending-work condition remains positive and the active-entry count is below `SC_XQ_MAXOUT`. The exact meaning and arbitration of that pending-work condition remain open; `SC_XQ_MAXOUT` is not an outbound byte-queue limit.

The constructor resolves two distinct environment controls:

- `SC_XQ_WINDOW`: default 2048, range 16–8192. This value is passed to `xq.NewEndpoint` as the XQ sender/receiver sequence-window capacity.
- `SC_XQ_MAXOUT`: default 512, range 1–4096. This is the base threshold for pending DNS request correlations in `pumpLocked`; the upper send pass adds the adaptive upload-window allowance. It is not an outbound byte-queue limit or the endpoint sequence-window size.
- `SC_XQ_ADDR_NAME_MAX`: for A/AAAA, default 240 and range 64–255; other QTYPEs use 255 in the inspected branch.

The host-only model in `include/xq_upload_window.h`, `src/xq_upload_window.c`, and `tests/test_xq_upload_window.c` now represents the native zero initial allowance and uses the target interval supplied on reply 256. It models the 256-reply batch, 75%/100% thresholds, 256-unit step, and 0–1536 clamp. It remains a host-only model and does not reproduce the complete pump/send state machine.

## REJECT and STATE across endpoint and tunnel

- `Endpoint.Build` conditionally emits COUNTER when endpoint option bit 0 is enabled. Its outgoing flag construction adds DATA and SACK as appropriate; no outgoing STATE bit is set in the inspected Build path.
- On a non-REJECT packet, `Endpoint.HandlePacket` applies cumulative ACK/SACK to the sender, applies DATA to the receiver when present, then—if endpoint option bit 0 is enabled—overwrites the stored peer-state boolean with the packet's STATE bit. A normal packet without STATE therefore clears that boolean.
- When REJECT (`0x04`) is present, `Endpoint.HandlePacket` increments the reject counter at endpoint offset `0x58` and returns a static error before the handled-packet counter, ACK, DATA, or peer-state update.
- The enclosing `xqTunnel.handleAnswer` independently checks the decoded packet's REJECT flag and invokes `xqTunnel.Close` before the normal endpoint handling completes. The endpoint then returns its REJECT error; the tunnel answer handler follows its error path rather than treating it as a normal ACK/DATA reply.
- No read of the stored peer-state boolean was found in the inspected Build/HandlePacket/tunnel send path. Its downstream meaning remains unresolved; do not infer that STATE is a liveness ping or that a peer STATE bit is echoed.

---

## XQ DNS carrier payload and per-tunnel client ID

The client-side `sendLocked` path transforms the built XQ packet before putting it into DNS QNAME labels:

1. `scNewClientID` obtains an 8-byte client ID using `crypto/rand.Read`. When `SC_DEVICE_TAG` is present with exactly three bytes, `stampDeviceTag` copies those three bytes into client-ID bytes 0–2 and copies the first two bytes of SHA-256(`"sc-slowdns-device-v1" || tag`) into bytes 3–4. The remaining three bytes remain from the random ID. The ID is kept on the tunnel and reused as the first eight bytes of every carrier payload.
2. `sendLocked` builds the XQ packet with `Endpoint.Build`, increments the 16-bit DNS transaction ID, and calls `xq.AppendMasked` with an initial destination containing the 8-byte client ID and a seed equal to the **low byte of that DNS transaction ID**.
3. `AppendMasked` appends the seed byte unmasked, appends the serialized XQ packet, then masks only the appended packet bytes. Therefore the carrier byte layout before Base32 is `client_id[8] || seed:u8 || masked_xq_packet`.
4. `xq.Mask` is SplitMix64-based XOR. Its state starts from the 8-bit seed; each 8-byte block advances by `0x9e3779b97f4a7c15`, applies the standard two multiply/xor mixing stages (`0xbf58476d1ce4e5b9`, `0x94d049bb133111eb`), then XORs the resulting 64-bit word into the block in little-endian byte order. A final partial block consumes the next mixed word and XORs its low-order bytes.
5. The resulting bytes are encoded with the standard uppercase RFC 4648 Base32 alphabet **without padding**. The encoding object has `NoPadding` (`padChar == -1`); the client computes output length as `ceil(input_bytes * 8 / 5)`.
6. The Base32 text is split into DNS labels of at most 63 characters. The tunnel has already prepared the configured suffix representation; `sendLocked` appends that stored suffix after the encoded labels and rejects a resulting DNS name exceeding 255 wire bytes. The QNAME wire encoding is length-octet plus label bytes for each Base32 segment, followed by the stored suffix's already-wire-encoded labels and its terminal root byte.

The DNS query header writes the current transaction ID in network byte order, sets the recursion-desired flag (`0x0100`), and sets QDCOUNT=1 and ARCOUNT=1. DNS transaction ID and XQ packet COUNTER remain separate fields: only the DNS ID's low byte is used as the QNAME mask seed.

Relevant code: `scNewClientID` `0x713b40`; `deviceTagFromEnv` `0x713980`; `stampDeviceTag` `0x713a00`; `xq.Mask` body `0x6eb4a0`; `xq.AppendMasked` body `0x6eb5a0`; `main.(*xqTunnel).sendLocked` body `0x7171e0`.

The C host-only carrier model is in `include/xq_carrier.h`, `src/xq_carrier.c`, and `tests/test_xq_carrier.c`. It models the client-ID/seed/masked-packet envelope and unpadded Base32 conversion. It does not yet build the complete DNS packet or resolve server-side ID semantics.

---

## DNS QTYPE allow-list and the post-XQ Noise/smux stack

The XQ entry path includes a QTYPE gate and then wraps the XQ stream with Noise and smux:

- `main.scRunXQ` receives the requested 16-bit DNS QTYPE and validates it before building the DNS carrier. The accepted values observed in its inlined `dns/sc_records.go` validation are **1 A, 2 NS, 5 CNAME, 10 NULL, 15 MX, 16 TXT, 28 AAAA, 33 SRV, 37 CERT, 44 SSHFP, 52 TLSA, 61 OPENPGPKEY, 64 SVCB, and 65 HTTPS**. Other values take the unsupported-QTYPE error path. The names and numeric assignments follow the IANA RR TYPE registry. These are DNS QTYPE values, not a textual prefix/suffix convention.
- `main.xqDial` creates the XQ tunnel, checks that the configured server public key is exactly 32 bytes, and passes the tunnel plus that key to `noise.NewClient`. The NewClient call completes the client-side Noise handshake before the returned stream is passed to `smux.Client`.
- The linked Noise package documentation identifies the pattern as `Noise_NK_25519_ChaChaPoly_BLAKE2s`. Its stream adapter prefixes each Noise message with a two-byte big-endian length. The matching ARM64 `readMessage` implementation reads the full two-byte prefix and then the declared number of bytes; `writeMessage` rejects lengths that do not fit in u16 and emits the prefix with the same BigEndian encoding.
- The Noise socket writer splits application plaintext into chunks no larger than **4096 bytes** before calling the Noise cipher state's Encrypt method and writing the resulting record through the length-prefixed stream adapter. This is a Noise plaintext chunk limit; it is distinct from XQ packet payload sizes and smux frame sizes.
- `xqDial` supplies an explicit `smux.Config` rather than using the library defaults. The initialized fields are: Version 2; KeepAliveDisabled false (zero value); KeepAliveInterval 10 seconds; KeepAliveTimeout 120 seconds; MaxFrameSize 32768 bytes; MaxReceiveBuffer 4194304 bytes (4 MiB); and MaxStreamBuffer 1048576 bytes (1 MiB). The field meanings match the v1.5.24 smux Config declaration, while the concrete values are from the inspected client binary.
- The observed layering is therefore **DNS carrier → XQ tunnel → Noise NK stream → smux v2 session**. This establishes the client-side construction order and configuration, not successful interoperability with the Engine B server.

The recovered string-to-QTYPE map in `chooseRecordType` is not the canonical DNS RR spelling. These are the literal Engine B profile/option labels and their numeric QTYPE values:

| Engine B label | QTYPE | DNS RR type |
|---|---:|---|
| `1FT5` | 16 | TXT |
| `1FT6` | 10 | NULL |
| `1FT7` | 2 | NS |
| `1FT8` | 5 | CNAME |
| `1FT9` | 15 | MX |
| `1FT10` | 33 | SRV |
| `1FT11` | 1 | A |
| `1FT12` | 28 | AAAA |
| `1F` | 64 | SVCB |
| `1FT2` | 65 | HTTPS |
| `1FT3` | 52 | TLSA |
| `FORCR` | 44 | SSHFP |
| `AMY` | 37 | CERT |
| `1FT4` | 61 | OPENPGPKEY |

The `scRunXQ` numeric allow-list contains the same fourteen QTYPE values. Treat the string labels above as the Engine B client aliases; do not silently replace them with conventional RR names in a profile URI.

The special string `AUTO` is a separate path, not a fifteenth value in the map. Static disassembly of `main.chooseRecordType` and its callers establishes QTYPE 16 (TXT) first and QTYPE 10 (NULL) second, sequentially. Each candidate gets a fresh 17-byte `crypto/rand.Read` value; the first two bytes are the big-endian DNS transaction ID. The earlier static analysis inferred a padded lowercase Base32 label (32 octets) for AUTO, but that inference was not supported by an Android packet capture and is contradicted by the active server's reported A/B behavior: the 28-character lowercase Base32 label without `=` receives a valid discovery answer, while the padded form returns NXDOMAIN. The operational C query now uses the 28-character unpadded form. The complete probe QNAME is that label followed directly by the configured suffix—there is no normal XQ `0` carrier label. Each DNS query sets RD, one question, QCLASS=IN, and an empty OPT record advertising 1232 bytes. The chooser waits up to five seconds per candidate. It accepts only a response decoded by `dns.DecodeTunnelResponse`; unrelated or malformed responses are ignored without resetting that candidate's timer. A valid decode selects the candidate; a timeout advances to the next. There is no concurrent winner race and no all-QTYPE sweep.

Relevant bodies: `main.scRunXQ` `0x719790` (QTYPE gate `0x7197f4–0x719880`); `main.xqDial` `0x719360`; `noise.readMessage` `0x6e8150`; `noise.writeMessage` `0x6e8270`; `noise.(*socket).Write` `0x6e8590`; `noise.NewClient` `0x6e8750`; `smux.VerifyConfig` `0x6ddc90`; `smux.Client` `0x6ddf80`.

---

## Android 1FTunnel SSH SlowDNS profile mapping

DEX inspection of the exact v0.7.26 build 152 APK confirms the Android link-query fields:

- `slowdns` is the SlowDNS nameserver/zone and maps to `SlowDnsConfig.nameserver`.
- `slowdnskey` is the Noise server public key and maps to `SlowDnsConfig.publicKey`. It must be exactly 64 hexadecimal characters.
- The record selector is a separate `SlowDnsConfig.recordType` property. When omitted, its default is `AUTO`; the Android runtime passes the literal `-type AUTO` to the native client.
- The resolver is a separate `SlowDnsConfig.resolver` property and defaults to `auto`.

The Android runtime's DEX method `Lw3/k0;->f(SlowDnsConfig, ...)` validates the model and passes `getPublicKey()` directly after native argument `-pubkey`, then passes the nameserver with a trailing dot as the domain argument. The native Go client hex-decodes the key to 32 bytes before `main.xqDial` calls `noise.NewClient`.

Therefore, **the SSH URI query parameter `slowdns` is not a QTYPE**. The strings `1FT5`, `1FT6`, etc. listed above are record selector aliases used by the separate `recordType` setting. See [ENGINEB-XQ-PROFILE-AND-AUTO-FINDINGS.md](ENGINEB-XQ-PROFILE-AND-AUTO-FINDINGS.md) for the complete data-flow and AUTO notes.

## Tunnel lifecycle, read backoff, and unsupported detection

The outer client tunnel has failure handling that is separate from the sender's per-slot RTO:

- `timerLoop` creates a 25 ms ticker and invokes `tick`. This is the outer lifecycle/timer polling cadence, not the packet RTO. `tick()` is more than a timeout checker: after its lifecycle/watchdog checks it derives a separate `3*SRTT` interval, clamped to 500 ms–3 s with a 1 s default before RTT initialization, then uses a select-driven wait/notification path and services sender work through the endpoint/pump/send path. That scheduling interval must not be confused with either the 25 ms ticker or the sender's per-slot RTO.
- While tunnel gate flag `+0x148` is still clear, `tick` compares the elapsed time from the tunnel's stored `time.Time` field at `+0x1c8` against 125 seconds. At or beyond that threshold it sets unsupported flag `+0x158` and closes the tunnel. `isUnsupported` returns this flag. This is an initial unsupported-detection gate, not a universal 125-second lifetime after the tunnel has passed the gate.
- Before that gate is set, `handleAnswer` counts DNS responses whose low four RCODE bits equal 3 (NXDOMAIN) in the counter at `+0x150`. When the count reaches three, it sets unsupported flag `+0x158` and closes the tunnel. The disassembly shows the gate check and threshold; it does not require us to assume that the three NXDOMAIN responses are consecutive. The C runtime now counts these DNS header RCODEs before attempting XQ response decoding.
- Separately, when the sender has outstanding data (`base != end`), `tick` examines the last-send timestamp of the oldest outstanding slot. If its age is **strictly greater than 60 seconds**, the tunnel is closed. This is a tunnel-level outstanding-data age guard. It is not the 300 ms–3 s retransmission RTO, and it is not a comparison against the slot's 16-bit transmission count.
- `Write` queues application bytes into the sender's outgoing queue; the independent `timerLoop`/`tick` scheduling path later drains available sender work under the configured send allowance. This is distinct from a synchronous write-call-owned send/ACK loop.
- `recvLoop` reads into a 4096-byte buffer and begins with a 100 ms read-error backoff value. It checks `errors.Is(err, net.ErrClosed)`: a matching closed-network error ends the reader, while a non-matching read error enters the cancellable retry timer. That delay doubles up to a 2 s cap; a successful read is passed to `handleAnswer` and resets the delay to 100 ms. In C, every persistent UDP socket now has an independent poll-based reader worker. Those workers enqueue raw datagrams/errors into a bounded 4 MiB queue consumed by a distinct tunnel-level DNS receive dispatcher corresponding to `xqTunnel.recvLoop`; the dispatcher correlates DNS IDs and mutates XQ state under the same `io_lock` used by the sender pump. Workers wait on a capacity condition before copying the next datagram, propagating backpressure to the UDP sockets rather than continuously draining and dropping replies in userspace.
- Each underlying `multiUDPConn.readLoop` applies the same classification and 100 ms–2 s exponential backoff independently per persistent UDP path. On a non-closed read error, it clears that path's last-response timestamp to zero; the path is no longer preferred by `WriteTo` until a later successful datagram updates the timestamp. The independent 15-second freshness rule is the path eligibility window; there is no separate fixed per-path cooldown timer.
- `Close` is guarded by a closed flag and is idempotent. A REJECT packet also reaches this tunnel close path, as described above.

The 60-second outstanding-slot guard, 125-second initial unsupported gate, and three-NXDOMAIN unsupported threshold are distinct from ordinary retransmission. The sender's `nextWithLimit` path increments a 16-bit transmission counter but does not compare it with a fixed attempt ceiling in the inspected client code.

Relevant control-flow locations: `queueLocked` is `0x716870`; `sendLocked` is `0x7170e0`; `pumpLocked` is `0x717780`; `recvLoop` body begins at `0x717a60`; `handleAnswer` at `0x717bf0`; `tick` at `0x7180d0`; `timerLoop` at `0x718900`; `Write` at `0x718bb0`; `isUnsupported` body at `0x718fa0`; `Close` body at `0x718ef0`.

---

## Relevant function entry points

| Function | Address |
|---|---:|
| `xq.NewEndpoint` | `0x6eab40` |
| `xq.(*Endpoint).Build` | `0x6eada0` |
| `xq.(*Endpoint).Handle` | `0x6eb080` |
| `xq.(*Endpoint).HandlePacket` | `0x6eb250` |
| `xq.Mask` | `0x6eb3a0` |
| `xq.AppendMasked` | `0x6eb4a0` |
| `xq.(*Packet).AppendTo` | `0x6eb5d0` |
| `xq.Parse` | `0x6eba20` |
| `xq.(*Sender).deliver` | `0x6ecfe0` |
| `xq.(*Sender).OnAck` | `0x6ed120` |
| `xq.(*Sender).tailProbe` | `0x6ed6e0` |
| `xq.(*Sender).nextWithLimit` | `0x6ed810` |
| `main.(*xqTunnel).queueLocked` | `0x716870` |
| `main.(*xqTunnel).sendLocked` | `0x7170e0` |
| `main.(*xqTunnel).pumpLocked` | `0x717780` |
| `main.(*xqTunnel).recvLoop` | `0x717a60` |
| `main.(*xqTunnel).handleAnswer` | `0x717bf0` |
| `main.(*xqTunnel).tick` | `0x7180d0` |
| `main.(*xqTunnel).timerLoop` | `0x718900` |
| `main.(*xqTunnel).isUnsupported` | `0x718fa0` |
| `main.(*xqTunnel).Write` | `0x718bb0` |

## Still unresolved

The static inspection completed here does **not** yet establish:

1. Server-side meaning of the XQ packet counter. The inspected client increments and emits it but does not consume it in `HandlePacket`; DNS request correlation instead uses the separate DNS transaction ID.
2. The downstream effect of the stored peer-state boolean, and whether server-side COUNTER, STATE, or REJECT semantics differ from this client implementation.
3. Every transition in the sender slot lifecycle, complete congestion/pacing adaptation, and how concurrent ACK/timer paths interact under load. The native RTO defaults, 60-second outstanding-slot close guard, and initial unsupported-detection thresholds are now recovered.
4. Stress behavior of the concurrent resolver reader workers and receive-dispatch queue under simultaneous path failures, prolonged queue saturation, and shutdown races. Queue saturation now blocks reader workers on a bounded-capacity condition; sustained-load scheduling and recovery still need integrated runtime observation.
5. Verify the Engine B server's matching Noise/smux settings and exercise the full DNS carrier → XQ → Noise NK → smux v2 path against that server. Client-side Noise NK, framing, chunk size, smux version, and smux buffer/keepalive settings are now statically recovered.

These still need recovery before claiming a compatible XQ reliability state machine. The host-side C tests establish regression/sanitizer safety for the modeled subset; they do not establish Engine B wire interoperability.

## Safety of current implementation

The C packet codec remains isolated from `build/slowdns` and OpenWrt packaging. The legacy DNSTT/KCP implementation is unchanged. No APK modification, signing change, or runtime key extraction was performed.
