# Engine B XQ sender, pump, and C runtime parity

**Binary:** 1FTunnel v0.7.26 build 152  
**APK SHA-256:** `518d5ff51d47542d7cb7f44f6ba9426aafcddcfb858ebb7954eec5c227214819`  
**ARM64 `libdnstt.so` SHA-256:** `d4159e146a04cf8a9f1efa06efdcb41b6194effa30b1c8ecfb0e0db62c6c6527`

This note separates the sender model recovered from the native binary from the current synchronous C runtime. A successful compile does not mean the native pump and retransmission arbitration have been reproduced.

## 1. Native function map

The ARM64 function/source map identifies these client functions:

| Function | Address range | Source |
|---|---:|---|
| `xq.Config.norm` | `0x6ece90–0x6ecfe0` | `xq/sender.go:30–66` |
| `xq.(*Sender).deliver` | `0x6ecfe0–0x6ed120` | `xq/sender.go:229–263` |
| `xq.(*Sender).OnAck` | `0x6ed120–0x6ed6e0` | `xq/sender.go:268–365` |
| `xq.(*Sender).tailProbe` | `0x6ed6e0–0x6ed810` | `xq/sender.go:397–411` |
| `xq.(*Sender).nextWithLimit` | `0x6ed810–0x6edfc0` | `xq/sender.go:436–513` |
| `main.(*xqTunnel).sendLocked` | `0x7170e0–0x7176d0` | `sc_xq_client.go:422–467` |
| `main.(*xqTunnel).pumpLocked` | `0x717780–0x717a60` | `sc_xq_client.go:474–511` |
| `main.(*xqTunnel).handleAnswer` | `0x717bf0–0x7180d0` | `sc_xq_client.go:538–...` |

These addresses are the addresses in the verified ARM64 ELF, not guessed source offsets.

## 2. Sender ACK, SACK, and delivery semantics

The sender's ACK path and the host-side model already establish the following native behavior:

- Cumulative ACK retires the acknowledged prefix of the outstanding send sequence window.
- A SACK-bearing report also checks the current cumulative-ACK edge as one implicit loss candidate.
- The implementation does **not** infer that every sequence between cumulative ACK and SACK base is lost; the receiver may page the SACK bitmap forward.
- The SACK bitmap is LSB-first. Set bits mark newly delivered slots, reduce in-flight accounting, and update the delivery watermark. Zero-bit holes within the outstanding range are appended to a sender-owned loss queue in discovery order.
- The delivery watermark is the lexicographically latest `(slot.lastSentAt, slot.sequence)` pair delivered by cumulative ACK or a newly set SACK bit. Loss candidates must be strictly older than that watermark before normal retransmission is considered.
- The loss queue is FIFO. Stale, retired, SACKed, or otherwise invalid items are discarded; candidates not yet eligible by age/size remain in their original queue order; at most one eligible candidate is chosen per scheduler invocation.
- A selected retransmission increments its 16-bit slot transmission counter, updates last-send time, and clears its loss-candidate flag. It must be reported missing again by a subsequent SACK before normal loss scheduling can choose it again.
- Tail probing is separate from ordinary loss retransmission. It has its own threshold `SRTT + max(SRTT/4, 2*RTTVAR)`, requires initialized RTT and enabled feature state, is gated by sender idle time and the newest outstanding slot's age/SACK state, and sets a pending-probe bit. Delivery clears that pending bit.

The C sender model in `src/xq_sender.c` implements these slot, ACK/SACK, FIFO loss, delivery-watermark, ordinary RTO, and tail-probe states. The integrated tunnel currently uses only a subset of this model.

## 3. Native pump and send path

The recovered client divides the transmit work into two layers:

1. `pumpLocked` computes its send allowance using the configured `SC_XQ_MAXOUT` threshold plus the adaptive upload-window allowance. It asks the XQ sender for work under that limit and passes the resulting DATA segments into the send path.
2. `sendLocked` serializes each selected XQ DATA/control packet, builds the native masked carrier, Base32 QNAME, and DNS request, then dispatches it over the configured resolver paths.

The adaptive allowance is updated in 256-reply batches and clamped to 0–1536; `SC_XQ_MAXOUT` defaults to 512. The two values are distinct from the sequence-window size `SC_XQ_WINDOW`, which defaults to 2048.

The important architectural point is that the native path can keep several sender slots outstanding and can choose FIFO SACK-loss candidates independently from new queued DATA. It is not a simple loop that sends one segment and synchronously waits for its ACK before taking the next stream chunk.

## 4. Current C runtime: compiled, but still serial

The integrated C runtime now compiles as a single diagnostic executable. `sd_xq_tunnel_write_bytes()` in `src/xq_tunnel.c` currently does the following:

- chooses one stream chunk;
- builds one XQ DATA packet;
- registers one new sender slot;
- calls the synchronous `sd_xq_exchange()` and waits for a valid DNS response;
- checks for cumulative ACK or SACK delivery of that same sequence;
- retries the same sequence on the DNS exchange timeout path;
- only then advances the input stream offset and builds the next DATA packet.

The integrated runtime calls `sd_xq_sender_on_ack()` so ACK/SACK flags and delivery accounting are updated. It uses the sender byte-window cap to size a stream chunk. However, the runtime's send path does not currently invoke `sd_xq_sender_next_retransmission()`, `sd_xq_sender_tail_probe_candidate()`, or `sd_xq_sender_note_tail_probe_sent()`. Its retry loop is a request/response timeout retry, not the native FIFO SACK-loss scheduler.

A source inspection of `src/xq_tunnel.c` therefore shows these remaining differences:
- no multi-segment in-flight pump comparable to native `pumpLocked`;
- no runtime arbitration between queued new DATA, FIFO loss candidates, and a tail probe;
- no runtime use of the modeled delivery watermark to release the next SACK-loss retransmission;
- resolver/DNS exchange is serialized around the synchronous caller rather than being serviced by a continuously running receive/timer pump.

This is an intentional first runtime scaffold, not evidence of full sender parity. Simply inserting a call to `next_retransmission()` into the current blocking write loop would still not recreate the native arbitration or concurrency model.

## 5. Validation status

- Noise NK and KK C↔Go interoperability plus smux keepalive regression: [Run #3 PASS](https://github.com/winpotatoaja/slowdnsC/actions/runs/51711138419).
- Integrated `engineb-xq-runtime` compile: [Run #4 PASS](https://github.com/winpotatoaja/slowdnsC/actions/runs/51712473295). The job compiled `engineb-xq-probe` together with `engineb_xq_session`, `xq_tunnel`, packet/receiver/sender/path/window/carrier/DNS modules, Noise, and smux.
- Neither run is a live Engine B server test. No successful DNS carrier → XQ → authenticated KK → smux → SSH banner exchange has been established.

## 6. Next engineering boundary

The next meaningful implementation unit is the runtime pump, not another isolated sender test:

- introduce a persistent transmit queue and allow multiple sequence slots to be outstanding within the native byte/sequence limits;
- run a single serialized XQ state machine that handles DNS replies, ACK/SACK updates, timeout/tick events, resolver readiness, and stream-writer wakeups;
- use the sender's FIFO loss queue and tail-probe state as separate scheduling classes;
- keep DNS transaction correlation and resolver-path failover independent of XQ sequence delivery;
- ensure reader and writer workers cannot deadlock by holding the same tunnel lock while blocking on DNS.

Until that pump exists and a live server completes the authenticated KK + smux exchange, the C runtime should remain diagnostic-only and outside production packaging.
