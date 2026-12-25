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
- Tail probing is separate from ordinary loss retransmission. It has its own threshold `SRTT + max(SRTT/4, 2*RTTVAR)`. `nextWithLimit` calls it internally after the FIFO loss queue has no eligible retransmission; there is no separate configuration/feature-enable bit. It requires initialized RTT, no pending probe, outstanding data, sender idle time and newest-slot age at the threshold, an unsacked final slot, and a payload within the caller's size cap. Emission updates the slot send timestamp/count and sets the pending bit; a newly delivered slot clears that bit.

The C sender model in `src/xq_sender.c` implements these slot, ACK/SACK, FIFO loss, delivery-watermark, ordinary RTO, and tail-probe states. The runtime write pump now connects the tail-probe candidate and pending/delivery lifecycle after the ordinary FIFO loss scheduler has no eligible retransmission.

## 3. Native pump and send path

The recovered client divides the transmit work into four stages:

1. `Write`/`queueLocked` enqueue application bytes into the sender's outgoing byte queue. The caller does not own a one-write-at-a-time DNS/ACK loop.
2. `tick` is the scheduling owner: after lifecycle and reply-watchdog checks, it waits through a select/notification path whose timer interval is `3*SRTT` clamped to 500 ms–3 s (1 s before RTT initialization), then drains sender work through the endpoint/pump path.
3. `pumpLocked` computes the send allowance using `SC_XQ_MAXOUT` plus the adaptive upload-window allowance. It asks the XQ sender for work under that limit and passes the resulting DATA segments into the send path.
4. `sendLocked` serializes each selected XQ DATA/control packet, builds the native masked carrier, Base32 QNAME, and DNS request, then dispatches it over the configured resolver paths.

The adaptive allowance is updated in 256-reply batches and clamped to 0–1536; `SC_XQ_MAXOUT` defaults to 512. The two values are distinct from the sequence-window size `SC_XQ_WINDOW`, which defaults to 2048.

The important architectural point is that the native path can keep several sender slots outstanding and can choose FIFO SACK-loss candidates independently from new queued DATA. It is not a simple loop that sends one segment and synchronously waits for its ACK before taking the next stream chunk.

## 4. Current C runtime: windowed multi-slot write pump

The experimental runtime now has a per-write event pump in `sd_xq_tunnel_write_bytes()`. It is no longer stop-and-wait:

- It allocates a bounded transmit-item table sized to the sender sequence window.
- It fills multiple DATA slots before waiting, subject to the native outbound byte allowance (`SC_XQ_MAXOUT` plus adaptive upload-window allowance), the negotiated maximum payload, and the sender sequence-window limit.
- Every outstanding DATA segment can have multiple live DNS transaction IDs and cached query datagrams. The receive pump demultiplexes replies by DNS ID and the path(s) on which each transaction was sent. The C runtime keeps up to four bounded correlation records per DATA sequence so an original request, ordinary retransmission, and tail probe can overlap without overwriting a delayed response mapping; query buffers are allocated only while a request is active.
- DNS requests can be outstanding simultaneously. The pump services resolver-path fallback timers, receives replies from all persistent sockets, updates path-health timestamps, and applies each valid XQ ACK/SACK/DATA response to the single sender/receiver state.
- A stream item is released when it is acknowledged cumulatively or selectively. SACK delivery reduces in-flight bytes; the sender sequence slot remains governed by the cumulative sequence window.
- The runtime invokes the sender FIFO loss-candidate scheduler and its delivery-watermark/RTO eligibility gate. DNS transaction expiry only releases the local DNS-ID correlation slot; it does not resend DATA. A valid DNS answer completes that transaction even if the returned XQ packet carries no new ACK progress. XQ retransmission remains a sender-level decision based on native ACK/SACK loss state, not a per-query timeout.
- The runtime's local DNS deadline is therefore only a bounded correlation lifetime for matching a response to a still-outstanding stream item. It is not a native retry timer, a slot transmission-count limit, or the outer 60-second tunnel close guard.
- When all DATA DNS transactions have completed but sender items still await further ACK/SACK progress, the pump emits an ACK/control query to solicit an updated peer state.
- The whole write-side pump runs while holding the existing XQ state lock. It does not create a new background thread or allow several workers to mutate the sender concurrently. Incoming DATA is placed in the existing receiver queue for the smux read callback.

This is a meaningful architectural change from the previous synchronous one-segment exchange, but the source comparison now exposes a larger parity gap: native `Write`/`queueLocked` enqueue bytes and the independent `timerLoop`/`tick` drives the pump; C still owns transmit-item state and input-buffer lifetime inside `sd_xq_tunnel_write_bytes()` and blocks that call while servicing DNS/ACK progress. The C 25 ms thread currently performs only lifecycle checks and closes resolver sockets under `io_lock` when those guards fire; it does not run the native `3*SRTT` sender scheduler. The smux read callback still uses short serialized control polls; per-path UDP reads and DNS reply handling remain in that poller rather than a dedicated receive worker. Tail-probe emission is connected to the write pump, with a C-side bound of four overlapping DNS correlation records per DATA sequence. The next architecture change must move queued stream bytes and transmit correlation state to tunnel lifetime, then give one background pump ownership of sender state while resolver receive results are safely demultiplexed. Exact native concurrency arbitration remains open.

## Resolver receive failure and retry behavior

The ARM64 `multiUDPConn.readLoop` is mapped to `0x714140` (`sc_multi_udp.go:90`). Its read path uses a 4096-byte buffer and maintains a per-path last-response timestamp:

- Every successful UDP read updates that path's last-response timestamp, before higher-level DNS/XQ parsing. The same path's send eligibility is determined separately by `WriteTo`: the last-response age must be at most 15 seconds.
- When a UDP read fails, the loop first checks `errors.Is(err, net.ErrClosed)`. That error ends the reader for that path.
- Other read errors clear the path's last-response timestamp and enter a cancellable timer backoff. The delay starts at 100 ms, doubles after each retryable read failure, and is capped at 2 seconds.
- A successful read resets the next error backoff to 100 ms and marks the path responsive again. Therefore expiry of the backoff alone does not reactivate a path; only a successful datagram refreshes the 15-second eligibility timestamp.
- The outer `xqTunnel.recvLoop` has its own 100 ms to 2 s error backoff around `multiUDPConn.ReadFrom`. In the C runtime, direct per-socket polling replaces that intermediate channel/read-loop layer; the per-path error/backoff behavior is applied directly to each UDP socket.

The disassembly also distinguishes this read retry from DATA retransmission. `sendLocked` sends a DNS datagram through the multi-UDP writer; XQ DATA retransmission is scheduled later by the sender's ACK/SACK loss queue and its RTO/watermark gates. The native path does not resend a DATA packet merely because a local per-query DNS deadline elapsed. Accordingly, the C pump lets a DNS transaction deadline expire only to release its local response-correlation slot. Pre-gate DNS responses with RCODE=NXDOMAIN are now counted before XQ decoding; the third such answer marks the diagnostic tunnel stopped.

C implementation in `src/xq_tunnel.c` now:
- tracks `read_backoff_ns`, `read_retry_at_ns`, and terminal closed-read state per UDP path;
- clears the last-response timestamp on retryable errors and temporarily excludes that socket from `select()`;
- uses 100 ms initial backoff, exponential doubling, and a 2 s maximum;
- resets backoff and refreshes path health after any successfully received datagram, even if DNS decoding later rejects it;
- treats `EBADF`/`ENOTSOCK` as local closed-descriptor equivalents to the native `net.ErrClosed` branch.

There is no additional fixed per-resolver cooldown interval in the inspected client path: the 15-second response-freshness window is the eligibility rule, while exponential backoff limits repeated read errors.

## 5. Validation status

- Noise NK and KK C↔Go interoperability plus smux keepalive regression: [Run #3 PASS](https://github.com/winpotatoaja/slowdnsC/actions/runs/51711138419).
- Previous integrated `engineb-xq-runtime` compile: [Run #4 PASS](https://github.com/winpotatoaja/slowdnsC/actions/runs/51712473295).
- Windowed multi-slot pump compile: [Run #5 PASS](https://github.com/winpotatoaja/slowdnsC/actions/runs/51714114965). This compiled the runtime after the stop-and-wait writer was replaced by the multi-slot pump.
- DNS transaction/sender timer-separation compile: [Run #6 PASS](https://github.com/winpotatoaja/slowdnsC/actions/runs/51716269623). This compiled the previous revision after removing request-timeout retries from sender-RTO behavior.
- Neither run is a live Engine B server test. No successful DNS carrier → XQ → authenticated KK → smux → SSH banner exchange has been established.
- The subsequent resolver read-backoff implementation and its final removal of per-query DATA retry have now been submitted to the integrated build workflow. The workflow was immediately restored to `workflow_dispatch` only; this newest build result is not yet verified.

## 6. Next engineering boundary

The next meaningful engineering boundary is native parity and end-to-end validation, not more isolated sender fixtures:

- verify the integrated build of the current resolver read-backoff revision;
- verify the new integrated build of the native tail-probe candidate/emission and overlapping DNS-correlation lifecycle;
- verify the combined integrated build after the current tail-probe/lifecycle changes;
- move from per-write local transmit state to a tunnel-lifetime outbound byte queue and transmit-item table, then connect the distinct `3*SRTT` scheduling path to the background pump; keep the 25 ms lifecycle timer separate;
- split resolver receive ownership from the writer without allowing multiple readers on the same UDP socket;
- compare multi-path failure and concurrent delivery behavior against the native runtime;
- complete one real Engine B exchange: AUTO/fixed-QTYPE DNS carrier → XQ DATA/ACK → authenticated Noise_KK → smux v2 → SSH identification banner.

Until the current resolver-backoff build passes and a live server completes the authenticated KK + smux exchange, the C runtime should remain diagnostic-only and outside production packaging.
