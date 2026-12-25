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
3. `pumpLocked` reads the first word of the map at tunnel offset `0xf0`. `handleAnswer` uses that same map with the DNS transaction ID as its key, so the first word is the number of pending DNS request correlations, not an application-read byteQueue length. The first pass calls `sendLocked(true)` while `len(pendingDNS) < SC_XQ_MAXOUT + adaptiveWindow`.
4. The pump reads a separate pending-work counter at tunnel offset `0x100`. When `len(pendingDNS) < SC_XQ_MAXOUT + adaptiveWindow`, it first attempts one baseline `sendLocked(true)` even when the work counter is zero. After each successful first-pass send, it consumes one pending-work credit only when a credit remains; therefore `N` credits permit up to `N + 1` successful first-pass sends.
5. If credits remain and `len(pendingDNS) < SC_XQ_MAXOUT`, `pumpLocked` runs a second pass through `sendLocked(false)`. This pass has no free baseline send: every successful send consumes one remaining credit. `Endpoint.Build(false)` may append SACK while still carrying DATA. If no more eligible send can be made, the pump clears the counter and signals its waiters.
6. `Endpoint.Build(true)` skips `Receiver.AppendSack`; the false branch may append a SACK page. Thus the two DNS-map thresholds bound unanswered DNS transactions, while the separate pending-work counter limits how many successful sends the current pump invocation is asked to perform.
7. `sendLocked` serializes each selected XQ DATA/control packet, builds the native masked carrier, Base32 QNAME, and DNS request, then dispatches it over the configured resolver paths.

The adaptive allowance is updated in 256-reply batches and clamped to 0–1536; `SC_XQ_MAXOUT` defaults to 512. Together they form the maximum concurrent pending-DNS map count for the first pass. They are not a cap on `sender.in_flight_bytes` and are distinct from the sequence-slot window `SC_XQ_WINDOW`, which defaults to 2048.

### Pending-work counter: producer set and consumption resolved

The exact 1FTunnel v0.7.26 ARM64 `tick` and `pumpLocked` paths now identify every observed producer and both send passes. The 64-bit field at tunnel offset `0x100` is a count of **send-work credits**, not bytes or pending DNS transactions.

The complete producer set in `tick` is:

- One credit when a successfully handled XQ packet carries DATA (`flags & 0x01`). This is one credit regardless of payload length. A separate `len(DATA) >= 40` branch updates auxiliary tunnel fields at `0x108`/`0x118`; it does not change the credit count.
- One credit independently when the successfully handled XQ packet carries STATE (`flags & 0x08`). A DATA+STATE response therefore produces two credits.
- One credit for each expired DNS transaction correlation removed from the pending-DNS map. The same path increments the timeout statistic at tunnel offset `0x1a0`.

No producer is present in the inspected `Write`/`queueLocked` path: stream writes enqueue bytes and call `pumpLocked` directly; they do not increment `0x100`.

Consumption in `pumpLocked` is:

- First pass: one baseline `sendLocked(true)` attempt is made when the pending-DNS count is below `MAXOUT + adaptiveWindow`, even with zero work credits. Each subsequent successful send in that pass consumes one credit. Thus `N` credits allow at most `N + 1` successful first-pass sends.
- Second pass: if credits remain and pending-DNS count is below `MAXOUT`, call `sendLocked(false)`. There is no free send in this pass; every successful send consumes one remaining credit.
- If no eligible send can be made, the counter is reset to zero and waiters are signaled.

The producer set is complete for the inspected client code. This counter must not be substituted with outbound queued bytes, sender in-flight bytes, or the pending-DNS map count.

### C runtime parity

`src/xq_tunnel.c` now tracks this counter separately. It adds one credit for each accepted DATA/STATE flag and each expired DNS request, snapshots credits at pump entry, caps the first pass at one baseline send plus its available credits, and limits the SACK-capable second pass to the remaining credits while checking `MAXOUT` for every send. A control query also has to fit within the remaining send allowance.

Because C currently has one serialized DNS socket reader rather than the native independent receive loops, credits produced by replies polled inside a send pass are carried to the next C pump iteration instead of mutating the current iteration's snapshot. This preserves event accounting without allowing a reply processed midway through a pass to silently expand that pass's budget. The local fixed per-DATA-slot correlation cap has been removed: request entries now live in one C global table sized to `MAXOUT + 1536`, keyed by DNS ID and tagged with their XQ sequence. Exact worker/channel concurrency remains a parity gap; no live Engine B exchange is claimed.

The important architectural point is that the native path can keep several sender slots outstanding and can choose FIFO SACK-loss candidates independently from new queued DATA. It is not a simple loop that sends one segment and synchronously waits for its ACK before taking the next stream chunk.

## 4. Current C runtime: tunnel-lifetime queue and single-owner pump

The experimental C runtime now uses a tunnel-lifetime outbound queue and sender pump rather than a per-write DNS/ACK loop:

- `sd_xq_tunnel_write_bytes()` copies the caller's input into a linked FIFO owned by the tunnel, signals the pump, and returns after enqueue. The worker never retains the caller's input pointer.
- A transmit-item table is allocated once for the sender sequence window. Each active DATA sequence owns a payload copy that remains available for ordinary retransmissions and tail probes after the originating write callback has returned.
- The queue and transmit table persist across stream writes. The sender sequence-slot window and negotiated max payload bound new DATA. Separately, new sends, scheduled loss retransmissions, and tail probes are gated by the number of active DNS request correlations being below `MAXOUT + adaptiveWindow`; `MAXOUT` is not reused as an in-flight byte cap.
- The native boolean is a SACK-mode selector, not a DATA-versus-control selector: `Endpoint.Build(true)` may return DATA without SACK, while `Endpoint.Build(false)` may return the same DATA together with a SACK page, or a SACK-only/control packet when no DATA is available. The C DATA sender accepts an explicit `include_sack` mode; its lower-watermark pass can emit DATA+SACK, and the control-packet path can emit SACK-only. The C pump now limits its first pass and lower-watermark pass using the recovered baseline-plus-credit accounting; exact receive-worker concurrency remains a separate gap.
- The C pump polls already-ready UDP replies with a zero-time select between DATA sends so completed request IDs release concurrency slots before the next request is admitted.
- DNS correlations live in one tunnel-wide table keyed by DNS ID, with each entry retaining its XQ sequence, query bytes, sent-path mask, and fallback/deadline state. Initial DATA, retransmission, and tail-probe sends can therefore have independent outstanding DNS IDs without a fixed per-sequence cap.
- A DATA payload/tx item may be retired on cumulative or selective delivery while its unanswered DNS correlations remain in the global table. A late answer is still demultiplexed by DNS ID and processed against its stored sequence; only that answer or its own expiry releases the correlation.
- One tunnel-lifetime pump owns sender/receiver state and is the only reader of the persistent UDP resolver sockets. It services resolver fallback, decodes replies, applies ACK/SACK/DATA, schedules FIFO loss retransmissions, and runs tail-probe eligibility.
- The smux receive callback waits on the tunnel receive condition variable. It does not start a second DNS reader or compete with the pump for packets from the same UDP socket.
- Sender scheduling uses the tunnel DNS RTT EWMA, not the sender's per-slot RTT estimator: the next sender-pump deadline is `3*SRTT`, clamped to 500 ms–3 s, using a 1 s base before the first DNS RTT sample. New stream writes and actual ACK/SACK/loss-state progress wake the pump early; repeated valid replies with no sender-state change do not force immediate control-query loops.
- Resolver sockets remain bounded-polled by the pump so DNS replies, path read-error backoff, and resolver fallback deadlines continue to be serviced while the sender scheduler is waiting.
- A selectively ACKed item can leave the local DATA payload table while its sender sequence slot remains outstanding until cumulative ACK advances. The pump therefore keeps polling and sends a control query on the next sender tick if no DNS transaction remains but `sender.outstanding_count` is still nonzero. It only sleeps on the writer condition when the sender window is truly empty.
- A separate 25 ms lifecycle thread enforces the initial 125-second unsupported gate and strict 60-second oldest-outstanding-slot guard. Before the gate opens, DNS RCODE=NXDOMAIN is counted before XQ decoding; the third such answer stops the tunnel.
- Shutdown serializes socket closure under the I/O lock, broadcasts both worker conditions, joins the pump and lifecycle threads, then releases persistent transmit/request buffers and queued bytes.

The C runtime now has persistent queue ownership and one safe owner for resolver socket reads. It is still not an exact copy of the Go goroutine topology: Go has independent receive loops and a select/notification-driven timer/pump path, while C combines resolver reads and sender-state mutation in one pump worker. The native `MAXOUT + adaptiveWindow` and lower `MAXOUT` thresholds are counts in the pending-DNS transaction map, not output queue bytes. C gates new requests using active DNS correlation count; ordinary DATA packets omit SACK, while the control-packet path may append SACK below `MAXOUT`. The pending-work producer set and two-pass credit budget are implemented in C, but credits produced by the serialized receive poll are carried to the next pump iteration. The global correlation table is sized to the maximum native pending-DNS watermark (`MAXOUT + 1536`) rather than imposing a per-sequence cap. No arbitrary outbound-write queue memory cap has been added, and no live Engine B exchange is claimed.

## Resolver receive failure and retry behavior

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
- Integrated build Run #10: [Noise NK/KK, smux v2, and Engine B XQ build](https://github.com/winpotatoaja/slowdnsC/actions/runs/51724925989) — **PASS**. The NK/KK oracle round trips, smux keepalive regression, and diagnostic Engine B XQ runtime compilation all passed. This is compile/oracle evidence only, not a live server test.
- The receiver-output backpressure correction in the current source is newer than Run #10 and still needs its own integrated build. The test workflow has been restored to `workflow_dispatch` only.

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
