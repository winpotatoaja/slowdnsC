# Engine B XQ sender reliability model

This document separates behavior recovered from the Engine B ARM64 binary from the conservative host-test C model. The model is not yet a production integration or a live interoperability result.

## ACK and SACK state

- Cumulative ACK uses signed 16-bit serial comparisons against the outstanding `[base, end]` sequence span. An ACK beyond `end` is out-of-window; a stale ACK does not advance `base`; a forward ACK retires slots in `[base, ACK)`.
- A non-empty SACK-bearing ACK first treats the exact `cumulative_ack` slot as an implicit loss candidate when that slot is still outstanding and neither SACKed nor already queued. This is the one missing sequence at the cumulative-ACK edge; the sender does **not** mark the whole interval up to `SackBase` as lost.
- The bitmap page is processed only when `SackBase` is strictly beyond the cumulative ACK boundary. Bitmap order is LSB-first. A set bit marks an outstanding slot SACKed. A zero bit marks a loss candidate only when the slot is outstanding and not already SACKed or marked.
- Newly detected loss sequences are appended to the sender's FIFO loss queue. The scheduler removes stale/retired/SACKed/cleared entries and preserves not-yet-eligible entries in queue order. It selects the first candidate that passes its size and age checks and is strictly older than the delivery watermark.
- When a loss candidate is actually retransmitted, the sender updates its last-send timestamp, increments its 16-bit transmission counter, and clears the loss flag. A later SACK report can re-arm it.

## RTT estimator and two distinct timeout formulas

RTT sampling:
- Samples are floored to 1 ms.
- First sample: `SRTT = sample`, `RTTVAR = sample / 2`.
- Later samples: `RTTVAR = (3*old_RTTVAR + abs(sample-old_SRTT))/4`, then `SRTT = (7*old_SRTT + sample)/8`.
- Samples are accepted only for a single-transmission slot; retransmitted slots are excluded.

Normal SACK-loss retransmission, in `nextWithLimit`:
- If RTT is initialized, threshold is `SRTT + 4*RTTVAR`, clamped between the sender's configured minimum and maximum timeout values.
- Before RTT initialization, it uses the sender's configured default timeout.
- The slot must also be the first eligible candidate reached in the FIFO loss queue, not SACKed, marked as loss, strictly older than the delivery watermark, old enough, and within the caller's byte cap.
- The native `xq.Config.norm` defaults are recovered from the ARM64 constructor path: minimum RTO 300 ms (`0x11e1a300` ns), maximum RTO 3 s (`0xb2d05e00` ns), and pre-RTT default RTO 1 s (`0x3b9aca00` ns). The normalized values are copied into the sender fields read at offsets `0x20` (minimum), `0x28` (maximum), and `0x30` (pre-RTT default). With RTT initialized, `SRTT + 4*RTTVAR` is clamped to [300 ms, 3 s]; before the first RTT sample the 1 s default is used directly.

Tail probe, in `tailProbe`:
- Uses a different threshold: `SRTT + max(SRTT/4, 2*RTTVAR)`.
- Requires RTT initialization, the tail-probe feature enabled, no probe already pending, outstanding data, sender idle time and final-slot age both beyond the threshold, an unsacked final slot, and payload length within the caller's max size.
- Emitting a probe sets a sender-level pending flag. Cumulative or selective acknowledged delivery clears it.

Client tick interval remains `clamp(3*SRTT, 500 ms, 3 s)`, with a 1 s base SRTT before the first sample.

## Tunnel-level deadlines are not the sender RTO

The outer `xqTunnel` lifecycle has a separate hard age check:

- On each `tick`, when `Sender.base != Sender.end`, the client reads the last-send timestamp of the oldest outstanding slot.
- If that slot's age is strictly greater than 60 seconds, `tick` calls tunnel `Close`.
- This does not replace the per-slot RTO. The sender still computes normal loss retransmission using `SRTT + 4*RTTVAR` clamped to 300 ms–3 s, or 1 s before RTT initialization. The 60-second test is a higher-level close guard for an outstanding transfer.
- The 16-bit per-slot transmission counter is incremented on retransmission but no fixed retry-attempt comparison was found in `nextWithLimit`. Consequently, the verified behavior is a time-based outer close guard, not a proven attempt-count limit.
- `timerLoop` polls `tick` every 25 ms. Separately, tick's computed pacing interval is `clamp(3*SRTT, 500 ms, 3 s)`; do not confuse either scheduling value with the normal loss RTO.
- Unsupported detection is another distinct startup path: before gate flag `+0x148` is set, three DNS NXDOMAIN responses or the 125-second gate deadline set `isUnsupported` and close the tunnel. This is not the connected-session 60-second outstanding-slot guard.

The tunnel lifecycle behavior is statically recovered from `xqTunnel.tick`, `timerLoop`, and `handleAnswer`; the host C sender model does not yet model the enclosing tunnel supervisor.

## Host-test C model

Files:
- `include/xq_sender.h`
- `src/xq_sender.c`
- `tests/test_xq_sender.c`

The experimental model includes:
- per-slot first-send and last-send timestamps and a 16-bit transmission count;
- FIFO SACK-loss queue with stale/SACKed filtering, preservation of not-yet-eligible entries, delivery-watermark ordering, and removal after retransmission recording;
- separate ordinary retransmission RTO and tail-probe timeout APIs;
- configurable min/max/default ordinary retransmission timeouts;
- RTT sample eligibility tied to a single-transmission slot;
- delivery watermark (lexicographically latest ACK-delivered `lastSentAt, sequence` pair), tail-probe pending lifecycle, and caller payload-size check;
- conservative caller/window byte cap helper.

`sd_xq_sender_init` now uses the recovered native defaults: min 300 ms, max 3 s, and pre-RTT fallback 1 s. Callers can still override the three fields with `sd_xq_sender_set_retransmission_rto_bounds` for controlled tests.

The delivery watermark uses sender offsets `0xe0` (timestamp), `0xe8` (sequence), and `0xea` (initialized flag); the separate tail-probe-pending flag is at `0x110`. The observed `nextWithLimit` branch increments a 16-bit transmission count but does not compare it to a fixed attempt ceiling. The enclosing tunnel has a separate 60-second close guard measured from the last send time of the oldest outstanding slot; it does not cap the counter by attempt number. Concurrent ACK/timer behavior and complete congestion policy remain unresolved.

## Validation boundary

Tests cover cumulative/SACK state, wrap-safe sequence handling, FIFO queue order and retention, no retransmission before the delivery watermark exists, lexicographic watermark advancement, ordinary retransmission RTO formula and config clamps, pre-RTT default timeout, separate tail-probe threshold, tail-probe pending/ACK reset, caller size limits for loss and tail probe, retransmission counter wrap, and RTT sampling suppression after retransmission.

This sender model remains host-test-only. It is not linked into `build/slowdns` or OpenWrt packaging. No live Engine B/server exchange has yet validated interoperability.


The timeout-boundary regression test intentionally overrides the configuration with 100 ms minimum, 500 ms maximum, and 600 ms pre-RTT default. These are synthetic test inputs in nanoseconds, not the native defaults (300 ms, 3 s, and 1 s); the test exercises configurable bounds independently of the recovered production values.
