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
- The native constructor/config values for the min, max, and default fields are not yet recovered. The fields are read at sender offsets `0x20` (min), `0x28` (max), and `0x30` (default); the C model exposes an override rather than guessing those values.

Tail probe, in `tailProbe`:
- Uses a different threshold: `SRTT + max(SRTT/4, 2*RTTVAR)`.
- Requires RTT initialization, the tail-probe feature enabled, no probe already pending, outstanding data, sender idle time and final-slot age both beyond the threshold, an unsacked final slot, and payload length within the caller's max size.
- Emitting a probe sets a sender-level pending flag. Cumulative or selective acknowledged delivery clears it.

Client tick interval remains `clamp(3*SRTT, 500 ms, 3 s)`, with a 1 s base SRTT before the first sample.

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

The initial 1 s default in `sd_xq_sender_init` is only a provisional host-test fallback, not a recovered Engine B default. Callers can override the min/max/default values with `sd_xq_sender_set_retransmission_rto_bounds`.

The delivery watermark uses sender offsets `0xe0` (timestamp), `0xe8` (sequence), and `0xea` (initialized flag); the separate tail-probe-pending flag is at `0x110`. The observed `nextWithLimit` branch increments a 16-bit transmission count but does not compare it to a fixed retry ceiling. This does not rule out a higher-level session timeout or termination policy. Full resolver pacing, concurrency, congestion policy, and exact configuration defaults remain unresolved.

## Validation boundary

Tests cover cumulative/SACK state, wrap-safe sequence handling, FIFO queue order and retention, no retransmission before the delivery watermark exists, lexicographic watermark advancement, ordinary retransmission RTO formula and config clamps, pre-RTT default timeout, separate tail-probe threshold, tail-probe pending/ACK reset, caller size limits for loss and tail probe, retransmission counter wrap, and RTT sampling suppression after retransmission.

This sender model remains host-test-only. It is not linked into `build/slowdns` or OpenWrt packaging. No live Engine B/server exchange has yet validated interoperability.


The timeout-boundary regression test uses nanosecond units consistently: 100 ms minimum, 500 ms maximum, and 600 ms pre-RTT default. This is a test-fixture correction; no sender timeout formula changed in this patch.
