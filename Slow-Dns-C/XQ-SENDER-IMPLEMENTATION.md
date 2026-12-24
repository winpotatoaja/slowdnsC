# Engine B XQ sender reliability model

This document records both recovered ARM64 behavior and the deliberately conservative host-test model. The C model is not asserted to be a bit-for-bit reconstruction of every native scheduling decision.

## ACK and SACK state

The sender disassembly exposes these transitions:

- Cumulative ACK uses signed 16-bit serial comparisons against the outstanding `[base, end]` sequence span. An ACK beyond `end` is counted as out-of-window; a stale ACK does not move `base`; forward ACK retires slots in `[base, ACK)`.
- SACK pages whose `SackBase` is not strictly beyond cumulative ACK are skipped.
- Bitmap order is LSB-first. A set bit marks an outstanding slot selectively acknowledged. A zero bit marks a gap/loss candidate only if the slot is outstanding and not already SACKed or marked.
- The scheduler considers the per-slot flags and send timestamps. A slot must first be marked as a loss candidate by a SACK hole; it is then eligible only when its last-send age reaches the RTO threshold. A timed-out but unmarked slot is not selected by this retransmission path.

## RTT, RTO, and client tick

The ARM64 ACK and timer paths establish:

- RTT samples are floored to 1 ms.
- First sample: `SRTT = sample`, `RTTVAR = sample / 2`.
- Later samples: `RTTVAR = (3*old_RTTVAR + abs(sample-old_SRTT))/4`, then `SRTT = (7*old_SRTT + sample)/8`.
- Time threshold: `RTO = SRTT + max(SRTT/4, 2*RTTVAR)`.
- Client tick interval: `clamp(3*SRTT, 500 ms, 3 s)`; before a sample the base SRTT defaults to 1 s, so the interval is 3 s.

RTT sampling is restricted to a single-transmission, non-retransmitted slot. The C helper `sd_xq_sender_rtt_sample_for_ack` enforces the transmission-count gate and computes the sample from the first-send timestamp.

## Timestamped sender model

Files:
- `include/xq_sender.h`
- `src/xq_sender.c`
- `tests/test_xq_sender.c`

Each host-test slot tracks first-send time, most recent send time, and a 16-bit transmission count. The sender also keeps a FIFO queue of sequence numbers marked missing by SACK. The model provides:

- timestamped initial send and retransmission recording, with retransmission candidates rearmed by SACK rather than timeouts alone;
- FIFO loss-queue behavior: append on first SACK hole, retain not-yet-eligible entries in order, drop stale/SACKed entries, and remove a candidate when its retransmission is recorded;
- an RTO-age scan that requires the native SACK loss-candidate flag, skips SACKed slots, and returns the earliest outstanding sequence whose most recent send is at least one RTO old, subject to a caller payload cap; retransmitting the slot clears its loss-candidate flag;
- RTT sample eligibility tied to a one-transmission slot;
- a conservative byte limit equal to the minimum of queued bytes, caller cap, and remaining in-flight byte budget.

The age scan and byte limit are isolated helpers to make the state machine testable. The observed `nextWithLimit` path contains no fixed retry-count comparison before selecting a queued loss slot; it increments a 16-bit per-slot transmission counter. The counter wraps at 16 bits in the C model. This does not prove that no higher layer or session timeout can terminate retries. The exact native arbitration order beyond this path, congestion policy, and resolver pacing are not claimed to have been fully recovered.

## Tail probe model

The native `Sender.tailProbe` path checks that tail probing is enabled, RTT state exists, outstanding data remains, the sender has been idle for at least the RTO threshold, and the newest outstanding slot is not SACKed and is old enough. The C model exposes:

- `sd_xq_sender_tail_probe_candidate` for eligibility;
- `sd_xq_sender_note_tail_probe_sent` to record an emitted probe, update the slot timestamp, and set the pending-probe gate.

The recovered sender path sets a sender-level pending flag when `nextWithLimit` emits a tail probe. The delivery helper clears that flag when an acknowledged slot is delivered, either cumulatively or selectively. The C model mirrors this gate, rather than allowing repeated probes on every RTO tick without an intervening ACKed delivery.

## Validation boundary

Host tests cover ACK/SACK state, sequence wrap, RTT EWMA/RTO, timestamp deadlines, SACK loss-candidate gating, FIFO queue ordering and retention, candidate clearing after retransmission, 16-bit counter wrap, RTT gating after retransmission, one-pending-tail-probe behavior, tail-probe clearing on cumulative/SACK delivery, and byte-window caps. Full regression and sanitizer workflow is the validation target for these changes.

This module remains host-test-only. It is not linked into `build/slowdns` or OpenWrt packaging, and no live Engine B/server exchange has yet validated interoperability.

## Still unresolved

- Exact maximum retry budget and whether it is per slot, per path, or session-wide.
- Precise native retransmission-vs-new-data priority and all `nextWithLimit` branches.
- Full pacing/congestion behavior and interaction with SACK loss flags.
- DNS resolver/path scheduling, concurrent reply handling, upload-window policy, and failover.
- Counter replay/wrap rules and STATE/REJECT transitions.


The current host test matrix includes deterministic boundary tests for per-slot RTO age, retransmission timestamps, RTT sample suppression after retransmission, tail-probe idle eligibility, SACK exclusion, and the caller/window byte cap. The full regression and sanitizer run is triggered separately for this feature branch.
