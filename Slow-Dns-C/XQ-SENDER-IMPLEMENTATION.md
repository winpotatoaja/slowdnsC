# Engine B XQ sender ACK/SACK state model

The sender disassembly exposes the following state transitions:

- Cumulative ACK is checked against the sender's current `base` and `end` with signed 16-bit serial differences. An ACK beyond `end` is counted as out-of-window and ignored; a stale ACK does not advance the base. A forward ACK retires slots from the current base up to (but excluding) the ACK value.
- SACK reports whose `SackBase` is not strictly greater than the cumulative ACK boundary are skipped.
- Bitmap traversal is LSB-first. Each bit describes the absolute sequence `SackBase + byteIndex*8 + bitIndex`, limited to slots currently outstanding in the send window.
- A set bit marks the slot selectively acknowledged. A zero bit marks a gap/loss candidate only if that slot is outstanding and has not already been marked or selectively acknowledged.
- The native scheduler checks the per-slot SACK/loss flags when selecting data for retransmission. This module does not recreate its timer, retry, congestion, or tail-probe policy.

## Experimental C module

Files:
- `include/xq_sender.h`
- `src/xq_sender.c`
- `tests/test_xq_sender.c`

The host-only state model provides sequential send-slot registration, cumulative retirement, selective-ACK bookkeeping, loss-candidate lookup, wrap-safe sequence arithmetic, and bounded ring-window validation.

The implementation intentionally stops before scheduling retransmissions. In particular, it does not claim the native RTO, retry budget, pacing, or multi-path policy has been replicated. It is not linked into `build/slowdns` or the OpenWrt package.


## CI validation

The module is wired into the host-only `make test` suite and passed GitHub Actions Run #4:

- full C regression suite: success;
- full AddressSanitizer + UndefinedBehaviorSanitizer suite: success;
- `Engine B XQ sender ACK/SACK tests: PASS`.

This validates the C implementation against its unit tests and sanitizer instrumentation. It does not validate an exchange with the live Engine B server and does not validate retransmission timing.


## RTT estimator recovered from the native sender and client timer

The ARM64 ACK and client timer paths establish these calculations:

- RTT samples are floored to 1 ms.
- First sample: `SRTT = sample`, `RTTVAR = sample / 2`.
- Later samples: `RTTVAR = (3*old_RTTVAR + abs(sample-old_SRTT))/4`, then `SRTT = (7*old_SRTT + sample)/8`.
- Retransmission threshold: `RTO = SRTT + max(SRTT/4, 2*RTTVAR)`.
- Client tick interval: `clamp(3*SRTT, 500 ms, 3 s)`; before any valid sample the base SRTT defaults to 1 s, yielding the 3 s upper bound.

The ACK assembly only updates RTT on a restricted one-segment, non-retransmitted sample path. The C API therefore exposes `sd_xq_sender_rtt_sample` as an explicit feed operation: its caller remains responsible for applying the native sample-eligibility gate. This avoids accidentally training RTT with retransmitted or ambiguous samples.

The new helpers are:

- `sd_xq_sender_rtt_sample`
- `sd_xq_sender_rto_ns`
- `sd_xq_sender_tick_interval_ns`

Arithmetic is saturating to avoid unsigned overflow. Unit tests cover first-sample initialization, alpha/beta updates, 1 ms floor, RTO formula, tick clamps, default interval, and extreme values.

This still does not implement the native per-slot send scheduler, retry counter, retransmission bookkeeping, loss recovery pacing, tail-probe send policy, or resolver-path scheduler. The RTO and tick calculations are now represented, but full retransmission behavior is not yet claimed.
