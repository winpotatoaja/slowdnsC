# Engine B XQ implementation status

## Phase 1: packet framing codec

The experimental C module is kept separate from the existing legacy DNSTT/KCP path:

- `include/xq_packet.h`
- `src/xq_packet.c`
- `tests/test_xq_packet.c`

It implements only the packet envelope recovered from Engine B's native XQ path:

```text
flags:u8
[counter:u16]                       when COUNTER is set
cumulative_ack:u16                  always present
[sack_len:u8, sack_base:u16,
 sack_bitmap:sack_len bytes]        when SACK is set
[data_sequence:u16, data bytes...]  when DATA is set
```

The known flag values are DATA (0x01), SACK (0x02), REJECT (0x04), STATE (0x08), and COUNTER (0x10). Bits 5-7 are rejected as reserved. The recovered initial client packet uses COUNTER|DATA (0x11), counter 1, cumulative ACK 0, and DATA sequence 0.

The SACK bytes are parsed and preserved, but their bitmap bit order and acknowledgement semantics are intentionally not interpreted yet. Likewise, this module does not infer counter replay-window rules, sequence wrap behavior, congestion/flow control, retransmission timers, path scheduling, or peer-state transitions.

## Validation

The host test covers:

- build/parse of the recovered initial XQ DATA layout;
- round-trip preservation of counter, cumulative ACK, SACK fields, DATA sequence, and payload;
- ACK/control-only layouts;
- truncated fields, reserved flags, trailing bytes, invalid field combinations, output bounds, and size overflow.

The module is not linked into `build/slowdns`, the OpenWrt package, or any production workflow. The existing legacy DNSTT/KCP implementation and its carrier bytes remain untouched.

These tests establish codec consistency against the recovered layout; they do not establish live Engine B interoperability or a complete XQ reliability implementation.

## Next phase

Before adding retransmission/session state, independently establish:

1. counter acceptance, duplicate suppression, and wrap rules;
2. cumulative ACK meaning and wrap comparisons;
3. SACK base/bitmap bit ordering and relation to cumulative ACK;
4. receive reordering and delivery rules;
5. retransmission schedule, retry budget, and path selection;
6. peer/state and REJECT transition semantics.

Only then should the codec feed a separate XQ session engine and then the DNS carrier adapter.


## Phase 2: static Engine B disassembly

The exact 1FTunnel 0.7.26 APK and ARM64 `libdnstt.so` were re-downloaded and SHA-256 verified in the static-analysis workflow. The stripped Go ELF still has a readable `.gopclntab`; function names and source line mappings were recovered with `debug/gosym`.

See [ENGINEB-XQ-STATIC-FINDINGS.md](ENGINEB-XQ-STATIC-FINDINGS.md) for verified packet, endpoint, and tunnel findings.

Confirmed from native `Parse` and `Packet.AppendTo`:

- flags byte, optional big-endian counter, mandatory big-endian cumulative ACK;
- optional SACK length/base/bitmap;
- optional DATA sequence followed by payload;
- reserved upper flag bits rejected.

Endpoint disassembly also confirms optional counter and SACK construction, queued DATA extraction, and DATA sequence advancement. Client disassembly confirms a queued stream writer, pump/send path, receive loop, reply handler, and periodic tick function.

Do not implement unverified SACK bitmap semantics, sequence/counter wrap, duplicate suppression, or retransmission timers by assumption. These remain the next reverse-engineering targets. The C codec still is not linked into the production slowdns executable or OpenWrt package.


## Phase 3: receive-side reliability model

The ARM64 receiver disassembly now establishes the receive window and SACK rules. The experimental C implementation is in:

- `include/xq_receiver.h`
- `src/xq_receiver.c`
- `tests/test_xq_receiver.c`

It mirrors signed 16-bit sequence comparisons, geometric ring growth, out-of-order buffering, duplicate/stale rejection, contiguous drain into a stream queue, and LSB-first SACK bitmap pages. The SACK cursor boundary was checked against the native comparison: a cursor equal to `highest_seen + 1` is outside the reusable range and causes the page to restart from `next_expected + 1`.

The sender disassembly also partially establishes ACK/SACK semantics: cumulative ACK advances the sender base while retiring earlier slots; SACK set bits mark selectively acknowledged outstanding slots, while zero-bit gaps can be marked for retransmission handling. Full timer, tail-probe, path scheduling, counter/replay, and complete slot-state policies remain unresolved.

The C receiver is still host-test-only and is not integrated into `build/slowdns` or OpenWrt. It must pass regression and sanitizer tests before further modules are added; these tests still do not prove live server interoperability.


## Phase 4: sender ACK/SACK bookkeeping

The sender-side host module is now present:

- `include/xq_sender.h`
- `src/xq_sender.c`
- `tests/test_xq_sender.c`
- `XQ-SENDER-IMPLEMENTATION.md`

It models a bounded sequence ring, sequential send-slot registration, cumulative ACK retirement up to the exclusive ACK boundary, stale/out-of-window ACK handling, selective ACK marks, loss-candidate marks for SACK zero-bit holes, and 16-bit wrap-safe sequence arithmetic.

The sender module intentionally does not implement retransmission timers, tail probes, pacing, retry limits, or DNS path scheduling. These are separate native behaviors still being reverse-engineered.

### CI validation

GitHub Actions Run #4 passed:

- normal complete C protocol regression suite: success;
- complete C suite with AddressSanitizer and UndefinedBehaviorSanitizer: success;
- explicit XQ packet codec, receiver reliability, and sender ACK/SACK test binaries: PASS in both runs.

Run: https://github.com/winpotatoaja/superlite_core/actions/runs/51539724876

The workflow was restored to `workflow_dispatch` only. All XQ code remains excluded from the production `build/slowdns` target and OpenWrt packaging.


## Phase 5: RTT estimator and adaptive timer interval

Further ARM64 disassembly of `Sender.OnAck`, `Sender.nextWithLimit`, `xqTunnel.tick`, and `xqTunnel.timerLoop` established the RTT calculations:

- first RTT sample: `SRTT = sample`, `RTTVAR = sample/2`;
- sample floor: 1 ms;
- subsequent sample update: `RTTVAR = (3*RTTVAR + abs(sample-SRTT))/4`, `SRTT = (7*SRTT + sample)/8`;
- normal SACK-loss retransmission: `clamp(SRTT + 4*RTTVAR, configured minimum, configured maximum)`, or configured default timeout before RTT initialization;
- tail probe: `SRTT + max(SRTT/4, 2*RTTVAR)`;
- tick interval: `3*SRTT`, clamped to 500 ms–3 s; before the first sample the base defaults to 1 s.

The sender module now exposes explicit RTT sample update, RTO calculation, and tick interval calculation. The caller must still enforce native sample eligibility (the ACK path filters to a one-segment, non-retransmitted sample). Saturating arithmetic is used for large values.

Tests cover initialization, EWMA updates, minimum sample, RTO, tick clamping/default, and arithmetic extremes. These are host tests only.

Still not implemented: per-slot sent-at tracking, retransmission attempt state, exact `nextWithLimit` selection and pacing, tail-probe packet lifecycle, retry limits, and DNS path/resolver scheduling. Do not treat the RTT estimator alone as a complete XQ sender.


## Phase 6: timestamped retransmission and tail-probe model

Additional ARM64 inspection of `xq.(*Sender).tailProbe` and `xq.(*Sender).nextWithLimit` shows that eligibility depends on each outstanding slot's send timestamp as well as its SACK/loss flags. Tail-probe eligibility also checks the feature flag, initialized RTT state, remaining outstanding data, sender idle time against the RTO threshold, and the newest slot's SACK/timestamp state.

The host-only C sender now tracks:
- first and most recent send timestamps and transmission count per slot;
- timestamped initial send and retransmission recording;
- per-slot RTO-age selection that excludes SACKed slots;
- RTT sample eligibility only for one-transmission slots;
- tail-probe eligibility and emitted-probe recording;
- a conservative caller/byte-window send cap.

Tests were added for exact RTO boundaries, payload caps, retransmitted-sample suppression, tail-probe idle/new-tail behavior, SACK exclusion, and send-window limits.

The exact native retry ceiling, full retransmission arbitration, and pacing policy are not yet established. The C scheduler is an experimental host-test model only; it is not linked into `build/slowdns` or OpenWrt packaging. No live Engine B interoperability is claimed.


## Phase 7: exact loss-candidate gating and tail-probe pending state

A second pass over `xq.(*Sender).nextWithLimit` clarified two state transitions that were too permissive in the prior C model:

- Timeout alone is not enough to select an arbitrary outstanding segment. The native scheduler consults both per-slot flags: SACKed slots are skipped, and the loss-candidate flag must be set before the normal loss retransmit path considers the slot. It then applies the RTO age check.
- After a loss candidate is emitted, the native path increments the slot transmission count, updates its send timestamp, and clears the loss-candidate flag. Another SACK report is required to mark it missing again.
- Tail probe is a distinct branch. It is gated by the feature flag, RTT initialization, outstanding sequence data, a sender-level idle timer, slot age/SACK state, and the caller's maximum packet size. The native path sets a pending-probe flag when it emits one. The delivery helper clears that pending flag when acknowledged data is delivered.

The host C model now requires the loss-candidate flag before timeout retransmission, clears that flag after retransmission, and tracks the pending tail-probe gate until cumulative or selective delivery. Regression tests cover these transitions.

This is still a host-test model of the recovered control flow. Exact retry ceilings, full congestion/pacing policy, resolver scheduling, and live Engine B interoperability remain unverified.


## Phase 8: native FIFO retransmission queue and slot counter width

The nextWithLimit disassembly shows that the sender does not simply scan the full send window in sequence order. SACK zero-bit holes are appended to a sender-owned queue in the order discovered. On each scheduler call it walks that queue in FIFO order, drops entries that are no longer in the outstanding range or have become SACKed/cleared, retains candidates that have not yet passed the RTO or caller-size checks, and selects at most one eligible candidate. The selected slot has its send timestamp updated, the 16-bit transmission counter incremented, and the loss flag cleared.

The experimental C sender now models this FIFO queue rather than rebuilding candidates by sequence scan. It preserves not-yet-ready entries, drops stale/SACKed entries, and removes the selected sequence when retransmission is recorded. Slot transmission count was narrowed to 16 bits to match the native load/add/store width. The observed scheduler path does not compare this counter to a fixed retry limit; a higher-layer termination policy remains possible and is not disproven.

Tests were added for queue ordering across separate SACK pages, skipping a not-yet-old FIFO head while retaining it, resuming that head after its own RTO, and 16-bit counter wrap. The sender module remains host-test-only and is not linked into the production binary or OpenWrt package.


## Phase 9: split retransmission and tail-probe timers

A more detailed comparison of the ARM64 `nextWithLimit` and `tailProbe` assembly shows that normal SACK-loss retransmission and tail probing use different timeout calculations:

- `nextWithLimit`: `SRTT + 4*RTTVAR`, clamped to sender-configured minimum/maximum timeout values; if RTT has not initialized, use a separate configured default timeout.
- `tailProbe`: `SRTT + max(SRTT/4, 2*RTTVAR)`. It requires initialized RTT, its feature flag, no pending probe, outstanding data, sender idle time and newest-slot age beyond the threshold, an unsacked final slot, and payload length within the caller's maximum.
- The native min/max/default timeout values have not yet been recovered from sender construction/configuration. The C module uses a provisional 1 s default and unconstrained bounds for host tests until those values are decoded; it exposes an override API. Do not treat this provisional value as native.

The C sender now exposes separate ordinary retransmission and tail-probe timeout functions, uses the configured ordinary default before RTT is available, and applies the caller's payload-size cap to tail probes. Unit tests exercise the formulas, config clamps/default, and tail-probe size gate.

The module is still host-test-only, not linked into `build/slowdns` or OpenWrt packaging. No live Engine B interoperability has been established.


## Phase 10: ACK delivery watermark for loss retransmission

The sender's `deliver` path maintains three related fields: a timestamp, a 16-bit sequence, and an initialized flag. On each delivered/ACKed slot, it updates this watermark to the lexicographically latest `(slot.lastSentAt, slot.sequence)` pair. The `nextWithLimit` loss-queue scan only considers candidates strictly older than this watermark. If no slot has yet been delivered, SACK loss candidates remain queued and are not retransmitted yet. This check is in addition to SACK/loss flags, FIFO order, RTO age, and caller byte limit.

The host C sender now tracks this delivery watermark, advances it on cumulative retirement and newly SACKed delivery, and requires a loss candidate to be older before selection. Tests cover the no-watermark gate, later anchor initialization, and preservation of a newer anchor when an older delayed SACK arrives.

This is a separate sender guard from the tail-probe-pending flag. The model remains experimental and host-test-only.


The watermark and tail-probe fields were resolved from the sender assembly layout: delivery timestamp at offset `0xe0`, delivery sequence at `0xe8`, watermark-initialized flag at `0xea`, and tail-probe-pending flag at `0x110`. The delivery helper is called for a newly cumulatively delivered unsacked slot or a newly SACK-delivered slot. A slot already marked SACKed is not delivered a second time when the cumulative ACK later advances over it; consequently that retirement must not clear a subsequently pending tail probe or update the watermark again. The C tests cover this distinction.


## Phase 7: endpoint-level host integration harness

A host-only endpoint harness now composes the packet codec, receiver, and sender:

- `tests/test_xq_endpoint.c`
- `build/test_xq_endpoint` (Makefile target)

The integration scenario encodes and parses DATA packets, simulates loss of an intermediate sequence, returns a receiver-generated cumulative ACK/SACK packet, schedules the sender's eligible retransmission, fills the receive gap, drains buffered data in stream order, rejects a duplicate, and retires the sender window. A second scenario exercises sequence wrap across 65535 to 0 through the packet/receiver/sender path.

The new binary is part of the complete `make test` suite, including the CI sanitizer pass. This is a deterministic in-memory transport simulation. It does not yet exercise UDP sockets, DNS QNAME/RDATA framing, Noise handshake, smux, Engine B server code, or live interoperability. The new target is host-test-only and is not linked into `build/slowdns` or OpenWrt.
