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
