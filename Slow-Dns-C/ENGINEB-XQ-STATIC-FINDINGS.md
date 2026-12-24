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

## Endpoint behavior visible in the binary

- `xq.(*Endpoint).Build` builds a packet with a mandatory cumulative ACK, optional counter, optional DATA, and optional SACK section. It reads outbound bytes from a queue and advances the endpoint's DATA sequence when it emits DATA.
- The build path sets DATA only when the outbound queue yields bytes. It can attach SACK information when the receiver-side structure reports pending SACK state.
- `xq.(*Endpoint).Handle` parses an incoming packet and delegates packet processing. The handler checks the REJECT flag and updates endpoint state/counters.
- `xq.AppendMasked` implements a SplitMix64-style word-mixing sequence and XORs the generated mask over full 8-byte words and the final partial word.
- `main.(*xqTunnel).Write` enqueues stream bytes and triggers the pump. `sendLocked` creates XQ packets and the DNS QNAME carrier; `recvLoop` and `handleAnswer` process replies; `tick` performs periodic transport work. The client uses concurrent receive/timer loops rather than a simple stop-and-wait request/response loop.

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
| `main.(*xqTunnel).queueLocked` | `0x716870` |
| `main.(*xqTunnel).sendLocked` | `0x7170e0` |
| `main.(*xqTunnel).pumpLocked` | `0x717780` |
| `main.(*xqTunnel).recvLoop` | `0x717a60` |
| `main.(*xqTunnel).handleAnswer` | `0x717bf0` |
| `main.(*xqTunnel).tick` | `0x7180d0` |
| `main.(*xqTunnel).Write` | `0x718bb0` |

## Still unresolved

The static inspection completed here does **not** yet establish:

1. SACK bitmap bit order, window origin, or exact acknowledgement semantics.
2. Whether cumulative ACK is next-expected sequence or last-contiguous sequence in every state.
3. Counter duplicate/replay acceptance and wraparound rules.
4. Receive reordering limits and DATA delivery conditions.
5. Exact retransmission timers, retry budgets, congestion/window adaptation, and path failover policy.
6. All state transitions for STATE and REJECT packets.

These must be recovered from the receiver/sender logic before writing a compatible XQ reliability state machine. Do not treat a generic sliding-window implementation as Engine B-compatible until these rules are confirmed.

## Safety of current implementation

The C packet codec remains isolated from `build/slowdns` and OpenWrt packaging. The legacy DNSTT/KCP implementation is unchanged. No APK modification, signing change, or runtime key extraction was performed.
