# Engine B XQ endpoint COUNTER, STATE, and REJECT semantics

**Binary:** 1FTunnel v0.7.26 build 152  
**APK SHA-256:** `518d5ff51d47542d7cb7f44f6ba9426aafcddcfb858ebb7954eec5c227214819`  
**ARM64 `libdnstt.so` SHA-256:** `d4159e146a04cf8a9f1efa06efdcb41b6194effa30b1c8ecfb0e0db62c6c6527`

This note records the client-side behavior recovered from the native Go disassembly. It does not establish undocumented server-side behavior.

## 1. Endpoint option enabled by the normal XQ tunnel

The native `main.newXqTunnel` function calls `xq.NewEndpoint` with its final boolean option set to true (disassembly call site at `0x71668c`, target `0x6eac40)). The `NewEndpoint` constructor stores this option at endpoint offset `0x10`.

That single option controls both:
- construction/parsing of the optional 16-bit COUNTER field; and
- whether the endpoint records the peer's STATE bit.

The regular 1FTunnel XQ path therefore enables both behaviors. This is not an optional setting inferred from a user profile.

## 2. COUNTER

The native `Endpoint.Build` function checks the option at endpoint offset `0x10`. When enabled, it:
1. sets packet flag COUNTER (`0x10`);
2. increments a 16-bit endpoint counter at offset `0x12`;
3. writes that value into the packet's big-endian two-byte COUNTER field.

The endpoint object is zero-initialized before use, so its first constructed packet carries counter 1. The counter advances on each packet construction and naturally wraps as a 16-bit value.

The native `xq.Parse` routine decodes the COUNTER field whenever flag `0x10` is present. However, `Endpoint.HandlePacket` does not inspect or compare the received counter. The enclosing `xqTunnel.handleAnswer` path also does not use it for response correlation; it correlates DNS requests separately by DNS transaction ID.

**Evidence boundary:** the inspected client therefore does not implement counter-based replay rejection, deduplication, or ACK ordering. This says nothing conclusive about how an Engine B server uses a counter received from a client. Server-side counter policy remains unknown.

The host C runtime already increments a 16-bit `packet_counter` before every outbound XQ control or DATA packet, sets COUNTER, and parses the optional incoming field. It intentionally does not use an incoming counter as a replay gate.

## 3. STATE

STATE is packet flag `0x08`. After a packet has passed parsing and the endpoint's ACK/DATA handling, `Endpoint.HandlePacket` checks the endpoint option at offset `0x10`. If enabled, it stores a boolean at endpoint offset `0x14` equal to whether the just-received packet carried STATE.

This is a per-packet update, not a sticky "ever seen" latch: a valid packet without STATE writes false; a valid packet with STATE writes true. REJECT or parse/handling errors return before this update.

The constructor option is enabled in `newXqTunnel`, so this tracking is active in the regular Android path. In the inspected `xq` package, offset `0x14` is written by `Endpoint.HandlePacket`; there is no accessor or subsequent read of that field in the recovered endpoint functions. The tunnel handler accounts for the presence of STATE in its own bookkeeping, but the inspected path does not use the stored boolean to change scheduling, ACK behavior, or tunnel liveness.

The C runtime now mirrors the last received STATE bit after a valid XQ packet has passed ACK and DATA processing. It exposes that bit through `sd_xq_tunnel_peer_state()` for diagnostics. This state is informational; it does not gate traffic.

## 4. REJECT

REJECT is packet flag `0x04`. Native `Endpoint.HandlePacket` checks it before ACK/SACK or DATA processing. When set, the endpoint increments its reject counter and immediately returns the native REJECT error. It does not process the packet's ACK, SACK, DATA, COUNTER, or STATE fields.

The enclosing `xqTunnel.handleAnswer` treats an endpoint handling error as terminal and closes the XQ tunnel. Therefore an XQ packet carrying REJECT is not a recoverable per-packet response.

The C runtime follows the same important control flow: it checks REJECT immediately after packet parsing, sets a terminal error/stopped state, and returns before processing ACK/SACK/DATA or updating peer STATE. The C model does not currently expose the native endpoint's internal reject-statistic counter.

## 5. Function-level evidence

Addresses below are ARM64 disassembly addresses in the verified static artifact:

| Native function | Function-map range | Key behavior |
|---|---|---|
| `main.newXqTunnel` | `0x7162b0–0x716870` | Calls `xq.NewEndpoint(..., true)` at `0x71668c`. |
| `xq.NewEndpoint` | `0x6eab40–0x6eada0` | Stores the boolean option at endpoint offset `0x10`. |
| `xq.(*Endpoint).Build` | `0x6eada0–0x6eb080` | Sets COUNTER and increments the u16 counter when the option is enabled. |
| `xq.(*Endpoint).Handle` | `0x6eb080–0x6eb250` | Parses the packet then dispatches to `HandlePacket`. |
| `xq.(*Endpoint).HandlePacket` | `0x6eb250–0x6eb3a0` | REJECT early return; ACK/DATA processing; then update peer STATE boolean. |
| `xq.Parse` | `0x6eba20–0x6ebf40` | Decodes the optional COUNTER field. |
| `main.(*xqTunnel).handleAnswer` | `0x717bf0–0x7180d0` | Calls endpoint handling; closes the tunnel on its error, including REJECT. |

## 6. Scope and implementation status

The new C peer-state field and accessor are in `src/xq_tunnel.c` and `include/xq_tunnel.h`. The existing C counter behavior already matches the client-side construction width and first value. Incoming COUNTER remains parsed and ignored, as in the inspected client. REJECT already stops the C transport before ACK/DATA processing.

These are source-level parity changes only. No build, regression run, sanitizer run, or live Engine B server validation was performed in this phase. The code remains host-side experimental and is not linked into `build/slowdns` or the OpenWrt package.
