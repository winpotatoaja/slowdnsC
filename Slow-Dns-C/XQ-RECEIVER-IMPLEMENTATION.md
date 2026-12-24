# Engine B XQ receiver findings and implementation

## Receiver behavior recovered from the ARM64 native binary

The XQ receiver uses 16-bit serial arithmetic. For an incoming DATA sequence it computes a signed 16-bit delta from the next expected sequence:

- negative delta: old/duplicate segment is dropped;
- zero delta: append its bytes to the stream queue, advance next-expected, and drain newly contiguous buffered segments;
- positive delta: grow the receive ring if needed, reject an occupied/aliased slot as duplicate/out-of-window, and buffer the segment for later delivery.

The ring is indexed by sequence masked with a power-of-two mask. The receive ring grows geometrically. Out-of-order chunks also set a sequence-indexed bit in the SACK bitmap; draining a chunk clears that bit and advances the 16-bit next-expected value.

The receiver tracks the highest out-of-order sequence and a SACK paging cursor. When a SACK response is built, the bitmap is LSB-first: bit zero describes the packet sequence equal to SackBase, bit one describes SackBase+1, and so on. The bitmap can be split into pages because the native wire length field is one byte (maximum 255 bytes). The cursor moves forward by eight sequence numbers per emitted bitmap byte and resets toward next-expected when the old cursor is no longer inside the outstanding receive range.

The sender disassembly independently confirms that SACK bits are interpreted LSB-first and refer to absolute sequence numbers SackBase + byteIndex*8 + bitIndex. It marks selectively acknowledged send slots without confusing those bits with the cumulative ACK boundary.

## Experimental C receive module

- include/xq_receiver.h
- src/xq_receiver.c
- tests/test_xq_receiver.c

The implementation mirrors the recovered receive-side rules and provides a contiguous byte stream read interface. It is host-test-only and not linked to build/slowdns or OpenWrt.

Coverage includes out-of-order buffering and drain, old/duplicate rejection, SACK bit order/base, SACK paging, 16-bit sequence wrap, dynamic receive-window growth, and receive-buffer limits.

## Validation boundary

This receiver module is based on static ARM64 disassembly and unit tests. It is not yet connected to a live Engine B UDP/DNS exchange. Sender-side ACK/SACK retirement, counter rules, retransmission timing, and DNS path scheduling remain under analysis. Do not claim full XQ interoperability on the basis of these host tests.
