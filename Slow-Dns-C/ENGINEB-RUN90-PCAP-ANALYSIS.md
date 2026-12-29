# Engine B Run #90 — live PCAP and XQ wire analysis

Date: 2026-12-29  
Source: [GitHub Actions Run #90](https://github.com/winpotatoaja/slowdnsC/actions/runs/52496250394)  
Artifact: [engineb-android-qemu-diagnostics](https://github.com/winpotatoaja/slowdnsC/actions/runs/52496250394/artifacts/18134583046)  
Raw PCAP: `engineb-android-qemu-dns.pcap` (548,679 bytes)

This note records structural findings only. It deliberately does not include profile credentials, the server public key, client identity bytes, or encrypted Noise payloads.

## Successful official-client session

The app internal log for the imported active profile records this sequence:

1. `VPN siap`
2. `SlowDNS memilih 1F`
3. `Transport SlowDNS tersambung`
4. `Mengautentikasi`
5. `SSH fingerprint trusted`
6. `Server SSH siap`
7. `SSH tersambung`
8. `Forwarding SSH siap`
9. `UDPGW siap`
10. `Engine aktif`
11. `Rute VPN siap`
12. `Connection is ready` / `Tersambung`

This is a real successful Engine B + SSH + VPN session, not merely an Android UI connection indicator.

## DNS carrier

The PCAP contains 2,623 UDP DNS packets and decoded without malformed DNS packets. tcpdump reported zero kernel capture drops.

The tunnel traffic contains 1,216 client queries with all of these properties:

- QTYPE 64 (SVCB), QCLASS IN.
- Destination resolver `8.8.8.8:53`.
- One EDNS OPT record advertising UDP payload size 4096.
- QNAME marker label `0` directly before `ns-id.vipreem.my.id`.
- One or more Base32 payload labels preceding the marker; every label respects the 63-octet DNS limit.
- Base32 decoded bytes have an 8-byte constant client-ID prefix followed by a seed byte equal to the low octet of the DNS transaction ID.
- Reversing the SplitMix64 mask using that seed produces a structurally valid XQ packet for all 1,216 queries.

All 1,216 query counters are unique, cover 1 through 1,216 without gaps, and are strictly increasing when ordered by DNS transaction ID. Nine adjacent counter inversions in PCAP arrival order are consistent with concurrent/out-of-order DNS delivery, not a counter reset.

Observed query packet flags:

| XQ flags | Meaning | Count |
|---:|---|---:|
| 0x10 | COUNTER only | 568 |
| 0x11 | DATA + COUNTER | 575 |
| 0x12 | SACK + COUNTER | 72 |
| 0x13 | DATA + SACK + COUNTER | 1 |

The client DATA sequence space is 0–549. Reassembly yields 550 unique sequence payloads, 26 repeated/retransmitted sequence payloads, zero gaps, and zero conflicting duplicate payloads.

## SVCB response and private XQ parameter

There are 1,203 responses matching the tunnel query stream:

- 1,201 NOERROR SVCB answers.
- 2 SERVFAIL answers with EDNS Extended DNS Error code 22 (No Reachable Authority).
- 13 tunnel query IDs have no matching response in the capture.

Every one of the 1,201 successful SVCB answers has:

- Priority 1.
- Root target name.
- Exactly one SvcParam, key 65280 (`0xff00`).
- Parameter value length from 3 to 922 bytes.
- Response OPT advertises UDP payload size 512.

The SVCB RDATA structure observed is:

```text
priority:u16 = 1
target_name = root (00)
SvcParamKey:u16 = 65280 (ff00)
SvcParamValueLength:u16
SvcParamValue[SvcParamValueLength]
```

All 1,201 private parameter values decode as valid Engine B XQ packet layouts. Observed server response flags:

| XQ flags | Meaning | Count |
|---:|---|---:|
| 0x00 | ACK/control | 816 |
| 0x01 | DATA | 272 |
| 0x02 | SACK | 106 |
| 0x03 | DATA + SACK | 2 |
| 0x09 | DATA + STATE | 5 |

The server DATA sequence space is 0–276. Reassembly yields 277 unique sequence payloads, 2 repeated sequence payloads, zero gaps, and zero conflicting duplicate payloads.

## Bidirectional XQ stream framing

Both reassembled DATA byte streams consist entirely of repeated records:

```text
record_length:u16 big-endian
record_body[record_length]
```

There is no partial trailing record or unexplained byte in either direction.

| Direction | Unique DATA sequences | Stream bytes | Complete records | First record body |
|---|---:|---:|---:|---:|
| Client → server | 550 | 35,685 | 172 | 48 bytes |
| Server → client | 277 | 50,186 | 148 | 48 bytes |

The first record body in each direction is 48 bytes. The client sends the two-byte length prefix `00 30` as XQ DATA sequence 0 and the 48-byte body as sequence 1. The server returns its two-byte prefix `00 30` and 48-byte body the same way. **The 48-byte size does not distinguish Noise_NK from Noise_KK**: both patterns can produce a 32-byte ephemeral key plus a 16-byte authentication tag for an empty handshake payload. The PCAP establishes the record lengths and ordering, but not the APK's selected Noise pattern.


### Initial query/response timing (directly measured from the Run #90 PCAP)

The first three tunnel queries are ordered by their DNS transaction IDs and decode to the same logical XQ shape later used by the C probe:

| Event | PCAP timestamp | DNS ID | DNS query bytes | XQ fields |
|---|---|---:|---:|---|
| Startup CONTROL query | 10:10:32.923921 | 34269 | 74 | flags 0x10, counter 1, ACK 0 |
| Noise length-prefix query | 10:10:33.105216 | 34270 | 80 | flags 0x11, counter 2, ACK 0, DATA seq 0, 2 bytes |
| Noise message-1 query | 10:10:33.105281 | 34271 | 155 | flags 0x11, counter 3, ACK 0, DATA seq 1, 48 bytes |

The DATA seq=1 query was sent **65 microseconds** after seq=0. Both DATA queries left the Android guest before the CONTROL response arrived at 10:10:33.233293. The DNS responses for the first Noise exchanges arrived later: the response matching ID 34271 carried server DATA seq=1 (48-byte responder message) at 10:10:33.312485; the response matching ID 34270 carried server DATA seq=0 (the two-byte `00 30` prefix) at 10:10:33.312541. Thus the Android client does not wait for either the CONTROL response or the seq=0 ACK before transmitting the two Noise record segments. This is an observed packet schedule, not a conclusion about the app's internal Noise pattern.
## Comparison with current C implementation

The current C source already implements the wire structures observed here:

- `src/xq_carrier.c`: 8-byte client ID + TXID-low-octet seed + SplitMix64 mask + unpadded Base32. The live capture matches this byte layout for all 1,216 queries.
- `src/xq_dns_query.c`: QTYPE selection, marker label `0`, suffix, and 4096-byte EDNS query advertisement. These match the capture.
- `src/xq_dns_response.c`: SVCB/HTTPS RDATA decoder extracts SvcParam key 65280 and the exact length-delimited raw value. Its requirements (root target and key 65280 as the first/only parameter) match every successful response in this capture.
- `src/xq_packet.c`: the COUNTER, ACK, SACK, DATA, and STATE packet layouts match all query and response packet classes observed in the capture.
- `src/xq_receiver.c` / `src/xq_sender.c`: the capture contains real retransmissions, SACKs, cumulative ACKs, and bidirectional sequence streams suitable for the next sender/receiver parity review.

No production C protocol change is justified by this capture alone: no mismatch has been identified in carrier masking, QNAME construction, SVCB private-parameter extraction, or the XQ packet wire layout.

## Unresolved gates

1. **Noise mode:** Frida attached to native PID 3744 and installed both the branch hook (`0x6e88b8`) and KK-template copy hook (`0x6e88c0`), but neither hook fired. The 48-byte first handshake records are compatible with both NK and KK and cannot identify branch selection.
2. **Exact native server key:** The optional process metadata / native `-pubkey` argument capture was not requested in Run #90.
3. **C against the live server:** The optional C NK parity probe was skipped. Android success does not establish that the C implementation can complete the same handshake.
4. **Probe configuration:** Before enabling the optional C probe, its resolver and suffix must match this profile: `8.8.8.8` and `ns-id.vipreem.my.id`. The old probe defaults (`129.226.95.101`, `ns-sgt.vipreem.my.id`) are stale.

## Recommended next phase

Use the live capture as the carrier/XQ reference. Preserve the current implementation where it matches the PCAP; focus code review on sender/receiver scheduling under the observed out-of-order replies, 26 client retransmissions, SACK handling, and the 13 unanswered transactions. Separately update the live C probe parameters and run one end-to-end C NK attempt using the exact public server key supplied to the native client. Do not infer or extract the APK's private client identity.
