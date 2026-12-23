# Engine B live Noise request audit

**Run:** [GitHub Actions #51322689175](https://github.com/winpotatoaja/superlite_core/actions/runs/51322689175)  
**Capture artifact:** [engineb-live-xq-noise-report](https://github.com/winpotatoaja/superlite_core/actions/runs/51322689175/artifacts/17658536388)  
**Branch implementation:** `research/slowdns-carrier-analysis`, commit `8613d665285fdd8fb62f7a5e1ea5af7a64040d45`.

## Scope

Offline audit of the 28 DNS response captures from the SC_DEVICE_TAG-aware Noise NK run. Each DNS response echoes the original question name. The echoed QNAME was decoded to recover the Base32 envelope and reverse the XQ mask.

This validates the request bytes represented by the echoed question; it does not prove that the authoritative server accepted or processed the Noise message.

## Request-integrity findings

All 28/28 echoed QNAMEs passed each check:

- Base32 payload labels decoded successfully, without padding.
- The four-label suffix was exactly `ns-sgt.vipreem.my.id`.
- The envelope contained an 8-byte ClientID and the one-byte DNS-ID seed.
- The ClientID stamp matched Engine B's `SC_DEVICE_TAG` rule: bytes 0..2 are the 3-byte tag; bytes 3..4 are the first two bytes of SHA-256(`sc-slowdns-device-v1` || tag); bytes 5..7 remain random.
- Reversing the SplitMix64 mask recovered a 57-byte XQ packet.
- Every packet began with `11 0001 0000 0000 0030`: flags DATA|COUNTER, XQ counter 1, cumulative ACK 0, data sequence 0, then a 48-byte length-prefixed stream frame.
- The stream frame length was 48 bytes, matching the Noise NK first message length (32-byte ephemeral public key plus 16-byte empty-payload authentication tag).

The same 3-byte process tag was observed across all 28 requests, while the 8-byte ClientID changed for each resolver/QTYPE trial.

## Live response summary

28 requests: 14 QTYPEs x 2 public resolvers.

| Response status | Count |
|---|---:|
| `EMPTY_XQ_PAYLOAD` | 16 |
| `SERVER_SENTINEL_DNSTT_INVALID` | 7 |
| `DNS_RCODE_2` (SERVFAIL) | 3 |
| `DNS_NO_ANSWER` | 2 |
| Authenticated Noise NK response | **0** |

The QTYPE-specific distribution is recorded in the workflow artifact JSON. SERVFAIL responses in this run did not contain EDNS OPT/EDE records.

## Interpretation

The capture audit found no discrepancy in the client-side ClientID stamp, QNAME suffix, envelope framing, XQ first-packet header, or Noise stream length. These components now match the recovered Engine B implementation.

The run still produced no non-empty XQ response containing a Noise NK message 2. Therefore:

- The supplied server public key has **not** been authenticated by a server response.
- This does not establish that the key is wrong.
- The result does not identify whether the remote side lacks XQ support, uses a different deployment/configuration, rejects the request for another reason, or is not reached by this DNS suffix/resolver path.
- No smux or application traffic was tested.

The next decisive evidence must come from the intended server's XQ/DNS-side configuration or logs, or from a known-good Engine B session that can be captured at the server boundary. Repeating the same 28 requests without new server-side evidence is unlikely to narrow the cause.
