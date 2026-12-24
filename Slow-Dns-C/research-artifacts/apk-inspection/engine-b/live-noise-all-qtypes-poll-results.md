# Engine B all-QTYPE repeated-poll Noise NK results

**Workflow:** [GitHub Actions #51328572397](https://github.com/winpotatoaja/superlite_core/actions/runs/51328572397)  
**Artifact:** [DNS captures and JSON report](https://github.com/winpotatoaja/superlite_core/actions/runs/51328572397/artifacts/17660459716)  
**Research implementation:** `research/slowdns-carrier-analysis`, probe commit `e1c2e78847acba1a1e0409365ec9b554b2281225`, workflow commit `8ddefb71d71e8204d9bb7a9e68161204953568a6`.

## Test matrix

All 14 Engine B QTYPEs were tested against both public resolvers:

`A, AAAA, CERT, CNAME, HTTPS, MX, NS, NULL, OPENPGPKEY, SRV, SSHFP, SVCB, TLSA, TXT`.

Each resolver/QTYPE session sent up to six polls using one stable process-local `SC_DEVICE_TAG` and one stable tagged ClientID. The XQ packet counter increased from 1 through 6. If a peer cumulative ACK had acknowledged data sequence 0, the client would have switched to ACK-only polls. It never received such an ACK.

- 28 resolver/QTYPE sessions.
- 6 attempts per session.
- 168 total DNS requests.
- 158 received DNS responses; 10 timed out.
- 0 XQ ACKs, 0 XQ response DATA packets, 0 authenticated Noise NK replies.

## Aggregate DNS statuses

| Status | Count |
|---|---:|
| `EMPTY_XQ_PAYLOAD` | 82 |
| `SERVER_SENTINEL_DNSTT_INVALID` | 40 |
| `DNS_RCODE_2` (SERVFAIL) | 24 |
| `DNS_NO_ANSWER` | 12 |
| `DNS_TIMEOUT` | 10 |
| **Total** | **168** |

Resolver breakdown:

| Status | 1.1.1.1 | 8.8.8.8 |
|---|---:|---:|
| Empty XQ payload | 37 | 45 |
| DNSTT placeholder target | 19 | 21 |
| SERVFAIL | 6 | 18 |
| No answer | 12 | 0 |
| Timeout | 10 | 0 |
| **Total requests** | **84** | **84** |

## Per-QTYPE results

Counts are combined across both resolvers, with six attempts each.

| QTYPE | Empty payload | DNSTT placeholder | SERVFAIL | No answer | Timeout |
|---|---:|---:|---:|---:|---:|
| A | 9 | 0 | 1 | 0 | 2 |
| AAAA | 8 | 0 | 3 | 0 | 1 |
| CERT | 8 | 0 | 2 | 0 | 2 |
| CNAME | 0 | 10 | 1 | 0 | 1 |
| HTTPS | 12 | 0 | 0 | 0 | 0 |
| MX | 0 | 11 | 1 | 0 | 0 |
| NS | 0 | 7 | 2 | 0 | 3 |
| NULL | 9 | 0 | 2 | 0 | 1 |
| OPENPGPKEY | 12 | 0 | 0 | 0 | 0 |
| SRV | 0 | 12 | 0 | 0 | 0 |
| SSHFP | 0 | 0 | 6 | 6 | 0 |
| SVCB | 12 | 0 | 0 | 0 | 0 |
| TLSA | 0 | 0 | 6 | 6 | 0 |
| TXT | 12 | 0 | 0 | 0 | 0 |

## Independent capture audit

The workflow artifact contained 158 DNS response captures. An independent local decoder checked the echoed Question QNAME from each response and reversed its Base32 and SplitMix64 envelope:

- 158/158 response QNAMEs decoded without errors.
- 158/158 ClientID stamps matched the `SC_DEVICE_TAG` rule.
- All 28 sessions used one stable device tag and one stable ClientID per session.
- No repeated XQ counters were found in any session.
- 158/158 recovered XQ requests had the expected DATA|COUNTER header, valid ACK/data-sequence fields, and a 48-byte length-prefixed Noise NK first flight.
- The remaining 10 attempts timed out and therefore had no response capture to decode.

This audit verifies the client request bytes echoed by DNS responses. It does not establish that the authoritative server accepted or processed them.

## Interpretation

No QTYPE produced a usable response for the XQ state machine. Even after six polling attempts per session, no resolver response acknowledged the initial Noise DATA sequence. Therefore no Noise NK message 2 was received, and the supplied server public key remains unverified.

Observed response classes must not be conflated:

- `EMPTY_XQ_PAYLOAD`: the matching RR carrier decoder returned zero bytes. It is not an XQ ACK.
- `SERVER_SENTINEL_DNSTT_INVALID`: name-based RR data contained the literal legacy DNSTT fallback target; this is not a Base32 XQ packet.
- `DNS_RCODE_2`: resolver returned SERVFAIL.
- `DNS_NO_ANSWER`: NOERROR response with no Answer RR.
- `DNS_TIMEOUT`: no response within the query timeout.

The pattern suggests the next evidence should be collected at the authoritative server or from a known-good Engine B session. In particular, obtain server-side DNS/XQ request logs or a packet capture while the Android client connects. Re-running this same public-resolver matrix without new server-side evidence is unlikely to discriminate between a server configuration mismatch, unsupported deployment, DNS-zone/path issue, or request-state mismatch not visible in the echoed QNAME.

No production code or CORE build files were modified by this experiment.
