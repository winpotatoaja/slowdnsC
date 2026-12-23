# Engine B Noise Write-Boundary Probe — 2026-12-23

## Purpose

Static APK inspection found that Engine B's Noise stream wrapper performs two distinct Write calls: a two-byte big-endian message-length prefix, then the Noise message body. The XQ stream's Write method pumps after each call. This experiment also replaces the earlier one-query/one-socket approach with a persistent UDP socket pool.

The goal was to test whether those two probe-fidelity gaps explain the previous absence of XQ ACKs.

## Run

- GitHub Actions run: [#51347563444](https://github.com/winpotatoaja/superlite_core/actions/runs/51347563444)
- Branch: research/slowdns-carrier-analysis
- Domain suffix: ns-sgt.vipreem.my.id
- Recursive resolvers: 1.1.1.1, 8.8.8.8
- DNS transport: UDP/53
- QTYPEs: all 14 explicit Engine B QTYPEs
- Attempts: up to 3 per QTYPE/mode/resolver
- Socket pool: 8 persistent UDP sockets, 4 per resolver
- Artifact: [report and DNS captures](https://github.com/winpotatoaja/superlite_core/actions/runs/51347563444/artifacts/17667639093)

## Compared modes

| Mode | XQ DATA sequence(s) per Noise stream |
|---|---|
| flat | One DATA sequence containing the 2-byte prefix plus 48-byte NK message (50 bytes) |
| split-writes | DATA sequence 0 contains the 2-byte prefix; DATA sequence 1 contains the 48-byte NK message. Both are sent back-to-back before waiting for DNS replies. |

Each mode covered 14 QTYPEs × 2 resolvers = 28 sessions. Flat sent up to 3 queries per session; split-writes sent up to 6 because it sends two DATA packets per attempt.

## Aggregate outcome

| Mode | Sessions | DNS queries | Sessions with XQ ACK | Authenticated Noise replies |
|---|---:|---:|---:|---:|
| flat | 28 | 84 | 0 | 0 |
| split-writes | 28 | 168 | 0 | 0 |

Neither mode progressed to an XQ acknowledgement or a cryptographically authenticated Noise response.

### DNS response classes by mode

| Status | flat (84 queries) | split-writes (168 queries) |
|---|---:|---:|
| DNS timeout | 47 | 34 |
| Empty decoded carrier payload | 11 | 69 |
| dnstt.invalid sentinel | 6 | 33 |
| DNS RCODE 2 (SERVFAIL) | 19 | 22 |
| DNS response with no answer | 1 | 10 |

The raw status counts are per DNS query, not per session. Split-writes sends twice as many packets per attempt, so its raw number of decoded empty payloads/sentinels must not be read as a like-for-like success-rate comparison.

## Resolver breakdown

| Mode | Resolver | Queries | Timeout | Empty payload | Sentinel | RCODE 2 | No answer |
|---|---|---:|---:|---:|---:|---:|---:|
| flat | 1.1.1.1 | 42 | 37 | 4 | 0 | 0 | 1 |
| flat | 8.8.8.8 | 42 | 10 | 7 | 6 | 19 | 0 |
| split-writes | 1.1.1.1 | 84 | 29 | 32 | 13 | 0 | 10 |
| split-writes | 8.8.8.8 | 84 | 5 | 37 | 20 | 22 | 0 |

The resolver responses differ considerably. 1.1.1.1 timed out frequently in flat mode, while 8.8.8.8 returned a mixture of SERVFAIL, empty carrier data, and the DNSTT invalid sentinel. In split-writes mode, both resolvers returned more decodable DNS answers, but neither produced an XQ ACK.

## Per-QTYPE counts

Counts below aggregate the two resolvers and all attempts. Each flat QTYPE has up to 6 DNS queries; each split-writes QTYPE has up to 12.

| QTYPE | flat | split-writes |
|---|---|---|
| A | 4 timeout, 2 SERVFAIL | 10 empty, 2 timeout |
| AAAA | 4 timeout, 2 empty | 10 empty, 2 timeout |
| CERT | 3 timeout, 3 SERVFAIL | 9 empty, 3 SERVFAIL |
| CNAME | 3 timeout, 1 SERVFAIL, 2 sentinel | 10 sentinel, 2 timeout |
| HTTPS | 3 empty, 3 timeout | 8 empty, 4 timeout |
| MX | 3 timeout, 3 SERVFAIL | 7 sentinel, 2 timeout, 3 SERVFAIL |
| NS | 4 timeout, 2 sentinel | 7 sentinel, 5 timeout |
| NULL | 3 timeout, 2 SERVFAIL, 1 empty | 8 empty, 2 timeout, 2 SERVFAIL |
| OPENPGPKEY | 2 timeout, 1 empty, 3 SERVFAIL | 6 empty, 2 timeout, 4 SERVFAIL |
| SRV | 4 timeout, 2 sentinel | 9 sentinel, 3 timeout |
| SSHFP | 1 no answer, 3 timeout, 2 SERVFAIL | 4 no answer, 2 timeout, 6 SERVFAIL |
| SVCB | 5 timeout, 1 empty | 9 empty, 2 timeout, 1 SERVFAIL |
| TLSA | 3 timeout, 3 SERVFAIL | 6 no answer, 3 SERVFAIL, 3 timeout |
| TXT | 3 empty, 3 timeout | 9 empty, 3 timeout |

No QTYPE produced an XQ ACK in either mode. These observations classify the responses seen through the tested recursive resolvers; they do not prove that a QTYPE is unsupported by the authoritative service or by Engine B.

## What this experiment establishes

1. The former probe was not faithful to the separate Noise prefix/body Write boundaries.
2. A persistent eight-socket UDP pool alone did not produce an XQ ACK in this NK-only model.
3. Splitting the prefix and body into separate XQ DATA sequences changes the DNS response mix, but does not complete the XQ/Noise handshake.
4. DNS answers such as empty decoded carrier payloads and dnstt.invalid are not equivalent to XQ ACKs. A DNS response is not proof of a successful tunnel handshake.

## Important limitations

- This run tests Noise NK only. It does not exercise the conditional IK branch that requires Engine B's client static keypair.
- The split-writes mode models separate Write/pump opportunities as two back-to-back XQ DATA sequences. Static disassembly confirms separate calls and pump invocations, but not that every scheduler state always emits exactly two packets.
- The UDP pool is persistent and round-robin, but its synchronous receive logic is not a full clone of Engine B's concurrent per-path receive loops, RTT tracking, scheduling, retransmission, or shared session lifecycle.
- Sessions are isolated per QTYPE; they do not reproduce a single production tunnel's complete multipath state machine.
- The run does not establish whether the authoritative DNS endpoint accepted, rejected, or processed each XQ frame.

## Next discriminator

Run the same bounded carrier/handshake probe directly against the authoritative nameserver IPs for the configured suffix, then compare those results with 1.1.1.1 and 8.8.8.8. This isolates recursive-resolver filtering, response rewriting, or timeout behavior from the authoritative service itself. If the direct-authority path still returns DNS answers but no XQ ACK, the next test should focus on XQ session state/scheduling and the NK-versus-IK handshake branch rather than another broad QTYPE sweep.

## Scope

Only research files and the isolated test workflow were added on research/slowdns-carrier-analysis. No production SlowDNS source, Passwall package, OpenWrt build workflow, release workflow, or main branch was changed.
