# Engine A short-TXT and extended-ST protocol evidence

Status: **research only — no private ST wire format is implemented or enabled.**

This document separates evidence extracted from the supplied Engine A package from the public, conventional DNSTT protocol. It is deliberately not a speculative protocol specification.

## 1. Evidence sources preserved in this repository

The persistent inspection archive is:

- `research-artifacts/apk-inspection/engine-a/dex-inspection.txt`
- `research-artifacts/apk-inspection/engine-a/native-symbol-evidence.txt`
- `research-artifacts/apk-inspection/engine-a/go-build-info.txt`
- `research-artifacts/apk-inspection/engine-a/extracted-file-inventory.txt`
- `research-artifacts/apk-inspection/engine-a/oss-notices-manifest.txt`

The archive README states that the original APKM, DEX binaries, native shared libraries and other binary payloads were not committed; it preserves derived text metadata only. Consequently, the files above do not permit instruction-level reconstruction of the Go native functions.

Function-level disassembly in this ledger was performed against the locally supplied Engine A package, not inferred from the text-only archive. Input fingerprint: `Engine-A.apkm` SHA-256 `564ac41154414a0124e4add25b3236baac57c9aadc3d123379f3afeeb19db9ad`. The extracted arm64 Go shared library inspected for this pass has SHA-256 `83755753ad69c4c2bebef9c8daf532aa9060e0b69523cfd8d771a3a95d49012a`.

**Go function-address normalization:** this Go 1.26.8 c-shared ELF has a zero `.gopclntab` `textStart` field. The function map was normalized with `.text + 0x50` as the Go text base and cross-checked against ARM64 stack-check/prologue sequences (including `attemptRecord` and `receiveShortTXT`). Using the earlier `.text + 0x100` assumption shifts every reported function range forward by `0xb0`; that offset is discarded. Function names and ranges cited below use the corrected base. The extracted binaries remain local and are not committed.

## 2. Directly observed Engine A facts

### DEX and native entry-point evidence

The DEX metadata for `base/classes4.dex` contains strings/types for:

- `dev/epro/slowdns/DNSPacketConn`
- `dev/epro/slowdns/HTTPPacketConn`
- `dev/epro/slowdns/TLSPacketConn`
- `isCalibrationPending`
- `startCalibratedLimitedSessionsWithSocketProtector`
- `startCalibratedSessionsWithSocketProtector`

The same DEX metadata lists native bridge methods on `dev/epro/slowdns/Slowdns` including:

- `startAutomaticWithSocketProtector`
- `startBondedSessionsWithSocketProtector`
- `startCalibratedLimitedSessionsWithSocketProtector`
- `startCalibratedSessionsWithSocketProtector`
- `startConfiguredSessionsWithSocketProtector`
- `startLimitedSessionsWithSocketProtector`
- `startResolverSelectedSessionsWithSocketProtector`

These are method names and signatures present in DEX metadata. They show that corresponding bridge entry points are compiled into this package; they do **not** prove the exact runtime behavior, acceptance criteria, or server compatibility of each entry point.

### Native symbols and diagnostic strings

The extracted native symbol/string report contains these names:

- `calibrateLimits`
- `calibrateShortRecordPair`
- `calibrationEDNSCandidates`
- `calibrationQuality.goodput`
- `calibrationQuality.improves`
- `calibrationQuality.stable`
- `calibrationResponseTier`
- `improveEDNS`
- `improveQName`
- `shortTXTCalibrationProof`
- `startAuthenticatedShortTXTPolling`
- `writeExtendedSTQuery`
- `writeSTWire`
- `observeSTQueryReply`
- `unverifiedExtendedSTError`

The report also contains the Go package path `www.bamsoftware.com/git/dnstt.git/slowdns` and types/symbols for `DNSPacketConn`, `HTTPPacketConn`, `TLSPacketConn`, `automaticSession`, and `sessionPool`.

This is evidence that names associated with calibration, short-TXT handling and ST query handling exist in the compiled native binary. A printable symbol does not reveal its function body, parameter values, call order, byte layout, RR numeric type, or whether a code path was reached in a successful session.

### Go build metadata

The preserved build report for the relevant arm64 native library records Go 1.26.8. It records the dnstt module path as a local development replacement (`www.bamsoftware.com/git/dnstt.git (devel)`), not as a public tagged release. The report also records dependency versions including `github.com/flynn/noise`, `github.com/xtaci/kcp-go/v5`, `github.com/xtaci/smux`, and `github.com/miekg/dns`.

This supports the conclusion that the native implementation is based on a dnstt-style stack with additional local changes. It does not identify which changes implement short-TXT or ST.

## 3. Function-level reverse engineering from the original native library

The original `Engine-A.apkm` package was available in the conversation Library and was inspected locally. Its arm64 native library is a stripped AArch64 ELF, but the Go `.gopclntab` remains intact. The Go function table therefore provides real function addresses and source-file/line metadata; AArch64 disassembly was examined for the functions below. The original APKM and extracted native library are not committed to this repository.

### 3.1 Short-TXT and extended-ST are separate builder paths

The disassembly establishes this call relationship:

```
DNSPacketConn.writeShortTXTQuery
  ├─ mode flag clear
  │    └─ internal/shorttxt.buildBaseQuery
  │          └─ internal/shorttxt.buildQuery
  │                └─ DNSPacketConn.writeSTWire
  └─ mode flag set
       └─ DNSPacketConn.writeExtendedSTQuery
             └─ internal/shorttxt.BuildExtendedQuery
                   └─ internal/shorttxt.writeExtendedQuery
             └─ DNSPacketConn.writeSTWire
```

The branch is controlled by a flag stored on the connection state. This proves that the short-TXT writer can choose between a base short-query builder and an extended-query builder. Both ultimately share `writeSTWire`; the two builders are not the same wire layout.

The receive side has a distinct `DNSPacketConn.receiveShortTXT` routine. It first requires a DNS response (QR bit set) and exactly one DNS question, parses the short-query metadata, and verifies the DNS Transaction ID against the outstanding request. On the ordinary-answer branch it attempts `dns.DecodeAnswers`: the decoder requires **exactly one Answer RR**; `dns.samePayloadOwner` checks that its owner name, TYPE and CLASS match the Question, then `dns.DecodePayload` dispatches the RDATA parser. For TXT TYPE 16, `dns.DecodeRDataTXT` iterates the one-byte-length-prefixed TXT character-strings in RDATA order, strips each length byte, and concatenates the string bodies into one byte stream. TXT character-string boundaries are not preserved.

The post-decode routing depends on the selected EDNS tier. At tier 0, a successful ordinary decode follows `observeSTQueryReply` and the normal `queueShortTXTPackets` path; packet extraction then uses independent two-byte big-endian lengths. At a nonzero EDNS tier, the successful decode path validates the decoded byte stream as a complete sequence of two-byte big-endian length-prefixed segments: each declared body length must be at least **24 bytes**, must fit in the remaining stream, and the sequence must consume the stream without trailing bytes. It then packages the response metadata and uses a non-blocking send to the channel at the short-TXT config object's offset +8. A separate ordinary-decode-error branch also emits a structured event to that channel when the selected EDNS tier is nonzero; at tier zero, decode failure does not take that event route. Thus the 24-byte segment validator is a conditional nonzero-tier successful-decode path, not a replacement for `dns.DecodeAnswers` and not a blanket validator for every decode error.

`sendShortTXTLoop` receives the internal event and dispatches it to `handleShortTXTReply`. The handler validates the three-u16 correlation key and selected EDNS tier; on the accepted pending-poll path it calls `queueShortTXTPackets` (PC `0x1c9f4c8`) and then directly calls `shortTXTWindow.receive` (PC `0x1c9f520`, ABIInternal entry `0x1c9fd70`). That method updates the receive-duration EWMA and writes the temporary EDNS-eligibility deadline. This direct call was missed by the earlier audit because its Go function ranges used an incorrect `.text` base. The event-mediated route remains separate from the tier-0 direct queue path; `shortTXTWindow.wait`/`expire` is instead called by `pollShortTXT` before the next poll is prepared.

The EDNS-tier values 768/1024/1232 do **not** bypass `dns.DecodeAnswers`. If ordinary Answer decoding succeeds, the normal packet path is used. If it fails while the selected EDNS tier is nonzero, `receiveShortTXT` takes a fallback path: the response's length-prefixed segment stream is validated (each segment has a two-byte big-endian length, at least 24 bytes, and must fit in the remaining stream), then a structured reply event is sent non-blockingly to the channel stored at the short-TXT config object's offset +8. `sendShortTXTLoop` selects from that channel and dispatches it to `handleShortTXTReply`. After matching the three-u16 correlation key and selected EDNS tier, the handler calls `queueShortTXTPackets` and `shortTXTWindow.receive`; the latter refreshes the EWMA/deadline. A tier-zero decode failure does not enter this EDNS fallback.

### 3.2 Extended-ST query format — directly observed

The extended query builder and parser establish the following:

- The DNS question is **QTYPE TXT (16), QCLASS IN (1)**. Extended-ST is therefore not shown to be a new DNS QTYPE.
- `IsExtendedQuery` requires exactly one question, QTYPE 16, a first QNAME label whose length is exactly **56 octets (0x38)**, and the expected tunnel-domain suffix.
- The extended builder creates a DNS query with one question and the normal recursion-desired query flag.
- The first QNAME label is a special marker/encoded segment. The encoded stream is split into DNS labels; label lengths are checked against the DNS 63-octet label bound.
- The encoded stream uses Go's Base32 encoding path. The query writer's observed path emits lowercase, unpadded Base32 labels.
- If the EDNS parameter is nonzero, the builder appends an OPT record: root owner name, TYPE 41, CLASS set to the requested UDP payload size, zero TTL/extended flags and RDLENGTH zero. When the parameter is zero, the OPT record is omitted.
- `ParseExtendedQuery` first calls `IsExtendedQuery`, then checks the DNS name/label structure and total wire-name bounds. It decodes into a buffer capped at **158 bytes** and accepts decoded lengths from **13 through 158 bytes**. Its guard on the additional-section path accepts an absent optional record or checks the present first entry for TYPE 41 and cleared high TTL flag bits; this does not prove every OPT validation rule or multi-record additional-section behavior.
- The decoded extended envelope has a **13-byte header** followed by the remaining payload. Bytes 0–7 are a random per-`DNSPacketConn` identifier. Bytes 8–9 are a big-endian 16-bit counter incremented once per `sendShortTXT` batch; bytes 10–11 are a big-endian 16-bit per-fragment correlation value formed from a fresh random 16-bit base plus the fragment index. Byte 12 is a tagged, mode-dependent field: when the high nibble is zero, the low nibble is an EDNS-tier index (0–3); when the high nibble is nonzero, it is the fragment count (1–12) and the low nibble is the zero-based fragment index (0 through count−1). The validator identifies the final fragment when index+1 equals count. Bytes from offset 13 onward are payload. The detailed sender-side provenance for the ID/counter fields is described below.
- The parser calls `validIncomingForPacketSize` with a fixed numeric budget of **256**. Its first argument is the decoded-payload capacity derived from the QNAME; the wrapper also receives the actual decoded payload length and the envelope count/index. For multi-fragment input it requires actual length ≤ QNAME capacity, count ≤12 and index<count. For a non-final fragment (index+1<count), it requires actual length ≥8 and calls `validFragmentForPacketSize` with the full actual length. That helper requires its length argument ≥ QNAME capacity and, on the non-final branch, returns success only when length equals QNAME capacity. Combined with the wrapper's ≤ check, actual non-final payload length is **exactly the QNAME-derived capacity** (and ≥8). For the final fragment (index+1=count), the wrapper passes `min(8,actual_length)` to the helper. The helper requires that value ≥ QNAME capacity; combined with the wrapper's actual_length ≤ capacity, actual final payload length is **exactly the QNAME-derived capacity and ≤8 bytes**. The budget check is `256 - length × (count−1) > 0` for the non-final branch and requires the final capacity to fit within the remaining budget. The higher-level protocol rationale for 256 remains unresolved.
- Directionality matters: `receiveShortTXT` calls this parser on the **DNS response's Question[0].Name**. The final-fragment ≤8-byte rule is therefore established for the inbound response envelope. Outgoing `sendShortTXT` separately divides its upload buffer using the configured per-fragment capacity; the recovered response correlation uses DNS Transaction ID plus the envelope u16 fields at offsets 8 and 10 and does not compare the full request/response QNAME payload byte-for-byte. Do not assume the response-side final-fragment limit is automatically the outgoing upload chunking rule.
- Builder-side provenance is established for both query builders: they pack byte 12 from two separate input bytes as `(high << 4) | low`. In fragment mode, `sendShortTXT` supplies the fragment count as the high input via `newShortTXTQuery`; it writes the current zero-based fragment index into the following temporary header byte before each builder call, which becomes the low nibble. In EDNS mode (high input zero), the generic extended builder can instead map a nonzero EDNS UDP payload candidate through the four-entry table to the low-nibble tier index. The actual `writeShortTXTQuery` → `writeExtendedSTQuery` sender call passes EDNS parameter zero, so the low nibble in that fragment mode comes from the per-fragment index, not the EDNS table.
- The sender-side field sources are now mapped across the real `sendShortTXT` path. `newLimitedDNSPacketConn` calls `crypto/rand.Read` for exactly **8 bytes**, stores that qword at `DNSPacketConn+0`, and `newShortTXTQuery` copies it to envelope bytes 0–7. This is a random per-`DNSPacketConn` identifier reused by all short-TXT envelopes on that connection; its protocol-level name/function beyond that is not assumed.
- `newShortTXTQuery` increments the 16-bit counter at `DNSPacketConn+0x38` once per `sendShortTXT` invocation and writes it at envelope bytes 8–9. Both base and extended builders byte-swap this field for DNS/network byte order, so it appears on wire as a big-endian counter. It is stable across the fragments emitted by one `sendShortTXT` invocation and increments for the next invocation on the same connection.
- The same call reads **4 fresh random bytes**. The first 16-bit word is returned as a base DNS Transaction ID; `sendShortTXT` adds the current fragment index before passing it to the DNS builder. The second 16-bit word is written into envelope bytes 10–11; `sendShortTXT` adds the same fragment index to that word before each fragment is encoded. Both are emitted in big-endian order. Thus the DNS ID and envelope u16 at offset 10 are separate per-fragment correlation values derived from one fresh 32-bit random seed, each advanced by the zero-based fragment index.
- `sendShortTXT` computes fragment count as the ceiling of upload length divided by its configured per-fragment chunk limit, passes that count into `newShortTXTQuery`, and sets the per-fragment index in the byte immediately after the 13-byte header (the temporary header byte at offset 13). The base and extended builders each combine the header byte at offset 12 (count) with this next byte (index) as `(count << 4) | index`. This directly confirms the high/low nibble mapping for outgoing fragments, not only the parser's acceptance rules. The current validator bounds count to 12.
- The source of the sender's two upload limits is `slowdns.fragmentUploadLimits` (Go PC range `0x1c96f00–0x1c96fd0`). For candidate `0xFF10`, it chooses `PayloadSizeForQName` when the QNAME wire budget is at most 60 and `ExtendedPayloadSize` when it is greater than 60. The returned first value is the per-fragment capacity. It computes the second value as `min(12 × per_fragment_capacity, 95)` for the base path or `min(12 × per_fragment_capacity, 256)` for the extended path.
- `newLimitedDNSPacketConn` stores that pair in the short-TXT limits object at offsets `+0x18` and `+0x20). `sendShortTXT` reads `+0x18` as the chunk size used in `ceil(upload_length / chunk_size)`, and rejects an upload whose total length exceeds `+0x20`. This connects the parser's numeric validator budgets 95/256 to the constructor's explicit upload-size ceiling and the same maximum of 12 fragments. The precise protocol rationale for these mode-specific ceilings is not established.

The observable extended query contract is thus: TXT question + 56-octet first label + Base32 QNAME carrier + optional EDNS(0) + decoded 13-byte envelope. Request-side identifier/counter/correlation and fragment-count/index construction are mapped. Inbound fragment validation requires non-final payload length equal to the QNAME-derived capacity (at least 8 bytes) and final payload length equal to capacity (at most 8 bytes), subject to the count-dependent budget checks. A complete interoperable codec still requires response-side record semantics and cross-fragment reassembly behavior.

### 3.3 Base short-TXT query format — directly observed

The base short-TXT path is separate from the extended builder:

- `writeShortTXTQuery` calls `buildBaseQuery`, which selects `buildQuery`, and then passes its output to the shared `writeSTWire`.
- The base `IsQuery` predicate checks one DNS question, TXT QTYPE 16, a first label beginning with the ASCII byte `'1'`, and the configured domain suffix.
- The base parser validates the question through `validQuestion`. That routine applies a QNAME wire-budget ceiling of **60 octets** on this path.
- `decodeLabel` accepts encoded label lengths from 1 through **57 octets**. Its Base32 decoder lowercases ASCII A–Z, accepts only a–z and 2–7, and rejects other characters at this validation stage.
- `parseQuery` decodes into a buffer capped at **35 bytes** and accepts decoded lengths from **13 through 35 bytes**.
- The base short-query envelope also has a **13-byte header** followed by the remaining payload. The parser preserves bytes 0–7, reads two big-endian 16-bit values at offsets 8 and 10, and splits byte 12 into high and low nibbles. The resulting payload length is decoded length minus 13, so the current parser's absolute decoded-payload ceiling is 22 bytes. Its nibble interpretation is the same tagged form as extended-ST: high=0 selects the EDNS-tier mode (low 0–3); high=1–12 selects fragment mode (high=count, low=zero-based index).
- The base parser calls `validIncomingForPacketSize` with a fixed numeric budget of **95**. It applies the same capacity/count/index logic: actual payload length ≤ QNAME-derived capacity; count ≤12; index<count. For non-final fragments, actual length must be ≥8 and the helper's ≥ and equality checks, combined with the wrapper's ≤ check, force it to equal QNAME-derived capacity. For the final fragment, the wrapper passes `min(8,actual_length)` to the helper; the helper's lower-bound check combined with the wrapper's upper-bound check forces actual length to equal QNAME-derived capacity and to be ≤8. The non-final remainder check is `95 - length × (count−1) > 0`; the final capacity must fit within the remaining budget. The protocol-level reason for numeric budget 95 remains unknown.

This establishes a short-TXT envelope with the same 13-byte field grouping as the extended parser but a smaller decoded record ceiling and a different QNAME identification rule. It does not prove that the two modes accept interchangeable payloads.

### 3.4 Shared writer and acknowledgment evidence

- `writeSTWire` is called by both the base short-TXT and extended-ST builder paths. When its probe-evidence tracking flag is enabled, it records send metadata through `shortTXTProbeEvidence.sent`, then delegates the actual write through a connection writer callback.
- The send-evidence routine stores a `shortTXTProbeQuery` record in a bounded array of 64 slots. Its generated equality logic compares three 16-bit fields at byte offsets 0, 2 and 4, plus a 64-bit field at offset 8 (16-byte record stride). The three fields are now mapped at the `writeSTWire` call boundary: field 0 is the DNS Transaction ID, field 1 is the envelope u16 at bytes 8–9 (the per-send counter), and field 2 is the envelope u16 at bytes 10–11 (the random-base-plus-fragment-index value). Thus each fragment is correlated by its own DNS ID and offset-10 value while sharing the counter for that send batch. At both call sites (`writeShortTXTQuery` and `writeExtendedSTQuery`), the builder returns a serialized DNS-message byte slice; `writeSTWire` passes **`len(message) - 16`** as this 64-bit field. The 16 bytes are the fixed DNS header (12) plus the question QTYPE/QCLASS (4), so the stored measure is the rest of that serialized message (QNAME and any additional OPT bytes), not the EDNS UDP payload size. The `.sent` method records a slot only when this measure is greater than the acknowledged high-water mark at evidence offset `+0x410`, so already-confirmed smaller/equal sizes are not re-queued.
- `receiveShortTXT` invokes `observeSTQueryReply` only after response parsing and payload decoding. The observer iterates the returned slice of 24-byte Go slice descriptors, reads each element's `len` field at offset +8, and accumulates **`len + 1` per element**. It passes that aggregate plus the same three 16-bit tuple fields to `shortTXTProbeEvidence.acknowledged`. The extra byte per decoded TXT character-string is consistent with its one-byte length prefix in DNS TXT RDATA; the disassembly establishes the arithmetic even without reconstructing the complete response record model.
- The acknowledgment routine matches all three 16-bit fields and the 64-bit value against a stored slot, updates the acknowledged high-water mark at evidence offset `+0x410` to the larger matching value, and clears the matched slot. Since the send-side value is `len(serialized DNS query) - 16` and the receive-side value is the sum of decoded TXT chunk lengths plus their one-byte prefixes, the ring measures an exact query-size/returned-TXT-size correspondence and keeps the largest size observed to match. It is not the EDNS UDP payload field stored by `shortTXTWindow`, and is not proof that the 13-byte wire header is an authentication tag.
- `shortTXTCalibrationProof` obtains a lock on the evidence structure and returns two numeric values: the maximum matched query/TXT-size measure at offset `+0x410`, and the value stored at offset `+0x418`, clamped to 512. The second field is written by `shortTXTProbeEvidence.setEDNS`, which is called from `shortTXTEDNS.observe` and `observeAccepted`; describe it as the stored EDNS-related setting, not as a raw on-wire EDNS value because the return path clamps it. The direct caller is `measureSTCalibration`, immediately after its `attemptRecord` call succeeds. That caller then uses the returned pair in subsequent candidate checks, including `ExtendedPayloadSize` calculations; the complete downstream ranking semantics are not yet reconstructed. This is a calibration measurement result, not a cryptographic challenge/response proof; the symbol's word “Proof” is not evidence of cryptographic authentication. The `automaticSession` method reaches the same `shortTXTProbeEvidence` object used by `DNSPacketConn.writeSTWire` and `observeSTQueryReply` through `automaticSession+0x10 → +0x40 → +0x30`. It is therefore reading the same sent/acknowledged evidence ring, not an unrelated proof buffer.

- The evidence object layout is now mapped further: it has a mutex at `+0x08`, a 64-slot ring beginning at `+0x10` with 16-byte slots, and summary fields at `+0x410` (maximum acknowledged size measure) and `+0x418` (stored EDNS-related setting). `shortTXTProbeEvidence.sent` selects a slot using the first 16-bit correlation field masked by `0x3f`; `acknowledged` requires all three 16-bit fields and the 64-bit measure to match, updates the high-water value only when larger, then clears the matching slot. This is the same object reached by the automatic-session proof getter described above. It remains separate from `calibrationResponseEvidence`, which is allocated at `DNSPacketConn+0x48` and optionally inspects delivered packet bodies for marker `0x51` records. No call/dataflow links that observer's bounded count to the `shortTXTProbeEvidence` summary or to `shortTXTCalibrationProof`.

### 3.5 Short-record candidate search and pair-quality logic — directly observed

The Go line table and disassembly for `calibration_st.go` establish that short-record calibration is a multi-step search rather than a single QNAME-size guess:

- `calibrateShortRecordPair` selects a default EDNS value of 4096 when its input is zero. It checks the value against the compiled EDNS candidate set, invokes `searchShortRecordQNames`, then runs `testShortRecordPair` on selected candidates.
- The search works with a QNAME limit capped at 60 octets for the short-record path. `shortRecordQNameCandidates` iterates downward from that limit while querying `PayloadSizeForQName`; it also constructs additional candidate values using caps visible in the disassembly at 72, 160, 112, 68 and 64. It returns a fixed list of nine candidates. The meaning of each array slot and why those additional caps are grouped as they are is not fully proven.
- `searchShortRecordQNames` measures each candidate through a callback. It inspects the returned DNS response type and has a special branch for private TYPE `0xFF10`. It then invokes another measurement callback with an argument value of 512 and checks a returned numeric value against 80 before moving to the next selection stage. Those constants are directly visible in the call sequence; their full semantic names are not recovered.
- For accepted search results it calls `testShortRecordPair` with the candidate metadata and a 512-valued parameter. That routine rejects input with fewer than two observations, records repeated measurements, and consults the calibration-quality accumulator before accepting the pair.
- `calibrationQuality.add` aggregates sample count, byte/duration values, and minimum/maximum values for a derived per-sample ratio. The disassembly computes a floating-point ratio from an amount and a duration; in the call path used by `betterShortRecordPair`, a goodput interpretation is strongly indicated, but the semantic field labels are not all recoverable from this stripped binary alone.
- `calibrationQuality.improves` requires at least two samples and includes a factor-of-1.25 comparison between a derived ratio and a prior/reference ratio. This shows that the internal improvement gate is not simply “any positive response”; it uses repeated samples and a relative quality margin. The exact source-level direction of every compared metric is not reconstructed, so this note does not claim “25% faster” as the policy.
- `betterShortRecordPair` derives and compares byte/duration ratios for two candidate quality records, then uses additional stored values as tie-breaks. It is a ranking helper for measurements, not a packet encoder or a response parser.

These observations show that Engine A searches a bounded group of short-record QNAME candidates and evaluates pairs using repeated measurements and quality comparisons. They do **not** reveal the semantic names of the pair components, the record payload layout, or an interoperable short-record response specification.

### 3.6 Automatic tuning consumes private TYPE candidates as transport-profile inputs

The call chain was traced one level farther:

```
automaticTuningLimits
  └─ automaticUsable
       ├─ dns.Limits.Validate
       ├─ slowdns.recordTransport
       │    ├─ dns.Limits.Domain
       │    └─ slowdns.limitedTransportMTU
       └─ dns.ResponseCapacity
```

- `automaticTuningLimits` builds candidate QNAME-limit lists. Its list differs when the TYPE-like input equals `0xFF10`.
- `automaticUsable` passes the 16-bit value into `recordTransport`. The inspected `recordTransport` body computes transport limits/MTU through `dns.Limits.Domain` and `limitedTransportMTU`; it does not call a DNS query builder or packet writer.
- `automaticUsable` then uses `dns.ResponseCapacity` to determine whether the candidate has sufficient capacity. The `0xFF12`, `0xFF10` and `0xFF0A` branches normalize the value used for this capacity calculation to standard values 48, 16 and 10 respectively.
- This call chain is a **planning/eligibility calculation**. It does not itself show those three private values being serialized as an outgoing DNS QTYPE. A separate probe callback in `verifyAutomaticChoice` runs after the limits stage, but its indirect callback target has not yet been resolved to a packet builder in this audit.

The safest current description is therefore “private TYPE/profile candidates used by automatic transport-limit planning”. Whether a later probe serializes any of them, maps them to another standard QTYPE, or selects a separate record path remains unproven.

### 3.7 Ordinary answer RDATA decoder does not accept the private TYPE candidates

The native `dns.DecodePayload` dispatcher was also disassembled. In the ordinary answer-decoding path used after `receiveShortTXT` calls `dns.DecodeAnswers`, it has concrete decode branches for standard types including NS (2), CNAME (5), NULL (10), MX (15), TXT (16), SRV (33), SVCB (64), HTTPS (65), and several other defined standard records. Unknown values reach the unsupported-type error path.

The private values `0xFF10`, `0xFF12` and `0xFF0A` are not among the decoder's recognized answer types. Therefore, these values are **not established as usable answer-RR types in the ordinary short-TXT receive/decode path**.

Tracing `automaticTuningLimits` and `automaticUsable` also shows that the TYPE-like values first flow through `recordTransport`, which calculates transport limits/MTU, and then through `dns.ResponseCapacity`. That calculation normalizes the private values to standard types for capacity estimation; it does not serialize a DNS question. The later indirect probe callback has not yet been mapped to its concrete packet builder.

The evidence therefore establishes private TYPE/profile candidates in automatic tuning and proves they are not accepted as ordinary short-TXT answer-RR types. It does **not** prove which outgoing DNS QTYPE, if any, is ultimately transmitted for each private candidate.

### 3.8 Private TYPE values used by automatic tuning

The call graph corrects an important ambiguity: `calibrationResponseTier` is called from `automaticTuningLimits` and `tuneAutomaticChoice`, not from `dns.DecodeAnswers` or `receiveShortTXT`. Both callers pass a 16-bit TYPE candidate into the classifier. Its result is a response-size/tuning tier for that candidate.

Directly observed mapping:
- Standard NS (2), CNAME (5), MX (15) and SRV (33), plus private `0xFF10` (65296), take the 512-tier branch.
- Private `0xFF12` (65298) is internally normalized to numeric type 48 before reaching the 1232-tier branch.
- Private `0xFF0A` (65290) is internally normalized to numeric type 10 before reaching the 1232-tier branch.
- Other inputs follow the classifier's standard-type checks and default tier behavior.

A separate `attemptCompatibleRecord` helper compares its TYPE argument with `0xFF10`. Only on that branch, and when the configured QNAME budget exceeds 60, it enters a compatibility attempt and clamps the subsequent QNAME budget to 60.

The call graph therefore establishes that these three private values are TYPE candidates consumed by Engine A's automatic tuning and that `0xFF10` has a special QNAME-compatibility path. It does **not** by itself prove that these values are emitted verbatim as DNS question QTYPEs, appear as answer RR types, or correspond to the human-readable labels ST/short-TXT/extended-ST. No private mapping is being added to the C carrier registry.

### 3.9 Private candidate TYPE versus outgoing DNS QTYPE in the limited probe path

The serialization boundary was traced from the automatic-record attempt path:

```
slowdns.attemptRecord(candidate TYPE, EDNS, QNAME budget, ...)
  └─ DNSPacketConn.newLimitedDNSPacketConn(...)
       ├─ stores candidate TYPE in connection field +0x20
       ├─ creates limited-QNAME state at +0x40
       │    └─ state byte +0x11 = (QNAME wire budget > 60)
       └─ starts a sender worker
            └─ +0x40 present → sendShortTXTLoop
                 └─ sendShortTXT
                      └─ writeShortTXTQuery
                           ├─ byte +0x11 clear → shorttxt.buildBaseQuery/buildQuery
                           └─ byte +0x11 set   → writeExtendedSTQuery
                                                → BuildExtendedQuery
```

The calibration caller is now mapped as well: the Go function table identifies `measureSTCalibration` in `slowdns/calibration_st.go` (line 40–50), and its disassembly calls `attemptRecord` with the 16-bit value `0xFF10`. It then invokes `shortTXTCalibrationProof`. This establishes `0xFF10` as the explicit candidate used by this short-TXT calibration routine; it does not change the outgoing-question finding below.
 
`attemptCompatibleRecord` in `slowdns/shorttxt_extended.go` also checks for candidate `0xFF10`; when the supplied QNAME budget is greater than 60, and its additional state guards pass, it retries `attemptRecord` with a 60-octet budget. The same candidate therefore participates in the compatibility fallback around base versus extended short-TXT query limits.
 
Direct disassembly evidence:

- `attemptRecord` passes its 16-bit candidate into `newLimitedDNSPacketConn`. The constructor stores that input at offset `+0x20` in its DNS connection state.
- The constructor has a special `0xFF10` branch that invokes `fragmentUploadLimits` and prepares additional fragment-upload state. In the other branch it calls `dns.CompactRecord(candidate)` and may attach compact-record metadata at offset `+0x58`.
- The constructor creates a separate limits/config object at `+0x40`. Its byte `+0x11` is set from the comparison `QNAME wire budget > 60`. The config object also carries the computed per-record/QNAME limit metadata.
- The sender-worker dispatcher checks `conn+0x40` first: if non-null it selects `sendShortTXTLoop`; only when that field is null does it check `conn+0x58` for the CNAME sender, otherwise it selects the normal `sendLoop`.
- `sendShortTXTLoop` calls `sendShortTXT`, which divides the upload according to the configured limit and repeatedly invokes `writeShortTXTQuery`.
- `writeShortTXTQuery` reads the config byte `+0x11`: clear selects `buildBaseQuery`/ `buildQuery`; set selects `writeExtendedSTQuery`/ `BuildExtendedQuery`. Therefore, in this limited short-TXT attempt path the QNAME threshold changes the query builder, not the DNS QTYPE.
- The base and extended query recognizers both require a single DNS question with **QTYPE TXT (16) and QCLASS IN (1)**. This is consistent with the two builders being short-TXT/extended-TXT query forms. The private candidate stored at `+0x20` is not copied directly into this TXT question by the `writeShortTXTQuery` branch.
- Consequently, the `measureSTCalibration` → `attemptRecord` → `newLimitedDNSPacketConn` path uses candidate `0xFF10` for special fragment-upload configuration, but the actual query path is the TXT short-record sender. `attemptCompatibleRecord` uses the same candidate for a QNAME>60 compatibility retry. The candidate TYPE is a profile/planning input for these paths, not evidence that DNS packets carry QTYPE `0xFF10`.

A separate, conventional `DNSPacketConn.encodeDNSQuery` path behaves differently:

- It reads the stored 16-bit type at connection offset `+0x20`.
- If that value is `0xFF0A`, it calls `compactQuery`; otherwise it goes to the ordinary DNS question writer.
- `compactQuery` contains translations `0xFF12 → 48`, `0xFF10 → 16`, and `0xFF0A → 10`, then passes the resulting 16-bit value to `dns.writeDNSQuestion`.
- `dns.writeDNSQuestion` byte-swaps the 16-bit input before writing the two DNS Question QTYPE octets.
- The only direct static call to `compactQuery` found in the inspected function table/disassembly is the `0xFF0A` branch inside `encodeDNSQuery`. Thus, the reachable mapping demonstrated by that particular call site is `0xFF0A → QTYPE 10 (NULL)`. The `0xFF12 → 48` and `0xFF10 → 16` branches exist in the helper but are **not proven reachable** from this call site or from the limited short-TXT attempt flow.

This separates three things that must not be conflated:

1. An internal/private TYPE candidate used by automatic tuning and transport-limit planning.
2. The selected packet-writing path (short-TXT, compact-record or ordinary DNS sender).
3. The actual 16-bit QTYPE encoded into a DNS Question.

The automatic limited short-TXT path proves that a private candidate can control the first two without appearing verbatim as the DNS Question QTYPE. Other sender paths must be traced independently before assigning a wire mapping to a private candidate.

### 3.10 Decoded short-TXT response delivery and optional calibration evidence

The receive and packet-delivery paths are distinct:

```
DNSPacketConn.receiveShortTXT
  ├─ require one DNS question and a response message
  ├─ select ParseQuery or ParseExtendedQuery from short-TXT config bit 0x11
  ├─ derive EDNS tier from byte-12 nibbles
  └─ attempt dns.DecodeAnswers
       ├─ decode succeeds, tier 0
       │    ├─ observeSTQueryReply
       │    └─ queueShortTXTPackets
       ├─ decode succeeds, tier nonzero
       │    ├─ validate consecutive 16-bit BigEndian segments (min 24 bytes)
       │    └─ nonblocking response event
       └─ decode fails, tier nonzero
            └─ nonblocking error response event
                 └─ sendShortTXTLoop / handleShortTXTReply
                      └─ correlate pending shortTXTWindow entry
                           └─ queueShortTXTPackets
                                └─ nextPacket
                                     └─ optional calibrationResponseEvidence.observe
                                     └─ QueuePacketConn.QueueIncoming
                                          └─ QueuePacketConn.ReadFrom
                                               └─ UDPSession.defaultReadLoop
                                                    └─ packetInput / KCP.Input
```

#### Length-prefixed packet delivery

- `queueShortTXTPackets` repeatedly calls `slowdns.nextPacket` over the decoded short-TXT byte stream. `nextPacket` reads its two-byte length through `encoding/binary.Read` using the `encoding/binary.BigEndian` interface, allocates a buffer for that declared body, then reads the body with `io.ReadAtLeast`. The ByteOrder interface is confirmed by the relocation table at `0x278d310`: its method entries resolve to `encoding/binary.(*bigEndian).PutUint16/PutUint32/PutUint64`, `String`, and `Uint16/Uint32/Uint64`. The binary.Read call is at `nextPacket+0x48` (PC `0x1c932f8`).
- The returned slice is one body at a time; `nextPacket` does not parse or remove a 24-byte `0x51` header. Each successfully extracted body is handed to the attempt's `turbotunnel.QueuePacketConn.QueueIncoming` as one packet. `QueuePacketConn.ReadFrom` returns one queued body as one packet read.
- The same packet connection is passed to `kcp-go.NewConn2` by `authenticateAutomatic`. Therefore, in this path, **one big-endian-16-bit-length-prefixed body extracted by `nextPacket` is one datagram presented to KCP**. This identifies the packet boundary at the KCP input; it does not decode the KCP header, prove a particular KCP control/data flag, or reveal the application payload carried inside KCP.

#### QueuePacketConn-to-KCP boundary and KCP stream mode

The packet adapter and KCP layer were traced separately to avoid conflating the ST envelope's fragment count/index with KCP segmentation:

- `QueuePacketConn.ReadFrom` removes and copies **one queued body per call**. The adapter does not concatenate multiple queue entries. Its type does not implement the vectorized batch-read interface checked by `UDPSession.readLoop`, so this session uses `UDPSession.defaultReadLoop`.
- `defaultReadLoop` allocates a 1500-byte packet buffer, calls the `net.PacketConn.ReadFrom` interface once, checks the returned size, then calls `UDPSession.packetInput` once for that read. `packetInput` processes the transport packet and reaches `UDPSession.kcpInput`; on the non-FEC path, `kcpInput` passes the payload to `KCP.Input`.
- One KCP input packet may contain **multiple KCP segments**. `KCP.Input` walks the supplied input buffer by each segment's encoded length and processes successive headers/payloads. Therefore the outer one-queued-body → one-ReadFrom → one-packetInput boundary does not imply one outer body equals one KCP segment.
- The automatic path calls `configureClientKCP` immediately after `kcp-go.NewConn2`. `configureClientKCP` invokes `UDPSession.SetStreamMode(true)`, which writes the KCP stream flag at KCP offset `+0x6c`. The ordinary `slowdns.run` path also calls this same configuration function. In the `0xFF10` path, a later candidate-specific `SetACKNoDelay(false)` changes ACK scheduling but does not clear stream mode.
- `KCP.Send` reads the stream flag. When it is enabled, it first attempts to append new bytes to the last queued send segment if that segment has available MSS capacity; for newly queued segments it writes KCP `frg=0`. When stream mode is disabled, it writes the remaining-segment count (decrementing toward zero) into `frg` for message fragmentation. This establishes the local **outbound** KCP stream-mode behavior.
- The receive side does not use the local stream flag to choose its grouping. `UDPSession.Read` calls `KCP.PeekSize` and then `KCP.Recv`. Both inspect the incoming KCP `frg` byte: if the first queued segment has `frg=0`, the readable unit is that segment; if it has nonzero `frg`, the code waits until the sequence through a terminal `frg=0` segment is queued and combines those KCP segments into one read. Thus inbound KCP message reassembly is driven by the **peer's on-wire KCP frg values**, not by Engine A's local `SetStreamMode(true)` call.
- No ST-level reassembly keyed by byte-12 count/index was found between `handleShortTXTReply`, `queueShortTXTPackets` and the KCP input adapter. That does not rule out fragment assembly on the server or at a higher layer; it only establishes that this client receive path queues each extracted body independently and leaves KCP segment handling to KCP.

The three independent boundaries are therefore: ST envelope/count-index validation; two-byte length-prefixed extraction of each KCP datagram; and the KCP segment/`frg` rules within that datagram.

#### Separate receive-side length validation branch

A different branch inside `receiveShortTXT` walks a byte slice as consecutive **two-byte big-endian length-prefixed segments**:

- The ARM64 code loads a 16-bit value and applies `REV16`, establishing big-endian interpretation.
- Each declared segment body must be at least **24 bytes**.
- The declared length must fit in the bytes remaining after its two-byte prefix; the loop advances by prefix plus declared body length and validates the next segment.
- The branch is selected after the configured parser succeeds and the DNS response is decoded. The parser is selected from the short-TXT config object at `DNSPacketConn+0x40`: byte `+0x11` bit 0 set calls `internal/shorttxt.ParseExtendedQuery`; bit 0 clear calls `internal/shorttxt.ParseQuery`.
- The selector is derived from envelope byte 12. When its high nibble is zero, the low nibble indexes the four-entry table at `0x27dc2a0` containing **0, 768, 1024 and 1232**; values outside 0–3 clear the local tier selector. `dns.DecodeAnswers` is still attempted on the ordinary-answer branch at all tiers. A successful tier-0 decode takes the direct `observeSTQueryReply` → `queueShortTXTPackets` path. A successful nonzero-tier decode instead runs the complete two-byte BigEndian segment validator (each body ≥24 bytes and within the remaining stream) and then non-blockingly emits a structured event on the channel at short-TXT config offset +8. An ordinary-decode-error branch also emits a structured event when the tier is nonzero, but does not take that successful-decode segment-validation branch; tier-zero decode failure does not enter either event route.
- This maps the **low/second nibble as an EDNS-tier index** only when the high nibble is zero. The nonzero table entries identify a nonzero EDNS calibration tier; they do not by themselves bypass `dns.DecodeAnswers` or unconditionally select the segment validator. The latter runs after successful ordinary decoding; decode errors use a separate event path. The `0x51` observer below is not the trigger and is not a mandatory packet header.
- When the high nibble is nonzero, byte 12 is in fragment mode: high nibble = fragment count (1–12), low nibble = zero-based fragment index, and low must be strictly less than high. The validator tests index+1==count to identify the final fragment. For multi-fragment receive validation, each non-final payload must be exactly the QNAME-derived payload capacity and at least 8 bytes; the final payload must exactly equal its QNAME-derived capacity and that capacity must be ≤8 bytes. The base and extended modes apply aggregate budgets 95 and 256, respectively, with count-dependent remaining-budget checks. This follows from the wrapper/helper comparisons, not only from the nibble-field interpretation. `ParseQuery` uses the shared validator with size argument **95**; `ParseExtendedQuery` uses **256**. Fragment ordering/reassembly behavior beyond these per-fragment checks remains unverified.

#### Optional 0x51 calibration/evidence observer

- `newLimitedDNSPacketConn` allocates a `calibrationResponseEvidence` object only when its short-TXT mode flag is set, then stores the object pointer at `DNSPacketConn+0x48`. Its connection-local mode flag is stored separately at `DNSPacketConn+0x50`. `attemptRecord` also copies the caller-options byte `+0x62` into `automaticSession+0x50`; the post-Noise branch in `authenticateAutomatic` reads this latter field, not `DNSPacketConn+0x50`. In the traced limited-attempt construction, both fields are derived from the same caller option, but they belong to different objects and must not be conflated. The observer is attached by the short-TXT connection constructor, not installed as a function-valued callback.
- `queueShortTXTPackets` checks whether the pointer at `DNSPacketConn+0x48` is non-nil. If present, it calls `(*calibrationResponseEvidence).observe` with each extracted body before queuing that body unchanged to `QueuePacketConn`.
- The observer checks the body's leading 32-bit size/correlation value against its stored atomic high-water value (the compared value is incremented by one), enforces a supplied accepted-evidence count bound, and scans candidate entries of at least **24 bytes**. Within each candidate entry it checks marker byte **0x51** at offset **4**, reads a little-endian 32-bit value at offset **20**, requires it to be nonzero, and verifies that the declared value fits after the 24-byte header. A matching observation increments the observer's atomic accepted-evidence count.
- This observer does **not** define packet framing, split the body into KCP datagrams, or rewrite the body delivered to KCP. It is also distinct from the `shortTXTProbeEvidence` ring used by `observeSTQueryReply` and `shortTXTCalibrationProof`: the latter proof reads the ring's high-water query-size measure and accepted EDNS value. In the recovered call graph, no read of `calibrationResponseEvidence`'s accepted count feeds `shortTXTCalibrationProof` or `calibrationQuality`; a link to final candidate ranking is **not established**.

The proven transport framing boundary is therefore the big-endian 16-bit length-prefixed body returned by `nextPacket` and enqueued as one `QueuePacketConn` packet for KCP. The separate parser-result branch validates big-endian-16-bit-length-prefixed segments of at least 24 bytes. The `0x51`/24-byte structure is optional calibration-evidence inspection only. None of these findings completes the inner short-TXT response codec or maps KCP payload fields to application semantics.

### 3.11 Automatic authentication after a short-TXT candidate is selected

The native function `slowdns.authenticateAutomatic` was traced through its Go function-table range:

- It reads the configured 16-bit carrier/profile value from the active DNS connection. A zero value is normalized to TXT QTYPE 16 before proceeding.
- For candidate `0xFF10`, it invokes `github.com/xtaci/kcp-go/v5.(*UDPSession).SetACKNoDelay(false)`. This is a candidate-specific KCP setting applied before Noise session setup.
- It then invokes `automaticSession.openNoise`. The code path therefore connects the selected DNS transport profile to a Noise NK authentication stage rather than treating a DNS response alone as an authenticated tunnel.
- `automaticSession.openNoise` has a candidate-specific constructor selector. `authenticateAutomatic` compares the configured candidate with `0xFF10` and passes that boolean into `openNoise`. For `0xFF10`, bit 0 of `automaticSession+0x50` selects `noise.NewShortTXTClient` when set, or `noise.NewShortTXTCalibrationClient` when clear. Both constructors converge on the shared `newClientWithAuth` / Noise socket setup. Crucially, `authenticateAutomatic` reads the **same `automaticSession+0x50` bit again after `openNoise` returns**: bit clear calls `newClientMultiplexer` (and therefore `smux.Client`) over the Noise connection; bit set takes the special post-Noise state/callback branch and skips `newClientMultiplexer` in this function. The source byte is traced: `attemptRecord` copies caller-options byte `+0x62` into `automaticSession+0x50`. `measureCalibrationRecord` and `measureSTCalibration` explicitly set aggregate byte `+0x62` to 1; the inspected `startConfiguredSessionsOptions` path zero-initializes the aggregate and `configureRecord` does not write that byte. The semantic field name remains unknown. `newLimitedDNSPacketConn` separately stores the corresponding connection-local flag at `DNSPacketConn+0x50`; that field is not the receiver field read by `authenticateAutomatic` after Noise. `noise.NewShortTXTClient` uses the fixed byte string `dnstt-txt-short/1` or `dnstt-txt-short/1/bond` (the latter selected by a separate boolean input to that constructor). `noise.NewShortTXTCalibrationClient` uses `dnstt-calibration/1` concatenated with a caller-provided byte slice. The literal strings and dataflow do not establish the complete Noise prologue or application protocol.
- After `openNoise` returns, `authenticateAutomatic` tests bit 0 of the same `automaticSession+0x50` field used by `openNoise` to select the Noise constructor. Bit clear constructs the ordinary client multiplexer through `newClientMultiplexer`; bit set performs the separate state/callback path and skips mux construction in this function. The complete callback target and polling state transitions remain unresolved.
- On the exact recovered 8.0.22 Patch 2 (934) `libaio.so` (SHA-256 `28f0452a88d0e92619bce6ff83da9e87e11a954243311b6497e705ae8e5cfa0e`), a repeat scan of both the native strings and parsed Go function table did **not** find `DNSPacketConn.startAuthenticatedShortTXTPolling`, `shortTXTWindow`, `pollShortTXT`, `sendShortTXTLoop`, or a matching `internal/shorttxt` package. Do not attribute the later 8.1.22 short-TXT polling subsystem to this 934 binary. See §3.26 for the version comparison and its bounded-negative scope.

This establishes the order **candidate transport setup → KCP configuration → Noise NK open → short-TXT-specific post-authentication branch**. It does not yet give the full authenticated-polling wire format.

### 3.12 EDNS probe scheduler and bounded sample accounting

The separate `shortTXTEDNS` object maintains a current tier, outstanding-probe state, sample counters and an accepted-candidate state. The four tier values are **0, 768, 1024 and 1232**, with the current tier index stored at object offset `+0x18`.

- `pollTier` returns zero when its enable argument is clear, the scheduler is disabled, a probe is already outstanding, or the tier-zero cooldown is still active. Otherwise, before a candidate is accepted, it returns the table value for the current tier (initializing the current tier from the configured initial tier when needed). Once an accepted candidate is stored at `+0x30`, `pollTier` returns that candidate for seven calls; the eighth call resets its burst counter at `+0x48` and returns zero.
- `sent` acts only for a nonzero candidate while no accepted candidate is stored at `+0x30`. It increments the probe counter at `+0x20`, marks a probe outstanding at `+0x50`, and passes **20,000,000 ns (20 ms)** to its timer helper when the pointer at `+0x08` is non-nil, or **125,000,000 ns (125 ms)** when it is nil. The disassembly proves the durations and state changes, not the higher-level reason for the two cases.
- `observe` ignores a zero candidate, delegates to `observeAccepted` once `+0x30` is populated, and otherwise requires an outstanding probe plus an exact match between the returned candidate and the table value selected by `+0x18`. It clears the outstanding flag at `+0x50` after that match. The successful tier-sample gate requires status flag `x4.bit0=0`, `x3.bit0=1`, measurement `x2 > min(previous-tier table value, 512)`, and `x2 ≤ current candidate`. The flag meanings are not recovered and are intentionally left unnamed. Each qualifying sample increments the counter at `+0x28`; when its prior value is 1 (the second qualifying sample), the current candidate is stored at `+0x30` and written to `shortTXTProbeEvidence.setEDNS`. Thus two qualifying observations establish the accepted candidate; this is a calibration decision, not authentication.
- The probe counter at `+0x20` is incremented by `sent`. In the observed return branch, when the optional pointer at `+0x08` is non-nil and both status low bits are clear, the counter is decremented (subject to the separate bounded counter at `+0x10`). If the counter at `+0x20` reaches **4** on the non-acceptance branch, `observe` decrements the current tier and clears the `+0x20` and `+0x10` counters. This is a state-counter threshold; without stronger field semantics it should not be relabeled as exactly four DNS failures. When the tier falls from index 1 to index 0, a **4,000,000,000 ns (4 s)** cooldown timer is scheduled.
- After `+0x30` is set, `observeAccepted` only processes a sample whose candidate equals the stored candidate. Its stable-sample branch requires `x4.bit0=0`, `x3.bit0=1`, `x2>512`, and `x2≤candidate`; that branch clears the follow-up failure and attempt counters at `+0x38` and `+0x40`. Other samples increment the total attempt counter at `+0x40`; samples with `x4.bit0=1` also increment the flagged-failure counter at `+0x38`. The evaluation/completion path is entered at **3 flagged failures** or **32 total attempts**—not at three accepted samples. The semantic names of the two status flags and the exact evaluation policy remain unresolved.
- These scheduler counters are distinct from `shortTXTProbeEvidence` (query/reply size-correlation), `shortTXTWindow` (pending-poll correlation/retry timing), and the optional `calibrationResponseEvidence` marker observer. None is a Noise authentication threshold.

This maps the bounded EDNS tier scheduler and candidate-acceptance gates while leaving the flag names, full tier-selection policy and later candidate-evaluation outcome open.

### 3.13 Poll construction and send path

The Go function table contains concrete code ranges for both `DNSPacketConn.pollShortTXT` and `DNSPacketConn.writeShortTXTPoll` (they are not merely string-table names). Their disassembly establishes this path:

```
pollShortTXT
  ├─ shortTXTWindow.wait
  ├─ shortTXTEDNS.pollTier
  ├─ newShortTXTQuery
  ├─ writeShortTXTPoll
  └─ shortTXTWindow.sentPoll
```

Direct observations:

- `pollShortTXT` waits on the short-TXT window first. It then asks `shortTXTEDNS.pollTier` for the current probe/tier state, creates a poll-query object with `newShortTXTQuery`, calls `writeShortTXTPoll`, and records the sent poll with `shortTXTWindow.sentPoll`.
- The `pollTier` return value is selected from a four-entry static table whose exact 64-bit values are **0, 768, 1024 and 1232**. The same value is passed by `pollShortTXT` as the EDNS argument to `writeShortTXTPoll`; its base builder forwards that value to `internal/shorttxt.buildQueryWithEDNS`. That helper validates the value against the same four-entry EDNS candidate table and, for a nonzero accepted value, writes it as the OPT record's 16-bit CLASS (UDP payload size). A zero value selects the no-OPT case. Therefore the 64-bit field later saved in the poll-window entry is the selected EDNS UDP payload size, carried in a 64-bit Go/ABI slot; it is not a random token or cryptographic authenticator.
- `newShortTXTQuery` allocates a four-byte local buffer and fills it with `crypto/rand.Read`. It splits the four random bytes into two 16-bit words, applies `REV16` to each, and places them in the first and third positions of the three-field correlation key. Separately, it increments a 16-bit counter at `DNSPacketConn+0x38`; that value is the middle key field. Thus, the key shape is **random16-A | per-connection counter16 | random16-B**. Both the data-send and poll call paths invoke this query constructor. These are random correlation identifiers plus a counter; no cryptographic authentication role is established by their generation.
- When a short-TXT limits/config object is present and its extended-mode flag is clear, `writeShortTXTPoll` calls `internal/shorttxt.buildQueryWithEDNS`. That helper calls the base short-TXT query builder with the short-TXT QNAME limit and then appends an OPT record when EDNS is enabled: TYPE 41, root owner, CLASS equal to the requested EDNS UDP payload size, zero TTL and RDLENGTH zero.
- When the same config object's extended-mode flag is set, `writeShortTXTPoll` delegates to `DNSPacketConn.writeExtendedSTQuery`. When the short-TXT config argument is absent, it uses `newShortTXTQuery` to produce the ordinary poll-query representation.
- Both builder branches are part of the short-TXT poll writer; this does not establish a new DNS QTYPE. The base short-TXT parser and extended parser still require TXT QTYPE 16 / QCLASS IN.
- The selected poll builder returns data to a connection writer callback stored at offset `+0x48`; this is the actual packet write handoff. The disassembly does not decode the opaque callback object's higher-level type.

This confirms that short-TXT data writes and short-TXT polls share the base-versus-extended QNAME mode choice, and that EDNS is carried as an optional OPT record on the base poll path. The poll-window tuple's EDNS-size field is now identified; the first and third 16-bit correlation inputs still have no recovered protocol names. No separate poll QTYPE is established.

### 3.14 Short-TXT poll window, retry interval and receive bookkeeping

The separate `shortTXTWindow` object is used around the short-TXT send/reply path. `pollShortTXT` calls `shortTXTWindow.wait` before preparing each poll; `wait` invokes `expire` for pending-map maintenance and then consults `shortTXTEDNS.probeWait`. The structured-reply handler is a separate path: after a matched tuple/tier it queues decoded packet bodies and calls `shortTXTWindow.receive` to update response timing and the EDNS eligibility deadline.

Directly observed from the ARM64 disassembly:

- `wait` first calls `expire`, then consults `shortTXTEDNS.probeWait`. The EDNS probe wait state and the short-TXT packet/poll window are separate state objects.
- `sentPacket` initializes the window interval field at offset `+0x18` to **100,000,000 ns (100 ms)** and records time state. The exact relationship between this initial interval and every packet class is not established.
- `sentPoll` calls `shortTXTEDNS.sent` before branching on the `writeShortTXTPoll` error interface. On a non-nil writer error (error itab in `x8`), it records the failure through `shortTXTEDNS.observe`, clears all 24 bytes of the EDNS deadline at `+0x38..+0x4f`, doubles the pacing interval at `+0x18` with a **2 s** cap, sets the next-poll deadline at `+0x20`, and returns without registering a pending key. On a nil writer error, it registers the pending key/value and initially computes an expiry/next-poll time using `clamp(4×EWMA(+0x10), 500 ms, 2 s)`. It then checks `now.Before(+0x38 deadline)`: while the EDNS deadline is still in the future, it schedules the next poll at **now+1 ms** without increasing `+0x18`; otherwise it doubles `+0x18` (cap **2 s**) and schedules the next poll using that interval. The successful/no-deadline path in the standard configured session therefore backs off from the 100 ms `sentPacket` interval toward 2 s; the EDNS-live path uses the separate 1 ms poll cadence.
- The window owns a map keyed by **three 16-bit values**. `pollShortTXT` supplies those key values to `sentPoll`: the middle value is the incrementing per-connection counter at `DNSPacketConn+0x38`, while the first and third are the two byte-swapped halves of a fresh four-byte `crypto/rand.Read` result generated by `newShortTXTQuery`. `handleShortTXTReply` carries the corresponding three 16-bit fields into the receive handler. On the flagged receive path, after a map hit, the incoming 64-bit value is compared with the entry's final 64-bit field at byte offset **48**; only an exact match proceeds to delete the entry and call `shortTXTEDNS.observe`. The 64-bit value is the selected EDNS UDP payload size from the fixed candidate set **0/768/1024/1232**, as independently established by the `pollTier` → `writeShortTXTPoll` → `buildQueryWithEDNS` data flow. This is a pending-poll correlation tuple, not a cryptographic authenticator.
- On the successful registration branch of `sentPoll`, the key is the three 16-bit correlation values. The **56-byte value layout** is now mapped as two Go `time.Time` values plus one qword: offsets **0–23** are the poll's send timestamp supplied by `pollShortTXT`; offsets **24–47** are the per-entry expiry timestamp, formed by `time.Time.Add`; offsets **48–55** hold the selected EDNS UDP payload size (0/768/1024/1232) in a 64-bit slot. The expiry timestamp also seeds the window's `+0x20` next-poll deadline before the later cadence adjustment. On a matched reply, `handleShortTXTReply` uses the stored send timestamp for elapsed-time measurement, checks the stored EDNS value against the response tier, and removes the matching entry. `expire` compares the second timestamp with `now` and deletes entries whose expiry has passed. This confirms that the map is a pending-poll correlation table containing send time, expiry and EDNS tier—not merely an opaque receive-history map.
- The window caches a candidate earliest-expiry `time.Time` at receiver offsets `+0x50`, `+0x58` and `+0x60`. `expire(now)` first compares `now` with this cached deadline. If it is still in the future, the scan is skipped. Once the cached deadline has elapsed, the function clears the cache, iterates the map, deletes entries whose per-entry deadline is no longer in the future, and recomputes the earliest deadline among entries that remain. This identifies the expiry/eviction mechanism more precisely than a generic timeout description.
- In `receive`, the time-difference sample produced by `time.Time.Sub` initializes a metric at receiver offset `+0x10`; subsequent samples update it as **(7 × previous + new sample) / 8**. The arithmetic is directly visible, but the source-level metric name and whether it represents RTT, queue age or another elapsed-time measure are not established.
- The `+0x08` adaptive field is updated AIMD-like: on an accepted correlated receive, it increments by one (maximum **64**) when the pre-removal pending-entry count reaches at least half the current field; when expiry processing reaches the no-live-entry path, it halves with a minimum of **4**. Its downstream use as a hard outbound in-flight cap remains unproven.
- `receive` may call `shortTXTEDNS.observe` on the accepted observation branch. The accepted correlated-event route is now directly confirmed: `handleShortTXTReply` calls `shortTXTWindow.receive` at PC `0x1c9f520` (target `0x1c9fd70`). The earlier contrary result came from function ranges calculated with `.text+0x100` instead of the verified `.text+0x50` base. Tier-zero successful replies still follow the separate `observeSTQueryReply` → packet-queue route.

### 3.14.1 Adaptive poll-window adjustment — newly confirmed

A follow-up disassembly pass of `(*shortTXTWindow).receive` and `(*shortTXTWindow).expire` clarifies the previously unexplained field at receiver offset `+0x08`:

- On the accepted correlated-receive path, the code has already removed the matching pending-map entry. It reads the remaining map length, adds one to reconstruct the number of pending entries immediately before that removal, and compares that value with the rounded-up half of the `+0x08` field. When the threshold is met, the field increases by one, capped at **64**.
- When expiry processing reaches the no-live-entry path, the same field is reduced to the rounded-up half of its previous value, with a lower bound of **4**.
- The paired increase/decrease rules are directly visible in the ARM64 instructions and are consistent with an **AIMD-like adaptive poll-window/concurrency controller**. The exact consumer that turns this value into a hard limit on outbound in-flight polls has not yet been located, so it must not be described as a proven send cap.
- This field is local scheduling state, not a DNS envelope field or a private QTYPE mapping. It does not resolve the response RDATA or fragmentation contract.

The cancellation callback is already separately mapped in §3.17: the attempt-context hook closes the attempt's `turbotunnel.QueuePacketConn` through `QueuePacketConn.closeWithError`, then invokes its captured cleanup callback. The new work here is specifically the receive/expiry adjustment rule, not a change to the timer interpretation.

### 3.15 Extended-ST unanswered-attempt watchdog

`stopUnansweredExtendedST` is called by `attemptRecord` immediately before `authenticateAutomatic`. Its name refers to the attempt watchdog; its callback does **not** launch `sendShortTXTLoop`.

- `attemptRecord` creates an **unbuffered** channel with `runtime.makechan` (capacity 0) and passes the same channel to `newLimitedDNSPacketConn` and `stopUnansweredExtendedST`. The limited short-TXT config stores it at config offset `+0x28`.
- `stopUnansweredExtendedST` receives the attempt's `context.CancelFunc` as its first argument, this channel as its second argument, and the timeout/duration as its third argument. It creates a `time.AfterFunc` timer. Its callback (`stopUnansweredExtendedST.func2`) performs a non-blocking receive (`runtime.selectnbrecv(nil, channel)`). If no receive is ready, it calls the captured `CancelFunc`; it does not call a loop method or start a goroutine.
- The timer delay is the supplied positive duration divided by three, capped at **2 seconds**. For a nonpositive duration it substitutes a **6-second** default before division/capping, yielding 2 seconds. The returned closure (`stopUnansweredExtendedST.func3`) calls `Timer.Stop`; `attemptRecord` invokes it immediately after `authenticateAutomatic` returns.
- The same config `+0x28` channel is closed by `DNSPacketConn.observeSTQueryReply` only on its qualified observer path: after a successfully decoded ordinary TXT answer reaches `observeSTQueryReply`, and when its two observed status conditions pass, the routine checks whether the channel is already closed/receivable and otherwise calls `runtime.closechan`. No channel send is required; a receive from the closed channel becomes ready. The non-blocking check avoids a second close.
- Consequently this timer is a **first-qualifying-ST-response watchdog during the authentication attempt**. If the expected observer-qualified reply has not closed the channel before the timer fires, the attempt context is cancelled. This is distinct from EDNS reply-event routing, the post-Noise authentication notification, and the 6-second context watchdog refresh described in §3.17.

### 3.16 Dedicated calibration/cache selection for the FF10 short-TXT profile

The caller relationship was traced through `selectCalibratedRecord`:

- `selectCalibratedRecord` checks its requested candidate TYPE. When it equals **`0xFF10`**, it branches to `selectCalibratedShortTXT`; other candidates follow the general calibrated-record path.
- `selectCalibratedShortTXT` builds a dedicated key using `shortTXTCalibrationKey`, acquires a per-key calibration gate through `acquireCalibration`, and checks the short-TXT calibration cache.
- The cache-hit path returns the stored calibrated result and runs the selected-calibration logging path.
- On a cache miss, the resolver path calls `resolveSTCalibration`; results are stored through `calibrationCache.putFor`. The selection function also has an explicit call to `fallbackShortTXTCalibration` for a fallback branch.
- `resolveSTCalibration` has a branch that sends an existing candidate pair through `testShortRecordPair`. When that path does not produce the selected result, another branch invokes `calibrateShortRecordPair`, which runs the bounded QNAME candidate search and pair measurement.
- The call graph therefore establishes that FF10 is a dedicated short-TXT calibrated-record candidate with its own cache/single-flight path. This selection result is not the same thing as a new DNS question QTYPE: the limited FF10 attempt still reaches `sendShortTXTLoop` and its base/extended TXT/IN query builders.

The exact fields included in `shortTXTCalibrationKey`, the complete return-struct semantics, and the precise condition that chooses the pair-test fast path versus a new search remain to be decoded. This section records the selection/caching control flow only.

### 3.17 Short-TXT loop startup, authentication notification, and timer separation

Four distinct mechanisms govern the short-TXT loop and its attempt lifetime. They must not be conflated:

1. **Loop startup by the connection constructor.** `newLimitedDNSPacketConn` launches two workers with `runtime.newproc`. `newLimitedDNSPacketConn.func1` starts the DNS receive loop (`recvLoop`). `newLimitedDNSPacketConn.func2` is the sender dispatcher: when `DNSPacketConn+0x40` (the short-TXT config pointer) is non-nil, it builds the `sendShortTXTLoop-fm` method-value wrapper and invokes it; otherwise it checks the CNAME state at `+0x58` and can start `sendCNAME`. Thus `sendShortTXTLoop` is started by the constructor worker, before `authenticateAutomatic`, not by `stopUnansweredExtendedST`.
2. **The already-running loop's event sources.** `sendShortTXTLoop` is a multi-event control loop, not merely a one-shot sender. Its select includes the initial/rearmed timer (100 ms at loop setup, on timer it calls `pollShortTXT`), the short-TXT reply-event channel at config `+0x08` (dispatch to `handleShortTXTReply`), `RemoteMap.SendQueue` (send queued packet data and update `shortTXTWindow.sentPacket`), the authentication notification channel described below, and the DNS connection queue/shutdown channel at `DNSPacketConn+0x60`.
3. **Post-Noise authentication notification (8.1.22 (955) only; not found in the exact 8.0.22 (934) strings/function table).** When caller-options byte `+0x62` is set, `attemptRecord` allocates the `shortTXTProbeEvidence` object and creates its first-field channel with `runtime.makechan` at capacity 0 (unbuffered). It passes that object pointer to `newLimitedDNSPacketConn`, which stores it at config `+0x30`; its first qword (`shortTXTProbeEvidence+0x00`) is the authentication-notification channel. When option byte `+0x62` is clear, this evidence object/channel is nil and the corresponding loop select case is disabled. In the 8.1.22 (955) binary, the inlined `startAuthenticatedShortTXTPolling` body in `authenticateAutomatic` atomically marks the config `authenticated` flag and closes this first-field channel if non-nil after the relevant post-Noise branch succeeds. `sendShortTXTLoop` selects on the same channel. Its receive case calls `time.Now()` and `time.Time.Add(300 ms)`, but the returned fields are only spilled to stack temporaries and are not read again in that function; this calculation is **not** proven to install a 300 ms timer/deadline. The actual authenticated EDNS gate is mapped in §3.24. This channel is not config `+0x08` (EDNS reply events) and not config `+0x28` (the first-response watchdog).
4. **Two independent attempt watchdogs.** The first-response watchdog at config `+0x28` is `stopUnansweredExtendedST`, fully described in §3.15; it is satisfied by `observeSTQueryReply` closing that channel on a qualifying decoded answer. Separately, `attemptRecord` arms a context watchdog with the supplied positive timeout or a 6-second default. On the bit-set short-TXT path, it stores a closure at `DNSPacketConn+0x80`; after `openNoise` returns, `authenticateAutomatic` invokes it, and `attemptRecord.func1` resets the context watchdog to **6 seconds**. If that watchdog later fires, the context cancellation hook (`attemptRecord.func2`) closes the attempt's `QueuePacketConn` and invokes its captured cleanup callback. The `+0x80` closure does not start the loop or send a DNS poll.

Version qualification: the earlier note that 8.0.22 Patch 2 (934) retained this method name in native string/type metadata could not be reproduced against the exact recovered 934 `libaio.so` SHA-256 `28f0452a88d0e92619bce6ff83da9e87e11a954243311b6497e705ae8e5cfa0e`. A fresh strings scan and a Go 1.23 `debug/gosym` parse of its Go 1.26.8 `.gopclntab` found no matching `shortTXT`/`internal/shorttxt` names. The distinct 8.1.22 (955) arm64 library exposes two inline-tree entries for `(*DNSPacketConn).startAuthenticatedShortTXTPolling` inside `authenticateAutomatic` (parent offsets `0x1ac` and `0x270`; PCs `0x1c8324c` and `0x1c83310`). Both entries use the same `automaticSession` receiver and are mutually exclusive branch outcomes, not two sessions. The inlined body marks the short-TXT config's atomic `authenticated` flag and closes its optional authentication-notification channel. See §§3.24 and 3.26. Treat this subsystem as a 955-specific finding unless independent evidence shows an equivalent differently named implementation in 934.

### 3.24 Inlined authenticated polling activation and EDNS eligibility gate (8.1.22 build)

This follow-up uses a separately recovered Engine A APKM: **HTTP Custom 8.1.22 (955)**. Its arm64 `libaio.so` SHA-256 is `83755753ad69c4c2bebef9c8daf532aa9060e0b69523cfd8d771a3a95d49012a`; the input APKM SHA-256 is `564ac41154414a0124e4add25b3236baac57c9aadc3d123379f3afeeb19db9ad`. This is not the earlier 8.0.22 Patch 2 (934) binary, so the findings below are explicitly build-scoped.

The missing method body is explained by Go inline metadata in the 8.1.22 binary:

- The inline tree for `authenticateAutomatic` contains two entries named `(*DNSPacketConn).startAuthenticatedShortTXTPolling`: parent offsets `0x1ac` and `0x270`, with corresponding PCs `0x1c8324c` and `0x1c83310`. The body is inlined rather than emitted as a standalone function range.
- Both inline entries use the **same `automaticSession` receiver**. They are mutually exclusive success branches, not two different sessions. The bit-set branch runs after `openNoise` succeeds on the direct short-TXT path. The bit-clear branch runs after the normal `newClientMultiplexer`/`smux.Client` setup succeeds.
- The inlined body follows `automaticSession+0x10` to its `DNSPacketConn`, then `DNSPacketConn+0x40` to the short-TXT config. It atomically stores `true` into the config's `authenticated` field at config offset `+0x00`. If config `+0x30` points to `shortTXTProbeEvidence` and its first-field auth channel is non-nil, it closes that channel. Thus both successful post-Noise branches mark the same short-TXT config authenticated; the channel close is conditional on the calibration/probe evidence object being present.
- The auth channel is created by `attemptRecord` only when caller-options byte `+0x62` is set. It is unbuffered (`runtime.makechan`, capacity 0), stored as `shortTXTProbeEvidence+0x00`, and the evidence object is attached to the short-TXT config at `+0x30`. When `+0x62` is clear, the evidence object and auth channel are nil, so the select case is disabled.
- `newLimitedDNSPacketConn.func2` starts `sendShortTXTLoop` at construction, before `authenticateAutomatic`. The loop is already alive when the inlined body stores `authenticated` and closes the optional channel. Consequently, the symbol name `startAuthenticatedShortTXTPolling` is not evidence that this body creates or launches the loop: in the inspected 8.1.22 body it performs the authenticated-state store and optional channel notification only. The receive case in `sendShortTXTLoop` computes `time.Now().Add(300 ms)`, but in this build the returned `time.Time` fields are only spilled to stack temporaries and not read again in that function. Do not interpret this `Add(300 ms)` as a timer reset or first-poll delay.

The 8.1.22 `pollShortTXT` code shows the operational effect of the authenticated state:

- It first invokes `shortTXTWindow.wait(now)` and returns early if the window still requires waiting.
- It then calculates an EDNS permission boolean: **`allowEDNS = authenticated && (now < shortTXTWindow+0x38 || shortTXTProbeEvidence != nil)`**. The first term is the atomic config `authenticated` flag. The second term is true either while the temporary deadline at window `+0x38` has not elapsed or while the optional evidence object is present.
- This boolean is passed into `shortTXTEDNS.pollTier`. If false, `pollTier` immediately returns tier **0**. If true, the adaptive scheduler can return its current tier value from **0, 768, 1024 or 1232**. The caller then continues through `newShortTXTQuery` → `writeShortTXTPoll` → `shortTXTWindow.sentPoll`; the false case selects a tier-0 poll rather than returning from `pollShortTXT`. Therefore `authenticated` gates permission to use a **nonzero EDNS UDP size**, not whether the poll loop runs or whether a tier-0 poll can be sent. It does not add a new QTYPE or modify the TXT/IN question format.

**Interpretation for this build:** the name `startAuthenticatedShortTXTPolling` describes an authentication transition associated with the already-running short-TXT poller, not the goroutine start. The poller begins at DNS connection construction. Before the authenticated flag is set, a polling turn that passes `shortTXTWindow.wait` can still construct/send a tier-0 TXT poll; authentication plus the evidence/deadline condition is required only to let `pollTier` choose a nonzero EDNS size. The `shortTXTProbeEvidence` channel is an optional notification to the calibration/probe select path, not the trigger that creates the poll loop.

The `+0x62` caller option creates two distinct eligibility policies once `authenticated=true`:

- **Standard configured FF10 pool path (`+0x62=0`):** `shortTXTProbeEvidence` is nil, so `allowEDNS` can be true only while `now < shortTXTWindow+0x38`. A matching receive refreshes that finite window; once it expires, EDNS tier falls back to zero until another qualifying receive refreshes it.
- **Calibration-measurement path (`+0x62=1`):** `attemptRecord` allocates and attaches `shortTXTProbeEvidence`, so the second condition (`evidence != nil`) stays true for the lifetime of that attempt. After the authenticated flag is set, this path does not depend on the finite `+0x38` deadline to permit a nonzero EDNS tier. The calibration helpers later close the temporary session after the measurement.

This is a direct consequence of the combined option-byte propagation, evidence-object allocation and `pollShortTXT` condition; it is a difference in EDNS eligibility policy, not a different QTYPE.

The timestamp at `shortTXTWindow+0x38` is now mapped from its writers and consumer:

- `shortTXTWindow.receive`, after a successfully correlated pending-poll reply, updates the duration EWMA stored at window `+0x10` using `(7×old + sample)/8` (with the first sample initializing the field).
- It calculates a bounded interval `clamp(3×EWMA, 300 ms, 1 s)`, adds that interval to the receive time, and stores the resulting `time.Time` deadline at window `+0x38`.
- `shortTXTWindow.receive` writes the complete 24-byte `time.Time` deadline at window `+0x38..+0x4f`: the first two words are stored at PC `0x1c9fff8`, and the location pointer (third word) at PC `0x1ca0014`.
- `shortTXTWindow.sentPoll` receives the result of `writeShortTXTPoll` as a Go `error` interface. If that error is non-nil (the interface itab at x8 is nonzero; test at PC `0x1c9f9ac`), it enters the error path, calls `shortTXTEDNS.observe` with the failure state, and clears the entire 24-byte `time.Time` at `+0x38..+0x4f`: first two words at PC `0x1c9f9d8`, final pointer word at PC `0x1c9f9f4`. On a nil writer error, this clearing branch is skipped. `shortTXTWindow.expire` does not clear this deadline; it maintains the separate cached earliest pending-map expiry at `+0x50..+0x67` and scans/deletes expired entries. Thus `+0x48` is not a separate window field: it is the third word (`loc` pointer) of the `time.Time` beginning at `+0x38`.

These observations resolve the inline method's body and the EDNS gating state machine for 8.1.22 (955). They do **not** prove a complete server-side ST contract, the semantic meaning of every auth/evidence field, or that the same inlining/call behavior exists in 8.0.22 (934). The latter requires its exact native library or a comparable captured exchange.

### 3.25 Combined polling, authentication, response and calibration state map

This section combines the already mapped call paths to keep similarly named signals separate. It does not add a new wire-format claim.

| Mechanism | Storage / producer | Consumer and effect | What it does not prove |
|---|---|---|---|
| Poll-loop lifetime | `newLimitedDNSPacketConn.func2` starts `sendShortTXTLoop` when the short-TXT config pointer exists. | The loop selects among its timer, reply-event channel, packet send queue, optional auth channel and connection shutdown. Timer expiry calls `pollShortTXT`. | Authentication does not create or launch this loop. |
| Post-Noise authenticated state | In 8.1.22 (955), the inlined body in `authenticateAutomatic` sets config `authenticated=true`. If the optional `shortTXTProbeEvidence` object exists, the body closes its first-field channel at object offset `+0x00`. | `pollShortTXT` uses the atomic flag in its nonzero-EDNS permission expression. The loop also selects on the optional channel. | The channel is not the reply-event channel and not the first-response watchdog. The loop's receive case computes `Now()+300 ms`, but the returned `time.Time` is not reused in that case; no timer reset/deadline effect is proven. |
| Pending EDNS poll correlation | `pollShortTXT` registers a three-u16 key plus selected EDNS size in `shortTXTWindow.sentPoll`. Nonzero-tier receive branches can send structured events through config channel `+0x08`. | `sendShortTXTLoop` dispatches those events to `handleShortTXTReply`; after tuple/tier validation the handler calls `queueShortTXTPackets` and `shortTXTWindow.receive` (PC `0x1c9f520`), which updates the EWMA and deadline. `pollShortTXT` separately calls `shortTXTWindow.wait`, which calls `expire` to maintain pending-map expiry. | This is correlation/scheduling state, not Noise authentication or a cryptographic authenticator; the ordinary tier-zero receive route remains separate. |
| First qualifying ordinary response watchdog | `attemptRecord` supplies an unbuffered channel stored at short-TXT config `+0x28`; `observeSTQueryReply` closes it only when its two observed status conditions pass. | `stopUnansweredExtendedST` installs a timer whose callback performs a non-blocking receive. If the channel is still open, it cancels the attempt context. The delay is positive timeout / 3, capped at 2 s; the default 6 s also produces 2 s. The stop closure is called immediately after `authenticateAutomatic` returns. | It does not call `sendShortTXTLoop`, launch a worker, or represent the post-Noise auth notification. |
| Calibration query/answer evidence | When caller-options byte `+0x62=1`, `attemptRecord` attaches `shortTXTProbeEvidence`. Its sent ring begins at `+0x10), with summary fields at `+0x410) and `+0x418). | `writeSTWire.sent` records query tuple/size; `observeSTQueryReply` can acknowledge a matching record. `shortTXTCalibrationProof` reads the maximum matched size and stored EDNS-related setting. | This ring is measurement evidence, not proof of Noise authentication. The optional auth channel is another field in the same object, not the ring itself. |
| Optional response-body observer | `calibrationResponseEvidence` is separately allocated at `DNSPacketConn+0x48) when the connection-local short-TXT mode flag is enabled. | `queueShortTXTPackets` invokes its `0x51)/24-byte observer on each extracted body before queuing the body unchanged to KCP. | Its bounded accepted count has no recovered consumer in `shortTXTCalibrationProof` or `calibrationQuality`; it is not the packet framer. |
| Attempt-context watchdog | `attemptRecord` creates a separate context timer; the closure at `DNSPacketConn+0x80) resets it to 6 s after `openNoise` returns. | Expiry cancels the context; the context cancellation hook closes the `QueuePacketConn` and invokes cleanup. | It is distinct from the first-response timer at config `+0x28` and from the 300 ms arithmetic in the auth-channel select case. |

#### Option-path consequences (8.1.22 evidence unless stated otherwise)

- **Standard configured FF10 pool path, caller-options `+0x62=0`:** the optional `shortTXTProbeEvidence` object/channel is nil. The Noise constructor is `NewShortTXTCalibrationClient`; the successful bit-clear post-Noise branch creates `smux.Client`. The config is marked authenticated, but the persistent evidence-object override is absent. The documented EDNS gate therefore depends on the temporary `shortTXTWindow+0x38` condition.
- **Calibration measurement path, caller-options `+0x62=1`:** the evidence object and auth channel exist. The Noise constructor is `NewShortTXTClient`; the bit-set post-Noise branch skips `newClientMultiplexer` inside `authenticateAutomatic`. After authentication, the non-nil evidence pointer satisfies the second EDNS-gate condition for the attempt lifetime. The measurement helper reads `shortTXTCalibrationProof` and then closes the temporary session.

These are different measurement/session paths; the bit-set calibration branch must not be used as evidence that the ordinary configured long-lived path skips smux.

#### Receive-path split and EDNS bootstrap cycle

The receive dispatcher currently has three documented outcomes:

1. **Successful tier-0 ordinary TXT answer:** `dns.DecodeAnswers` succeeds, then the path calls `observeSTQueryReply` and directly queues the decoded packet bodies.
2. **Successful nonzero-tier ordinary TXT answer:** the decoded stream is checked as consecutive two-byte BigEndian segments (each body at least 24 bytes), then a structured event is sent to config channel `+0x08`. The loop routes it through `handleShortTXTReply`; a matched pending-poll tuple enters the handler's accepted response path, which calls `queueShortTXTPackets` and `shortTXTWindow.receive`. The latter updates the duration EWMA and temporary EDNS deadline.
3. **Decode error at a nonzero tier:** a structured error event is sent to config channel `+0x08`, without using the successful-decode segment validator. A tier-0 decode error does not take this event route.

The successful tier-zero ordinary-answer path still goes straight through `observeSTQueryReply` and `queueShortTXTPackets`, so it does not use `shortTXTWindow.receive`. The nonzero-tier structured-event path does call `receive`, and accepted events refresh the deadline. The startup state and the closed event condition are examined in §3.30; within the recovered standard `+0x62=0` control-flow, no initial event or deadline writer is identified.

The remaining question is now framed as a state-machine contradiction rather than an unidentified caller: §3.30 shows that the recovered standard startup begins with a zero deadline and nil evidence pointer, while tier-0 replies bypass the only confirmed deadline writer. The first nonzero tier therefore has no seed in the inspected standard call graph.

Version boundary: this combined auth/EDNS state map comes from HTTP Custom 8.1.22 (955). The exact 8.0.22 Patch 2 (934) library is now available and has been compared: its function table and native strings do not contain the corresponding `shortTXT`/`internal/shorttxt` subsystem names. This is a bounded symbol/string-level version difference, not proof that 934 has no differently named or inlined equivalent behavior.

### 3.26 Exact binary version comparison: 8.0.22 (934) vs 8.1.22 (955)

Both original arm64 native libraries have now been recovered from the saved Library artifacts and checked against the recorded provenance:

| Build | Input / native library SHA-256 |
|---|---|
| HTTP Custom 8.0.22 Patch 2 (934) libaio.so | 28f0452a88d0e92619bce6ff83da9e87e11a954243311b6497e705ae8e5cfa0e |
| HTTP Custom 8.1.22 (955) APKM | 564ac41154414a0124e4add25b3236baac57c9aadc3d123379f3afeeb19db9ad |
| HTTP Custom 8.1.22 (955) arm64 libaio.so | 83755753ad69c4c2bebef9c8daf532aa9060e0b69523cfd8d771a3a95d49012a |

A fresh local Go function-table parse using Go 1.23.2 debug/gosym against the Go 1.26.8 native binaries recovered **51,036** function entries from build 934 and **51,319** from build 955.

The relevant version delta is clear at the symbol/source-name level:

- Build 955 contains the www.bamsoftware.com/git/dnstt.git/internal/shorttxt package and function names for sendShortTXT, receiveShortTXT, sendShortTXTLoop, pollShortTXT, handleShortTXTReply, shortTXTWindow.wait/expire/sentPoll/sentPacket/receive, and the short-TXT calibration/evidence methods.
- On the exact build 934 library hash above, a scan of the native string table and parsed Go function table did **not** find internal/shorttxt, shortTXTWindow, pollShortTXT, sendShortTXTLoop, startAuthenticatedShortTXTPolling, or corresponding short-TXT method names. The build still contains the conventional DNS/SlowDNS automatic-selection, authentication, calibration, and limited-connection functions; this finding is specifically about the later named short-TXT subsystem.
- This is a bounded negative result: it establishes that the recovered 934 binary does not expose the corresponding package/function/string names. It does **not** prove that no semantically similar behavior exists under entirely different names or inlined code. However, no detailed 955 short-TXT state-machine result should be silently attributed to 934.
- This fresh result does not reproduce an earlier note that 934 had the startAuthenticatedShortTXTPolling method name in string/type metadata. That earlier attribution is superseded for the exact SHA-256 verified here; retain the discrepancy explicitly rather than using it as evidence.

### 3.27 Corrected direct-call audit of shortTXTWindow.receive (8.1.22 build)

The previous caller audit is superseded. It used an incorrect Go text base (`.text+0x100`); the validated base for this library is `.text+0x50`. That 0xb0 address shift moved the symbol boundaries and caused the real call site to be attributed to the wrong function.

- The corrected Go function ranges are: `handleShortTXTReply` = `0x1c9f330–0x1c9f5b0`; `shortTXTWindow.wait` = `0x1c9f5b0–0x1c9f6f0`; `shortTXTWindow.expire` = `0x1c9f6f0–0x1c9f940`; `shortTXTWindow.sentPoll` = `0x1c9f940–0x1c9fcb0`; `shortTXTWindow.sentPacket` = `0x1c9fcb0–0x1c9fd70`; and `shortTXTWindow.receive` = `0x1c9fd70–0x1ca0110`.

- In `handleShortTXTReply`, PC `0x1c9f4c8` calls `queueShortTXTPackets`; after the correlation/tier checks accept the event, PC `0x1c9f520` directly calls `shortTXTWindow.receive` at `0x1c9fd70`, passing the window receiver in `x0`. This is a real direct caller, not a function-value or interface dispatch.

- The PCs previously attributed to the handler at `0x1c9f5dc` and `0x1c9f60c` are actually inside `shortTXTWindow.wait`: PC `0x1c9f5dc` calls `shortTXTWindow.expire` at `0x1c9f6f0`; PC `0x1c9f60c` calls `shortTXTEDNS.probeWait` at `0x1c9dec0`. `pollShortTXT` calls `wait` at PC `0x1c9f024` before it evaluates the next poll.

- The body of `receive` updates the duration EWMA at window `+0x10` and stores the temporary 24-byte `time.Time` eligibility deadline at `+0x38..+0x4f`. Its three time words are at `+0x38`, `+0x40`, and `+0x48`.

- The corrected whole-`.text` direct branch scan identifies the call at `0x1c9f520` as the only external `BL` to the method body. The `B` at `0x1ca010c` to `0x1c9fd70` is the method's own stack-growth re-entry path. It is not a second caller. The earlier scan for the shifted targets `0x1c9fe20/0x1c9fe30` is invalid and its no-caller conclusion is withdrawn.

- **Current status:** method body, direct event-path caller, and caller argument flow are established. The open issue is not who calls `receive`; it is how the standard configured `+0x62=0` path can generate its first accepted nonzero-tier event while `pollShortTXT` initially gates nonzero EDNS on an already-live `+0x38` deadline or a non-nil calibration evidence object.
### 3.28 Indirect-call audit of sendShortTXTLoop and corrected receive references (8.1.22 build)

The indirect-call review remains useful for classifying callback sites, but it is no longer needed to explain how `shortTXTWindow.receive` is reached: that method has the direct caller documented in §3.27.

- The three `BLR` instructions in `(*DNSPacketConn).sendShortTXTLoop`, at PCs `0x1c9ee58`, `0x1c9ee7c`, and `0x1c9eea0`, load the same function value from `sp+0x3b0`. Its code pointer is `0x1c9ef70`, and its captured environment is the 100 ms poll timer. The closure is `sendShortTXTLoop.deferwrap1`, which stops the timer on cleanup; these are not response callbacks.

- The corrected Go function range for the loop is `0x1c9ea00–0x1c9ef10`. The function-value setup and cleanup closure remain at the instruction addresses above; the previous range `0x1c9eab0–0x1c9efc0` was shifted by the incorrect `.text+0x100` base.

- `receiveShortTXT` has a separate `BLR x5` at PC `0x1c9d6e8`. The function reads config byte `+0x11` bit 0, then selects a global function-value cell at `0x275a8e0` (bit set) or `0x275a8e8` (bit clear). The ELF relocation table resolves these cells to code addresses `0x1c4bd90` and `0x1c4caf0`, respectively, in the `internal/shorttxt` parser region. This is the parser callback for the extended/base response-envelope mode, not a `shortTXTWindow` method.

- `observeSTQueryReply` has a separate `BLR x1` at PC `0x1ca0a78`. Immediately before it, the code loads a two-word interface value from the context field and loads method slot `+0x28` from the itab. The return is stored as a two-word error interface and the next branch tests whether the error value is non-nil. This matches `context.Context.Err()` dispatch (Deadline and Done occupy the preceding method slots); it is a cancellation guard, not a short-TXT window callback.

- The `BLR` calls in `shortTXTProbeEvidence.sent`, `shortTXTProbeEvidence.acknowledged`, and `shortTXTCalibrationProof` invoke cleanup closures supplied in hidden stack arguments. Their surrounding instructions mutate/query the evidence ring and its high-water fields. Other short-TXT-area `BLR` sites belong to calibration lock/callback handling, the unanswered-attempt timer cleanup, the outbound query-writer callback, and error-interface formatting.

- The corrected direct branch scan finds the external `BL` from `handleShortTXTReply` at `0x1c9f520` to the `receive` body at `0x1c9fd70`. The `B` at `0x1ca010c` is the `receive` function's own stack-growth re-entry path. Thus the prior search for targets `0x1c9fe20/0x1c9fe30`, and the earlier statement that no in-binary caller existed, are withdrawn.
### 3.29 Corrected lifetime of the temporary EDNS deadline (8.1.22 build)

The lifetime is now reconstructed with the corrected function map and the actual Go return-value flow:

- `shortTXTWindow.receive` is called directly by the accepted event path in `handleShortTXTReply` at PC `0x1c9f520`. It updates the duration EWMA at receiver `+0x10`, calculates `clamp(3×EWMA, 300 ms, 1 s)`, adds that interval to the receive time, and stores the resulting 24-byte `time.Time` at `+0x38..+0x4f`: first two words at PC `0x1c9fff8`, final location-pointer word at PC `0x1ca0014`.

- `pollShortTXT` calls `writeShortTXTPoll` and forwards its returned Go `error` interface (two words) to `shortTXTWindow.sentPoll`. The latter saves the interface's first word and tests it at PC `0x1c9f9ac`. If the interface is non-nil, it invokes the EDNS failure-observation path (`shortTXTEDNS.observe`, PC `0x1c9f9d0`) and clears the deadline: first two words at PC `0x1c9f9d8`, final pointer word at PC `0x1c9f9f4`. A nil writer error takes the branch that skips this clear.

- `shortTXTWindow.expire` is a separate pending-map maintenance function at `0x1c9f6f0–0x1c9f940`, called from `shortTXTWindow.wait` at PC `0x1c9f5dc`. It compares/clears/recomputes the cached earliest expiry at receiver `+0x50..+0x67` and deletes expired map entries. It does **not** clear the EDNS deadline at `+0x38`.

- The 24-byte `time.Time` occupies offsets `+0x38`, `+0x40`, and `+0x48`; therefore the store at `+0x48` is its third word (`loc` pointer), not an independent state field. The cached earliest map expiry begins at `+0x50`, separate from this deadline.

This corrects the previous statements in §§3.24, 3.27 and the earlier version of §3.29. The supported lifecycle is now: the matched structured-reply handler writes the deadline through `receive`; `pollShortTXT` reads it to gate nonzero EDNS; `sentPoll` clears it only on a non-nil writer error; and `expire` maintains the pending-map expiry cache independently. The direct caller is established. The standard `+0x62=0` bootstrap is now narrowed further in §3.30: its startup template seeds the EDNS deadline as zero and the inspected tier-zero path does not refresh it.
### 3.30 Standard-path EDNS bootstrap audit (8.1.22 build)

The remaining bootstrap question was checked against the actual `sendShortTXTLoop` stack-object initialization, rather than inferred from the `pollShortTXT` predicate alone.

- At loop entry (`sendShortTXTLoop`, `0x1c9ea00`), the code copies 0x78 bytes from read-only data at VA `0x54e078` into a temporary stack object. The template's qwords are: `+0x08 = 4`, `+0x18 = 0x05f5e100` (100,000,000 ns), and zero throughout `+0x38..+0x4f` and `+0x50..+0x67`.

- The loop patches the map pointer at `+0x00`; it calls `time.Now()` and `time.Time.Add(100 ms)`, then stores that 24-byte result at `+0x20..+0x37`. It separately patches the mode byte at `+0x68` and the optional evidence pointer at `+0x70`, then copies the object to its live stack location at `sp+0xb8`. The first `shortTXTWindow.wait` call is at PC `0x1c9ebb0`. The startup `time.Time` therefore belongs to `+0x20..+0x37`; it does not seed the EDNS eligibility deadline at `+0x38..+0x4f`.

- `pollShortTXT` reads the 24-byte value at `+0x38..+0x4f` and permits a nonzero EDNS tier only when `authenticated` is true and either `now < deadline` or the evidence pointer is non-nil. The standard configured path was traced with caller-options byte `+0x62=0`: the evidence pointer is nil. Its initial deadline is the zero `time.Time`, so the time comparison is false and `shortTXTEDNS.pollTier` is forced to tier 0.

- A successful tier-0 Answer follows `observeSTQueryReply` → `queueShortTXTPackets`; it does not send the structured event to `handleShortTXTReply` and does not call `shortTXTWindow.receive`. The structured event route that does call `receive` is only generated for a nonzero-tier response (including the nonzero-tier decode-error fallback), and `handleShortTXTReply` additionally checks the pending tuple and selected tier. `sentPoll` can only clear the deadline on a writer error; `wait`/`expire` maintains map expiry and does not initialize it.

- **Static conclusion:** in the recovered 8.1.22 standard configured `+0x62=0` path, the initial state selects tier 0; tier-0 success does not seed the deadline; and the only identified deadline writer (`receive`) is reached through an accepted nonzero-tier event, which the gate prevents from being requested initially. This is a closed bootstrap cycle in the inspected call graph. The evidence object in the `+0x62=1` calibration path bypasses the gate, which explains why that separate measurement path does not encounter the same condition. Do not generalize this result to build 934, whose named short-TXT subsystem was not found, or claim that every possible runtime initializer has been excluded.
### 3.31 Caller provenance of the `+0x62` calibration/evidence option (8.1.22 build)

This audit follows the actual 0x70-byte `automaticOptions` value from configured profile construction through the selected FF10 attempt. It distinguishes the temporary measurement sessions from the final selected-session attempt.

- In `attemptRecord` (`0x1c837f0–0x1c83ef0`), the incoming 0x70-byte options value is copied to a local stack record at `sp+0x190`. For candidate `0xFF10`, the function reads the evidence/calibration flag at local offset `+0x62` (load at PC `0x1c839ac`, corresponding address `sp+0x1f2`). If bit 0 is set, the function allocates/attaches `shortTXTProbeEvidence`; if clear, that pointer/channel remains nil. This is the same flag consumed later by the Noise-constructor/post-Noise branch and the `pollShortTXT` EDNS gate.

- The standard `startConfiguredSessionsOptions` path zero-initializes its local options object before parsing each record. `configureRecord` (`0x1c93eb0`) writes the record marker at `+0x4c`, selected QTYPE at `+0x4a`, qword `+0x40`, byte `+0x48`, qwords `+0x50/+0x58`, and halfword `+0x60`; its record-configuration body contains no store to `+0x62`. Since that field began zero and remains untouched, the configured option value has `+0x62=0`.

- The configured 0x70-byte object is copied into `startAutomaticInstance`; its `startAutomaticInstance.func4` goroutine copies the same 0x70 bytes into `runAutomatic`; `runAutomatic` copies them into the `selectAuthenticatedRecord` call. These copies preserve `+0x62`; the inspected setup/copy paths do not set it. `findUsableAutomaticSession` does write byte `+0x63` at PC `0x1c8190c`, but `+0x63` is the neighboring byte and is not the `attemptRecord` evidence bit at `+0x62`.

- The FF10 branch in `selectAuthenticatedRecord` enters `selectCalibratedRecord` → `selectCalibratedShortTXT`. The latter initially copies the caller's 0x70-byte options into its own stack copy. After `resolveSTCalibration` returns a usable selection, it copies the original options again into the outgoing argument area and calls `attemptRecord` at PC `0x1c8cec0`. There is no write to `+0x62` in this path; the selected FF10 attempt therefore inherits the configured value (`0` in the standard configured path). `connectAutomaticChoice` likewise copies the caller options and calls `attemptRecord` at PC `0x1c82d40` without changing `+0x62`. `attemptCompatibleRecord` changes a different byte at local option offset `+0x64` when retrying the QNAME limit; it preserves `+0x62`.

- The explicit `+0x62=1` writes are in temporary measurement helpers. `measureSTCalibration` copies the options and writes 1 at PC `0x1c8db30` (destination offset `sp+0x1ea`, with the copied struct base at `sp+0x188`), then calls `attemptRecord` at `0x1c8dbd4`. The generic `measureCalibrationRecord` independently writes 1 at PC `0x1c89484` and calls `attemptRecord` at `0x1c894d4`. The FF10-specific measurement helper is reached from the automatic verification-trial path; `resolveSTCalibration` can also invoke it through its calibration callback. These writes affect only the temporary copy supplied to the measurement attempt, not the original configured options object later passed into the selected-session attempt.

- The `attemptRecord` call from `selectCalibratedShortTXT` is the selected FF10 execution attempt; its returned connection/error pair feeds the selector's result path. It does not inherit the measurement helper's modified temporary options because the selector preserves and recopies the original caller object. The measurement's evidence object is used to derive calibration output/cache state, not propagated as the final session's evidence pointer.

#### Complete direct-call inventory for `attemptRecord`

A whole-`.text` direct-branch scan found these internal call sites. This closes the possibility that another ordinary direct caller silently turns on the evidence flag in the inspected build:

| Caller / PC | Role in the recovered flow | `+0x62` provenance |
|---|---|---|
| `connectAutomaticChoice` / `0x1c82d40` | Candidate connection attempt used by the authenticated-choice path. | Copies caller options; no local change to `+0x62`. |
| `selectCalibratedRecord` / `0x1c88788` | Generic calibrated-record path. The FF10 candidate branches to `selectCalibratedShortTXT` instead of this generic attempt. | Copies caller options; no `+0x62` write. |
| `measureCalibrationRecord` / `0x1c894d4` | Temporary generic record measurement. | Explicitly sets `+0x62=1` in its local copy at `0x1c89484`. |
| `selectCalibratedShortTXT` / `0x1c8cec0` | Selected FF10 attempt after the short-TXT calibration/selection result is available. | Re-copies the original caller options; retains configured `+0x62=0`. |
| `measureSTCalibration` / `0x1c8dbd4` | Temporary FF10 short-TXT measurement. | Explicitly sets `+0x62=1` in its local copy at `0x1c8db30`. |
| `attemptCompatibleRecord` / `0x1c9e6a4`, `0x1c9e740`, `0x1c9e798` | FF10 QNAME-compatibility attempts/retry variants. | Copies caller options; modifies `+0x64` for retry state, not `+0x62`. |

The only direct internal `attemptRecord` call sites that explicitly set the evidence flag are the two measurement helpers. In the configured FF10 path, the dedicated selector and its compatibility/final-attempt branches preserve the original zero flag. This table is specific to the recovered v955 `.text` call graph.

**Conclusion (build 955):** the standard configured FF10 path performs temporary measurements with `+0x62=1`, but the subsequent selected-session attempt still receives `+0x62=0`. Thus the calibration probe's evidence-object override does not carry over to the live selected session. Combined with §3.30, this explains why a calibration measurement can exercise nonzero EDNS while the standard configured session starts with a zero EDNS deadline and nil evidence pointer. It establishes an option-propagation split; whether the product intended the persistent session to use a different bootstrap mechanism remains unproven.
### 3.32 `+0x63` and the automatic verification-trial copy (8.1.22 build)

This pass follows the byte written by `findUsableAutomaticSession` through the verification callback and compares that object with the later selected-session arguments.

- `findUsableAutomaticSession` (`0x1c81840–0x1c81ff0`) allocates a fresh options object and copies the caller's 0x68-byte `automaticOptions` value into it. At PC `0x1c8190c`, it writes byte `1` at offset `+0x63` of that fresh copy. The pointer to this copied object is then stored in the function-value environment for `findUsableAutomaticSession.automaticVerificationTrial.func2` (entry `0x1c824c0`); it is not the original caller-options pointer.

- The callback at `0x1c824c0` retrieves that captured options pointer, copies the 0x68-byte object to its own stack argument area, and first calls `automaticUsable`. When the candidate is `0xFF10`, the callback calls `measureSTCalibration` at PC `0x1c82594`; for other candidates the alternate branch calls `measureCalibrationRecord` at PC `0x1c82624`. This is the automatic verification/measurement callback, not the selected live-session connection call.

- `measureSTCalibration` makes another local 0x70-byte options copy and explicitly writes `+0x62=1` at PC `0x1c8db30` before calling `attemptRecord` at `0x1c8dbd4`. The generic measurement helper independently writes `+0x62=1` in its own temporary copy. The temporary FF10 verification trial can therefore carry both the copied `+0x63=1` marker and the measurement-only `+0x62=1` evidence flag. The meaning of byte `+0x63` is not established by its name or by the store alone.

- The successful selected-session path is separate. In `findUsableAutomaticSession`, the call to `connectAutomaticChoice` at PC `0x1c81ee4` is preceded by a fresh 0x68-byte copy from the original incoming options area at `sp+0x4c8` to the outgoing stack area at `sp+0x8`. It does not pass the modified heap copy saved at `sp+0x4a0` for the verification closure.

- The dedicated FF10 selector also separates measurement and final attempt. In `selectCalibratedShortTXT` (`0x1c8ca40–0x1c8d2e0`), the final-attempt branch copies the original incoming options at `sp+0x4e8` into a fresh temporary at `sp+0x258` (copy begins at PC `0x1c8cda8`), then copies that value into its outgoing `attemptRecord` argument area (PCs `0x1c8ce74–0x1c8ceac`) before calling `attemptRecord` at PC `0x1c8cec0`. The verification callback's `+0x63=1` object is not used as the final-attempt source.

- `attemptRecord` itself reads the evidence byte `+0x62` (local stack byte `sp+0x1f2`, PC `0x1c839ac`) and the separate retry/control byte `+0x64` (local byte `sp+0x1f4`, PC `0x1c83a48`). It does not read byte `+0x63` as a byte field. A scan of direct byte-offset accesses in the SlowDNS code region identifies another `+0x63` **store** in `authenticateSessionPool` at PC `0x1c9a9fc`; that routine first allocates/copies its own 0x68-byte options object and has already called `connectAutomaticChoice` at PC `0x1c9a8d8` before this later pool-state write. It is a separate `runSessionPool` path, not a write-back into the configured profile's original options.

- No direct byte load from the `automaticOptions` object at offset `+0x63` was recovered in the inspected `findUsableAutomaticSession` → `automaticVerificationTrial` → measurement → `attemptRecord` path. Do not assign it a semantic name yet; its observable role here is that it is set on a verification-only copy and retained in that callback's temporary options. The `+0x62` evidence bit is a different byte and must not be conflated with it.

**Conclusion (build 955):** the verification process does not mutate the original configured options object. It works from a copy with `+0x63=1`; FF10 measurement then creates a further copy with `+0x62=1`. The selected FF10 `attemptRecord` is built from the original configured options copy, retaining `+0x62=0` and not inheriting the verification copy's `+0x63=1`. The EDNS bootstrap conclusion in §3.30 is therefore unchanged. The opaque semantic purpose of `+0x63` remains open.

### 3.33 Calibration-cache payload does not retain live probe evidence (8.1.22 build)

This pass follows the result returned by the short-TXT evidence ring into the calibration cache, then follows a cache hit back to the final FF10 attempt.

- After a successful temporary `measureSTCalibration` attempt, `shortTXTCalibrationProof` reads the same `shortTXTProbeEvidence` object reached through the `automaticSession` state chain. Under the evidence object's lock it reads the maximum acknowledged size measure at `+0x410` and the stored EDNS-related value at `+0x418`; it returns those two numeric values, with the second clamped to 512. Its return values are used for candidate/payload-capacity checks. It does not return the evidence-object pointer or its notification channel.

- The `calibrationCacheEntry` map value is 0x80 bytes. Type metadata for the embedded choice identifies a 0x68-byte choice snapshot whose fields are `kind`, `dns.Limits`, `calibrationQuality`, `probeStable` and `responseFloor`. These are calibration/profile values; no `shortTXTProbeEvidence` pointer or channel is part of that decoded choice shape.

- In `calibrationCache.putFor`, the local 0x80-byte entry is zero-initialized (PCs `0x1c8a108–0x1c8a128`), then only the first 0x68 bytes are copied from the choice input (PCs `0x1c8a12c–0x1c8a150`) before the complete 0x80-byte value is inserted into the map (PC `0x1c8a174`; map-value copy at `0x1c8a1a8–0x1c8a1c4`). Thus the final 24 bytes are zero in this insertion path. The `putFor` TTL/duration is passed separately in `x15` (saved at PC `0x1c89eb4`); the purpose of the three trailing qwords is not assigned a semantic name here.

- `calibrationCache.get` copies the 0x80-byte map value into a local snapshot (PCs `0x1c89aac–0x1c89ac8`) and returns the cached choice/result to its caller. In `resolveSTCalibration`, the cache-hit path then checks the FF10 pair with `testShortRecordPair`; an unacceptable result is removed with `calibrationCache.forget` before the calibration routine is invoked again. This validation and reuse select calibration parameters; the inspected cache get/put/resolve path does not allocate, return or reattach a `shortTXTProbeEvidence` object.

- The selected-session path remains separate from the measurement/cache path. `selectCalibratedShortTXT` rebuilds the final `attemptRecord` arguments from the original incoming options and calls it at PC `0x1c8cec0`. It does not set caller-options byte `+0x62` or pass the temporary measurement object's evidence pointer. For the standard configured route that incoming byte remains zero, as established in §§3.30–3.32.

**Conclusion (build 955):** a cache hit can reuse a validated calibration choice (including its EDNS/QNAME-related limits), but it does not preserve or recreate the live `shortTXTProbeEvidence` ring/notification channel and does not change the final attempt's `+0x62=0` option. Therefore the calibration cache is not a mechanism that repairs the standard configured session's nonzero-EDNS bootstrap cycle. The 0x80 entry's trailing 24 bytes remain semantically unresolved; the conclusion is based on the zero-initialized `putFor` write and the observed `get`/resolver call flow, and is specific to the recovered 8.1.22 (955) binary.

### 3.34 Bit-set post-Noise branch is a temporary calibration path; ST fragment reassembly is separate from KCP

This pass closes the caller/lifecycle question for the `+0x62=1` branch and separates its envelope fragment fields from KCP's own receive grouping.

- `attemptRecord` copies caller-options byte `+0x62` into `automaticSession+0x50`. For FF10, that bit selects `noise.NewShortTXTClient` when set and `noise.NewShortTXTCalibrationClient` when clear. After `openNoise` succeeds, `authenticateAutomatic` reads the same bit again. On the set branch (PC `0x1c83240`), it performs the authenticated/evidence-channel transition and invokes the stored attempt-watchdog closure; it does **not** call `newClientMultiplexer`. The bit-clear branch reaches `newClientMultiplexer` (call at PC `0x1c832e0`), which constructs `smux.Client` over the Noise connection.

- The complete direct-call inventory in §3.31 identifies only two `attemptRecord` call sites that explicitly set `+0x62=1`: `measureCalibrationRecord` (call PC `0x1c894d4` after its local store at `0x1c89484`) and `measureSTCalibration` (call PC `0x1c8dbd4` after its local store at `0x1c8db30`). Both register deferred cleanup only after `attemptRecord` succeeds. Their defer wrappers (`0x1c895e0` and `0x1c8de70`) call `automaticSession.close` at `0x1c82f70` before returning. The ST helper first reads `shortTXTCalibrationProof` at PC `0x1c8dc00` and calculates candidate payload-capacity checks; it returns calibration measurements, not a retained stream. The generic helper likewise extracts measurement values and closes the attempt.

- The configured selected-session paths do not form a third bit-set consumer: the normal configured options keep `+0x62=0`, and the FF10 selected/final attempt copies those original options. The configured session therefore follows the bit-clear constructor/multiplexer branch. Within the recovered 8.1.22 (955) caller graph, there is no demonstrated long-lived application session using the bit-set post-Noise branch. This is a bounded call-graph finding, not proof that no other product build or uninspected entry point exists.

- Fragment handling has a separate boundary. `sendShortTXT` chunks an upload using the selected per-fragment capacity and writes count/index into the ST envelope; the inbound short-TXT parser validates those fields and the count-dependent size budgets. In the traced client receive path, `handleShortTXTReply` passes accepted response payload to `queueShortTXTPackets`, which extracts two-byte BigEndian packet-body lengths and enqueues each body to `QueuePacketConn` for KCP. No client-side buffering/reordering/reassembly keyed by the ST count/index was recovered between the ST reply handler and the KCP adapter.

- KCP's receive grouping is independent: `UDPSession.Read` uses `KCP.PeekSize` / `KCP.Recv` and groups incoming KCP segments according to the peer's on-wire `frg` sequence (a leading nonzero `frg` is collected through a terminal zero). This is KCP message grouping, not ST byte-12 count/index reassembly. It cannot be used as evidence that the ST fragment group is reconstructed at the client.

**Conclusion (build 955):** the `+0x62=1` branch is established in the recovered caller graph as a bounded calibration-measurement mode that reads numeric proof/evidence summaries and closes its temporary `automaticSession`. The standard configured FF10 session uses the bit-clear Noise/mux path. ST count/index validation and KCP `frg` grouping are distinct; the server's treatment of the ST fragment sequence and the full cross-fragment protocol semantics remain unknown.
 
### 3.35 Response-side connection binding and envelope correlation fields (8.1.22 build)

This pass follows the 13-byte short-TXT envelope from construction through response parsing and correlation.

- `newLimitedDNSPacketConn` obtains an 8-byte random value and stores it at the beginning of the `DNSPacketConn` object (receiver offset `+0x00`). `newShortTXTQuery` copies that qword into envelope bytes `0..7` (loads the connection qword at PC `0x1c9d410` and writes it into the local envelope at `0x1c9d414`).

- After decoding the DNS response's Question[0].Name, `receiveShortTXT` loads the qword at `DNSPacketConn+0x00` and compares it with the first qword returned by the short-TXT parser (comparison at PC `0x1c9d734`). A mismatch exits the response path before the decoded envelope is dispatched. The first eight bytes therefore act as a per-`DNSPacketConn` response-binding/routing identifier. This equality check is not Noise authentication, a MAC, or proof of server identity.

- Envelope bytes `8..9` contain the 16-bit counter stored at `DNSPacketConn+0x38`. `newShortTXTQuery` increments the counter on every invocation (load/increment/store at PCs `0x1c9d3ec–0x1c9d3f4`), then serializes it into the envelope. The `sendShortTXT` disassembly calls `newShortTXTQuery` once at PC `0x1c9d210` before entering its fragment loop; the loop then calls the fragment writer at PC `0x1c9d310` repeatedly without incrementing this counter. Therefore bytes `8..9` are a **per-connection upload-batch serial**, constant across all fragments of one `sendShortTXT` batch—not a per-fragment serial. The poller invokes `newShortTXTQuery` independently for each generated poll, so each poll receives its own next counter value.

- Envelope bytes `10..11` contain the second 16-bit word of the fresh four-byte random seed generated in the single `newShortTXTQuery` call for that upload batch. The first word from the same seed is returned as the DNS Transaction ID base. Inside the fragment loop, `sendShortTXT` adds the current zero-based fragment index independently to both bases before each `writeShortTXTQuery` call (the additions are visible around PCs `0x1c9d288–0x1c9d318`). Thus DNS Transaction ID and envelope bytes `10..11` advance per fragment in lockstep, while bytes `8..9` remain the same batch serial for every fragment. Both envelope u16 values are serialized in big-endian byte order.

- The per-connection qword, the counter, the random-base-plus-fragment-index word, and the DNS Transaction ID are used by the client in the response/evidence and pending-poll correlation paths. Together they bind a response to a connection and a particular generated query/fragment/poll tuple. They are correlation fields, not a cryptographic authenticator; server-side validation details are not recoverable from this client library alone.

- Byte `12` is a tagged mode byte. When its high nibble is zero, the low nibble indexes the EDNS tier table `[0, 768, 1024, 1232]`. When the high nibble is `1..12`, it is the fragment count and the low nibble is the zero-based fragment index; the parser requires index<count, and `index+1 == count` identifies the final fragment. It is therefore an overloaded mode/tier-or-fragment field, not a DNS QTYPE or an additional independent byte. The inbound size checks are already detailed above; this client-side validation does not establish how the server assembles, orders, deduplicates or authenticates a multi-fragment transfer.

**Conclusion (build 955):** the client-visible fields are now distinguished by role: 8-byte connection-binding token; 16-bit per-connection batch serial (bytes 8–9); 16-bit random-base-plus-fragment-index correlation word (bytes 10–11); separate DNS Transaction ID base-plus-fragment-index; and byte-12 EDNS-tier/fragment-count-index tag. These are correlation/validation fields, not a substitute for cryptographic authentication. The server-side acceptance/validation rules, complete response RDATA and cross-fragment assembly contract remain unverified.

### 3.36 `calibrationResponseEvidence` call-site and consumer audit (8.1.22 build)

A direct-call scan of the complete `.text` disassembly found two call sites for `(*calibrationResponseEvidence).observe`, in addition to the function body:

- `DNSPacketConn.recvLoop` calls it at PC `0x1c936d0` after `dnsResponsePayloadForType` has decoded the response payload. The optional observer pointer is loaded from `DNSPacketConn+0x48`.

- `DNSPacketConn.queueShortTXTPackets` calls it at PC `0x1c9db98` for each extracted packet body, before the body is enqueued to `QueuePacketConn` for KCP.

The observer checks its local sequence/high-water condition and optional marker-`0x51` 24-byte record shape, then updates its bounded local accepted count. The scan found no consumer that reads this count into `shortTXTCalibrationProof`, `calibrationQuality`, `calibrationCache` or candidate selection. This object remains distinct from the `shortTXTProbeEvidence` send/acknowledgement ring. The two recovered sites establish where observation occurs, but do not prove an indirect consumer outside the inspected direct-call/dataflow paths.

### 3.37 Public server-source search boundary

A bounded public-source search was performed for the distinctive identifiers `shortTXTCalibrationProof`, `writeExtendedSTQuery` and `calibrationResponseEvidence`:

- The available GitHub code-search results for the first two identifiers returned the existing `slowdnsC` APK-derived symbol inventory; the third identifier returned no public code-search result. This is a search-result boundary, not proof that no private, unindexed or differently named implementation exists.
- The public [`http-custom/slowdns`](https://github.com/http-custom/slowdns) repository exposes a README and shell `install` script rather than Engine A server protocol source. Its installer downloads a `dns-server` executable from a separate [`khaledagn/DNS-AGN`](https://github.com/khaledagn/DNS-AGN) repository (see the [installer lines](https://github.com/http-custom/slowdns/blob/main/install#L406-L428)). That is not a recovered implementation of the 8.1.22 short-TXT/extended-ST server contract.
- No matching server implementation, independent ST request/response vectors or Engine A ST packet capture was located in this pass. Conventional DNSTT or generic SlowDNS server code must not be treated as an ST-compatible oracle without byte-level evidence.

**Conclusion:** the research remains in EA-4 client-side reverse engineering. The remaining server contract cannot be established from the inspected client binary or these generic public SlowDNS installers; it needs an independent server artifact or an actual exchange capture.
## 3. Conventional DNSTT baseline — known separately from Engine A extensions

The public DNSTT protocol description documents a conventional carrier with these properties:

- DNS queries carry bytes in the encoded QNAME and include a 64-bit Client ID.
- The conventional query encoding uses a length/padding prefix, the Client ID, lowercase unpadded Base32, labels no longer than 63 octets, and a tunnel-zone suffix.
- The conventional query uses QTYPE TXT, QCLASS IN and an EDNS(0) OPT record.
- The conventional response uses TXT RDATA. Downstream packets are length-prefixed; the TXT encoding splits data into character-strings of at most 255 octets.
- The conventional stack uses KCP, Noise NK and smux above the DNS message transport.

Sources:
- David Fifield, [dnstt protocol description](https://www.bamsoftware.com/software/dnstt/protocol.html), last updated 2020-05-04.
- [RFC 1035](https://www.rfc-editor.org/rfc/rfc1035), particularly the DNS name encoding and RR-format constraints (labels up to 63 octets; full names up to 255 octets).

The public protocol description is a reference for the conventional DNSTT baseline only. Engine A's Go build metadata says its dnstt module was locally replaced with a development version. Therefore, the public description must not be used as proof that Engine A's short-TXT or extended-ST extension uses the same fields or framing.

## 6. What is not established

The current artifacts do not establish any of the following:

| Unknown | What the current evidence does not tell us |
|---|---|
| Meaning of “ST” | Whether “ST” is the product's name for the complete short-record family, the extended query variant, or a broader negotiated profile. The disassembly shows base and extended short-TXT query builders but does not establish the naming convention. |
| Numeric RR/QTYPE | Base and extended short-TXT questions are TXT QTYPE 16 / QCLASS IN. The limited `attemptRecord` path uses this short-TXT sender. A separate ordinary encoder maps candidate `0xFF0A` to QTYPE 10 (NULL) in its reachable `compactQuery` branch. The helper has FF12→48 and FF10→16 translations but those branches are not proven reachable. No numeric value has been tied conclusively to the human-readable label “ST”. |
| `writeSTWire` | Its two callers, send-evidence tracking and delegated writer path are known. The precise full argument/body layout, meaning of all header values, any authentication coverage and every return/error condition are not reconstructed. |
| `writeExtendedSTQuery` | Query QTYPE 16 / QCLASS IN, a first QNAME label of 56 octets, lowercase unpadded Base32 label encoding and optional OPT TYPE 41 with configured EDNS size are established. Byte 12 is overloaded: high=0 selects EDNS tier index (0–3); high=1–12 is fragment count and low is zero-based index. Bytes 0–7 are a random per-connection identifier, bytes 8–9 a per-send counter, and bytes 10–11 a random-base-plus-fragment-index value. In inbound multi-fragment validation, non-final payload length must equal QNAME capacity (≥8), while final payload length must equal QNAME capacity (≤8); budgets are 95/256 by mode. Response RDATA and cross-fragment reassembly remain incomplete. |
| `observeSTQueryReply` | It sums `len+1` for each returned 24-byte Go slice descriptor and matches that total against the send-side `len(serialized DNS query)-16` value plus three 16-bit fields. This establishes a size-correlation rule, but not the full semantic model of every decoded answer element or the remaining KCP mapping. The separate `calibrationResponseEvidence.observe` callback performs optional 24-byte/marker-`0x51` evidence inspection. |
| `queueShortTXTPackets` / `nextPacket` | `nextPacket` reads its two-byte length with `binary.BigEndian`, then extracts one body; `queueShortTXTPackets` enqueues each body unchanged as one `QueuePacketConn` packet. That packet connection is passed to `kcp-go.NewConn2`, proving the body-to-KCP-datagram boundary. The KCP datagram's internal/application payload semantics remain unknown. |
| `calibrationResponseEvidence.observe` | `newLimitedDNSPacketConn` creates the optional observer at `DNSPacketConn+0x48`. The full `.text` direct-call scan found two sites: `recvLoop` at PC `0x1c936d0` after DNS response-payload decoding, and `queueShortTXTPackets` at PC `0x1c9db98` for each extracted packet body before KCP queueing. It checks the local sequence/high-water condition and optional marker-`0x51` 24-byte record shape, then increments a bounded local accepted count. This object is separate from `shortTXTProbeEvidence`; no consumer linking its count to `shortTXTCalibrationProof`, `calibrationQuality`, cache or candidate selection was recovered. Unknown indirect consumers are not excluded. |
| `shortTXTCalibrationProof` | `measureSTCalibration` calls it after a successful `attemptRecord`. It returns the maximum matched query/TXT-size measure and the stored EDNS-related setting clamped to 512; the values feed subsequent candidate checks, including `ExtendedPayloadSize` calculations. Final pair-ranking semantics remain partly unresolved. The name does not describe a cryptographic proof. |
| `startAuthenticatedShortTXTPolling` | In the exact 8.0.22 (934) library, this name and its corresponding short-TXT subsystem strings/function names were not found. In 8.1.22 (955), two inline-tree entries inside `authenticateAutomatic` (PCs `0x1c8324c` and `0x1c83310`) expose the same inlined body on the bit-set and bit-clear success branches. It sets `shortTXTConfig.authenticated=true` and closes the optional `shortTXTProbeEvidence+0x00` notification channel. The actual `sendShortTXTLoop` is launched earlier by `newLimitedDNSPacketConn.func2`; `pollShortTXT` still sends a tier-0 query when `allowEDNS=false`, so this method is an authentication/EDNS-eligibility transition, not the poll-loop launcher. Treat this as a 955-specific reverse-engineering result. |
| Bond server / `bond.send` buffering | The recovered `libaio.so` Go function table has `bond.Client`, `Bridge`, `send`, `distribute`, `writeLane`, `receive`, `writeAll`, `closeLanes` and `sessionPool.handleBond`, but no `bond.Server`/server-side acceptor. `bond.send` constructs two capacity-8 channels of `*bond.frame` and preallocates eight 0x2010-byte frames (65,664 bytes total); `writeLane`/`distribute` use cancellation-aware channel selects. The capacity is internal shared staging; it is not proven to be eight frames per lane. |
| `bond.Client` / `bond.Bridge` / `bond.distribute` / `bond.receive` | The client opens 2–8 lanes with a 34-byte preface (`random[32]`, lane count, 1-based lane index) and requires a one-byte `0x01` acknowledgement per lane within 30 seconds. Frames are `uint16_be(length) || payload`, 1–8192 bytes; round-robin send/receive, no frame sequence ID. Source EOF drains send queues but sends no EOF marker/half-close; EOF/read error on any lane returns an error, triggers Bridge cancellation and closes all lanes. The 32-byte preface semantics and server interoperability remain open. |
| `sessionPool.accept` / `slowdns.handle` / `handleBond` | The interface call in `sessionPool.accept` is `context.Context.Err()` (itab slot `+0x28`), not a stream call. The normal handler directly calls `smux.(*Session).OpenStream`; the bond handler directly opens a stream on each participating smux session and passes the collected streams to a bonding routine. Bond aggregation semantics remain open. |
| `shortTXTWindow` | The map key is `random16-A | counter16 | random16-B`; the two random halves come from a fresh four-byte `crypto/rand.Read` result and the middle field is the incrementing connection counter at `DNSPacketConn+0x38`. Each 56-byte map value is two `time.Time` blocks plus a qword: send timestamp at offsets 0–23, expiry timestamp at 24–47, and selected EDNS UDP payload size at 48–55. The expiry timestamp is also used in scheduling the next poll; a cached earliest expiry at receiver `+0x50..+0x67` drives scans/deletion. Startup in `sendShortTXTLoop` copies a 0x78-byte rodata template at VA `0x54e078`: `+0x08=4`, `+0x18=100 ms`, and `+0x38..+0x4f` is all zero; it patches a separate `time.Time` at `+0x20..+0x37` with `time.Now()+100 ms`, plus config/evidence fields at `+0x68/+0x70`. `receive` updates the duration EWMA at window `+0x10` as (7×old+new)/8 and writes a 24-byte `time.Time` deadline at `+0x38..+0x4f`, equal to `now + clamp(3×EWMA, 300 ms, 1 s)`. `handleShortTXTReply` directly calls it at PC `0x1c9f520` after matching the structured event's tuple/tier. On writer error, `sentPoll` feeds failure to `shortTXTEDNS.observe`, clears the full EDNS deadline, doubles `+0x18` up to 2 s and does not register a pending map entry. On successful write it inserts the pending entry with expiry `now + clamp(4×EWMA, 500 ms, 2 s)`; if the EDNS deadline is still live it schedules the next poll at now+1 ms, otherwise it doubles `+0x18` up to 2 s. `expire` maintains the separate earliest map-expiry cache. In the standard configured `+0x62=0` path, evidence is nil and the startup deadline is zero; tier-0 replies bypass the handler, while the only identified deadline writer is reached from matched nonzero-tier events, so the inspected state machine has a bootstrap cycle. Treat this as a strong static finding for 8.1.22, not proof against an external/uninspected state initializer. The field at window `+0x08` has an AIMD-like adjustment (+1 to 64 when pending load meets its threshold; halves with a floor of 4 when no live entries remain); its hard outbound-cap role is not proven. |
| `sendShortTXTLoop` | Started by `newLimitedDNSPacketConn.func2` before Noise authentication. Its select covers the poll timer, reply-event channel config `+0x08`, `RemoteMap.SendQueue`, optional auth channel (`shortTXTProbeEvidence+0x00`) and shutdown queue `DNSPacketConn+0x60`. In 8.1.22 (955), the inlined auth method closes that channel and sets config `authenticated`; the loop's auth case computes `Now()+300 ms` but does not reuse the returned value. Subsequent `pollShortTXT` checks `authenticated && (now < shortTXTWindow+0x38 || shortTXTProbeEvidence != nil)` before allowing a nonzero EDNS tier. |
| `pollShortTXT` / `shortTXTEDNS.pollTier` | In 8.1.22 (955), `pollShortTXT` computes `allowEDNS = authenticated && (now.Before(shortTXTWindow+0x38) || shortTXTProbeEvidence != nil)` and passes it to `pollTier`. When false, `pollTier` returns tier 0 immediately; when true, the adaptive scheduler can select 0/768/1024/1232. Poll construction then calls `newShortTXTQuery` (fresh random 32-bit seed split into DNS Transaction ID base and envelope u16 base, plus the incrementing 16-bit connection counter), writer and window accounting. This EDNS permission gate is not a new DNS QTYPE and does not change the short-TXT query's TXT/IN question format. |
| `calibrateShortRecordPair` | The selection flow is now known: `selectCalibratedRecord` routes FF10 to `selectCalibratedShortTXT`; the dedicated function checks a per-key cache and `resolveSTCalibration` can test an existing pair or run `calibrateShortRecordPair`. The exact pair field meanings and the return-struct fields applied by the caller remain unknown. |
| `unverifiedExtendedSTError` | The error symbol exists; the cause, state transition and recovery behavior are unknown. |
| `stopUnansweredExtendedST` | A `time.AfterFunc` watchdog monitors the unbuffered channel at short-TXT config `+0x28`; its callback performs a non-blocking receive and calls the attempt `CancelFunc` if the channel is not ready. A qualifying decoded answer closes this channel from `observeSTQueryReply`. Delay is positive duration/3 capped at 2 s (default 6 s → 2 s). The returned stop closure is called after `authenticateAutomatic` returns. It does not start the poll loop. |
| Interoperability | No preserved independent ST server vector or packet capture proves that a third-party client can exchange ST traffic with the Engine A server. |

The strings `ST`, `FT`, `RX`, `VX`, `TU`, `HC`, `BX`, and `LC` must not be converted into standard DNS QTYPE values by guesswork.

## 7. Current implementation boundary

The production C path retains the six tested conventional carriers: TXT, NS, CNAME, SRV, MX and NULL. EA-2 calibration and EA-3 cache-backed selection operate only over those six.

The following are intentionally out of scope until their wire contract is verified:

- an ST QTYPE or private record-type registry entry;
- short-TXT calibration/proof generation;
- extended-ST query construction;
- authenticated short-TXT polling;
- a fallback or negotiation state machine for unverified ST;
- CLI, LuCI, UCI or OpenWrt exposure for these modes.

No code path should report ST as supported based solely on the symbol names above.

## 8. Evidence needed before implementation

A defensible ST specification needs evidence from at least one of these sources:

1. A legitimately obtained native library/DEX binary from the exact Engine A build, so the relevant function bodies and call sites can be inspected rather than inferred from strings.
2. A packet capture from a controlled Engine A client/server exchange that includes the DNS question, complete response RDATA and relevant polling/handshake exchanges, with the test profile and server version known.
3. Public server-side source code or independently published golden request/response vectors that define the exact ST contract.
4. A clean-room reference server written from that specification, plus independent golden vectors and malformed-input tests.

For each discovered wire field, the record should include byte offset, width, endianness, allowed values, length bounds, authentication coverage, fragmentation/reassembly behavior and error handling. Query construction and response decoding should be independently tested.

## 9. Next research tasks

- The **client-side 8.1.22 (955) Short-TXT poll/receive audit is closed for the recovered call graph**. §§3.38–3.40 establish that shortTXTWindow.wait gates the sender by pending-map occupancy and timestamps, not by the adaptive +0x08 field; a positive wait makes pollShortTXT return before another write. The single sendShortTXTLoop call path therefore behaves as one outstanding poll at a time. The +0x08 field is adaptive state but is not a hard send-window cap. A matched response must pass pending-key and EDNS-tier checks, then shortTXTWindow.receive consumes the pending key; later duplicates no longer match. Packet bodies are extracted from two-byte BigEndian length frames and queued individually to KCP. No independent ST count/index reassembly was found in this client receive path; KCP frg grouping is a separate layer.
- The watchdogs are now distinguished. stopUnansweredExtendedST owns a first-qualifying-response watchdog (positive timeout / 3, capped at 2 s). A separate attemptRecord.func1 callback refreshes the attempt guard to 6 s after Noise opens. On context cancellation, attemptRecord.func2 closes the QueuePacketConn and invokes a captured cleanup hook. The hook's concrete target remains caller-specific/opaque; the observed close sequence is documented in §3.40.
- A scan of the complete Library listing found no Engine A-labelled PCAP, response capture, or golden-vector artifact. The recovered APKM is a client binary, not a server oracle. Therefore the remaining integration blocker is external protocol evidence, not another client-side call-site search: obtain an Engine A request/response exchange or independent server source/vectors.
- Still required from that external evidence: full server response-RDATA contract; server-side token and tuple validation; cryptographic/integrity coverage; server error/negative-response behaviour; fragment ordering, duplicate policy, reassembly and delivery semantics. The client's observed TXT concatenation and KCP body framing do not answer these server-side questions.
- Preserve the bounded version caveat: build 934 (8.0.22 Patch 2) has only negative symbol/string evidence for named shortTXT functions; do not back-port build 955 state offsets or timer behaviour to 934. The bond lane preface/ACK and 8192-byte frame semantics also still require an independent server reference; keep that work separate from ST response framing.
- After the external contract is recovered, write byte-level request/response definitions and independent golden vectors, then test malformed, duplicate, reordered and truncated cases and a bidirectional authenticated exchange before implementing the C encoder/decoder.

**EA-4 gate:** no ST encoder/decoder or UI option is accepted until the exact request/response format and an independent interoperability fixture are documented and validated.

### 3.19 Post-Noise branch cross-check and calibration-session lifetime

The surrounding caller paths were checked to distinguish a temporary calibration handshake from a retained application session:

- Both `measureCalibrationRecord` and `measureSTCalibration` call `attemptRecord` with the caller-options byte that becomes `automaticSession+0x50` set to 1. Once `attemptRecord` succeeds, each routine registers deferred cleanup that calls `automaticSession.close`. `measureSTCalibration` reads `shortTXTCalibrationProof` and calculates payload-capacity checks before that cleanup runs. `measureCalibrationRecord` extracts its result fields and then runs the same cleanup. These two paths therefore use the short-TXT Noise session as a bounded calibration measurement and close it before returning; they do not demonstrate a long-lived application data connection.
- The caller `selectCalibratedShortTXT` consumes calibration results/cache state and returns a selected record/profile result. Its path does not itself return the measurement session as a live data connection; the temporary attempt is closed by the measurement helper.
- A cross-reference scan of direct calls to `newClientMultiplexer` found the call from `authenticateAutomatic` on the branch where `automaticSession+0x50` bit 0 is clear, plus the separate ordinary `slowdns.run` path. When that session bit is set, `authenticateAutomatic` does not call `newClientMultiplexer`.
- The previously confusing `acceptLocalStreams` and `sessionPool.accept` symbols were checked against their actual callees. `acceptLocalStreams` calls `net.(*TCPListener).Accept`; `sessionPool.accept` calls `net.(*TCPListener).AcceptTCP`. They are local TCP-listener acceptance/routing routines, not calls to `smux.Session.AcceptStream`. They do not identify the missing framing above the short-TXT Noise connection.
- Consequently, the evidence distinguishes the normal bit-clear branch, which explicitly constructs smux over Noise, from the bit-set branch, whose recovered direct callers are the two bounded calibration helpers that read measurement results and close the session. No retained application-level consumer is demonstrated for the bit-set branch in this 955 call graph. Do not infer smux, raw SSH, or another application protocol for it; only reopen that question if a different entry point or build provides contrary direct-call evidence.

### 3.20 Resolver-selected entrypoint and the automatic single-session call chain (8.1.22 build)

The resolver-selected native entrypoint was followed by AArch64 direct-call edges rather than inferred from its symbol name:

- `slowdns.StartResolverSelectedSessionsWithSocketProtector` is at **0x1c87640–0x1c87910**. Its body parses a supplied address with `net/netip.ParseAddr` (direct call at PC **0x1c87730**) and passes the parsed value to `slowdns.isPublicResolverIP` (PC **0x1c877ac**). A failed parse/validation takes an error-return path. This establishes an address-validation gate; the complete resolver-selection policy and its inputs are not yet decoded.
- The same entrypoint has a separate guard for an input string beginning with the eight literal bytes `https://` when its length is at least eight; that branch returns an error. Do not infer a DNS-over-HTTPS transport from this check.
- On the accepted path it calls `slowdns.startConfiguredSessionsOptions` at PC **0x1c878dc** (callee PC **0x1c87b30**, inside function range **0x1c87ae0–0x1c88130**).
- `startConfiguredSessionsOptions` invokes `(*automaticOptions).configureRecord` at PC **0x1c87c54**, then calls `slowdns.startAutomaticInstance` at PC **0x1c880c8**.
- The launched `startAutomaticInstance.func4` goroutine calls `slowdns.runAutomatic` at PC **0x1c7f19c**. In `runAutomatic`, the direct call at PC **0x1c7e7c8** is `selectAuthenticatedRecord`; after selection, the direct call at PC **0x1c7e9d4** is `acceptLocalStreams`.
- Therefore, the directly recovered resolver-selected route is **resolver address validation → configured automatic options → automatic instance → runAutomatic → selectAuthenticatedRecord → acceptLocalStreams**. The name `StartResolverSelectedSessionsWithSocketProtector` alone does not prove its cache format, ranking, retry cursor, cooldown or multi-endpoint failure policy. Those semantics still require their own call-site and state audit.

### 3.21 The session-pool path is separate from the resolver-selected automatic path

The session-pool functions are real, but their existence must not be conflated with the resolver-selected chain above:

- `slowdns.runSessionPool` is a separate function at **0x1c9b0e0–0x1c9b3c0**. Its body calls `validateSessionCount`, `net.ListenTCP`, `authenticateSessionPool` (PC **0x1c9b280**) and then `(*sessionPool).accept` (PC **0x1c9b32c**).
- `authenticateSessionPool` separately calls `selectAuthenticatedRecord`, then `pooledRecordOrder`, constructs per-candidate workers, and waits for their results. This is a pool-specific candidate race.
- The direct call chain recovered for `StartResolverSelectedSessionsWithSocketProtector` enters `runAutomatic`, not `runSessionPool`. No direct edge from `runAutomatic` into `runSessionPool` or `authenticateSessionPool` was recovered in its function body. Do not describe the normal resolver-selected path as the session-pool path.
- `(*sessionPool).accept` accepts local TCP connections. Its ordinary branch dispatches to `slowdns.handle`; its bond branch dispatches to `(*sessionPool).handleBond`. In the normal `slowdns.handle` branch, the direct `smux.(*Session).OpenStream` call is at PC **0x1c8f518**. These facts describe the pool path and do not change the independently recovered `runAutomatic` chain.
- The prior interpretation that the standard configured/resolver-selected route was proven to be a `runSessionPool` route is withdrawn. Keep the session-pool and bonded-session findings as separate APK entry-path research until their public wrapper callers are directly chained.

### 3.22 Bonded smux-lane handshake and byte-stream framing

The bond package used by `sessionPool.handleBond` has a separate per-lane handshake and stream framing above smux. These fields are directly visible in `bond/wire.go` and `bond/stream.go` disassembly:

- `bond.Client` accepts a lane count from **2 through 8**; values outside this range are rejected before the bridge starts.
- It allocates a **34-byte** preface and fills it with `crypto/rand.Read`. It then overwrites byte 32 with the lane count. Before writing to each lane, it overwrites byte 33 with that lane's **1-based index**. Thus all lanes in one bond operation carry the same first 32 random bytes and lane-count byte, while their final byte identifies the lane. The meaning of the shared 32-byte random field is not established; do not assign it a protocol name beyond “shared random preface field”.
- The client writes the complete 34-byte preface to each lane using `bond.writeAll`, then reads at least one byte from that lane. The acknowledgement must be exactly **`0x01`**; a different value or a failed read aborts setup. Each lane is given a deadline at approximately **30 seconds** for this exchange, and its deadline is cleared after the acknowledgement succeeds. The byte-level handshake is mapped; cryptographic binding or server-side validation semantics of the random field are not.
- After all lanes acknowledge, `bond.Client` enters `bond.Bridge`, which starts `bond.send` and `bond.receive` concurrently and collects both results. If the first result is non-nil, Bridge calls its context cancel function and runs a `sync.Once` cleanup that closes **every** non-nil lane before waiting for the other direction to return. At function exit it also runs the shared cancellation/close cleanup. Thus an error from either direction is a whole-bond failure, not an invitation to skip one lane and continue.
- In the outbound direction, `bond.distribute` reads from the source stream into a payload area with a maximum read size of **8192 bytes**. Every positive read becomes one chunk and is assigned to lanes in fixed round-robin order (`0, 1, ... laneCount−1`, then repeat). `bond.writeLane` takes the queued chunk, writes its two-byte length in **BigEndian** immediately before the body, and delegates to `bond.writeAll`; that helper retries partial `Write` results until the full frame is written or an error/zero-progress result occurs. The maximum serialized lane frame is therefore **8194 bytes** (2-byte prefix + 8192-byte payload). `bond.distribute` treats `io.EOF` from its source as normal end-of-input (after forwarding any positive final read), and `bond.send` closes its per-lane work queues and waits for writer workers. A `writeLane` worker exits when its queue closes; it does not write a zero-length EOF frame and does not call `Close` or `CloseWrite` on its lane stream. Thus source EOF ends the local send direction but does not itself signal an EOF/half-close to the remote peer; the receive direction remains active.
- In the inbound direction, `bond.receive` visits the lane readers in the same round-robin order. It reads the two-byte BigEndian length, rejects **zero** and values greater than **8192**, then reads exactly that many body bytes and queues the body for the output stream. The receive parser consumes only this length and body; no per-frame sequence number, lane ID or reordering field is decoded. Ordering therefore relies on the matching round-robin assignment/read schedule rather than a visible frame sequence field. Any read error—including EOF or a truncated header/body—returns from `bond.receive`; it does not skip the failed lane or resynchronize on another lane. Bridge treats that non-nil result as a bond-level failure and closes all lanes.
- This bond framing is nested above independently opened smux streams. It is not the DNS/ST envelope, the two-byte KCP packet-body length, or the two-byte Noise encrypted-record length. A bond lane frame is **`uint16_be(payload_length) || payload`** inside one smux stream.

Implementation cautions: the disassembly establishes the client's preface and receive validation. It does not provide an independent server vector, and the random 32-byte field's semantics remain unknown. Do not implement or expose this proprietary lane protocol until a server-side fixture or captured exchange confirms both directions.
### 3.23 Bond implementation scope and bounded frame staging

The recovered Go function table for the inspected `libaio.so` contains the following bond-related functions: `bond.Client`, `bond.Bridge`, `bond.send`, `bond.distribute`, `bond.writeLane`, `bond.receive`, `bond.writeAll`, `bond.closeLanes`, and `slowdns.(*sessionPool).handleBond`. The scan did **not** find a `bond.Server`, server-side lane acceptor, or matching bond server-handshake entry point in this client library. This is a bounded negative finding about the recovered function table for this APK's native library; it does not establish that the Engine A server implementation is absent from the server product or another binary.

`bond.send` exposes bounded internal buffering:

- It creates two channels using the same channel type, each with capacity **8** (`runtime.makechan` receives `8` for both). The type metadata and use sites associate these with pointers to `bond.frame`; the function also allocates exactly **eight** frame objects and sends those pointers into one of the channels before starting lane writer workers.
- Each allocated frame object has a Go type size of **0x2010 bytes (8208 bytes)**. The writer reads the frame's recorded payload length from the object and serializes a two-byte length plus the payload; the frame object is reused through a channel after the write path. Eight preallocated objects account for **65,664 bytes** of frame-object storage before channel/goroutine overhead.
- `bond.writeLane` waits using a select that includes its frame-channel receive and cancellation. `bond.distribute` also uses a select when handing a frame to the selected lane path and can leave the wait through the cancellation case. This is bounded channel-based staging with cancellation-aware blocking, so a saturated stage can apply backpressure rather than allowing an unbounded frame queue.
- The two capacity-8 channels are constructed in `bond.send`, but this pass does **not** prove that either capacity is independently allocated per lane. Do not describe this as eight queued frames per lane. The exact division between reusable-frame pool and dispatch queue, and the per-lane queue topology, remain unresolved.

The static Go function-name scan for this library found no `bond.Server` or accept-side bond counterpart; only the client implementation listed above is present in the recovered bond package function set. Consequently the 34-byte preface and `0x01` acknowledgement are established as **client transmit / client expected-response behavior**, not as a reconstructed server implementation or interoperability proof.
### 3.18 Noise transport-record framing, plaintext stream, and smux handoff

The post-KCP Noise wrapper was traced through `noise.newSocket`, `noise.newSocket.func1`, `noise.(*socket).Read/Write`, `noise.readMessage`, and `noise.writeMessage`:

- The Noise framing helpers use a **two-byte big-endian length prefix**. `readMessage` reads a uint16 through `encoding/binary.BigEndian`, allocates that many bytes, and uses `io.ReadFull` to reconstruct exactly one framed message from the underlying `io.Reader`. `writeMessage` performs the corresponding uint16 BigEndian length encoding on the writer side for Noise handshake messages.
- After the handshake establishes transport cipher state, `noise.newSocket` constructs an `io.Pipe` and starts a receive goroutine. That goroutine repeatedly calls `readMessage` on the underlying connection, passes each complete ciphertext record to the AEAD `Open` method, and writes the resulting plaintext to the pipe writer. `noise.(*socket).Read` delegates to the pipe reader. Thus the consumer reads a continuous plaintext `net.Conn`-style stream; it does not see the two-byte Noise record prefix or ciphertext tag.
- `noise.(*socket).Write` splits plaintext writes into chunks of at most **0x4000 (16,384) bytes**. For each chunk it reserves **0x12 (18) bytes** of overhead, seals the plaintext with the transport AEAD, writes the ciphertext length (excluding its two-byte prefix) as a big-endian uint16 at the start of the output buffer, and writes the complete length-prefixed record to the underlying connection. The 18-byte overhead is the two-byte record prefix plus the 16-byte AEAD tag. The sender's maximum record body is therefore 16,400 bytes, with a 16,402-byte complete framed write. The 16,384-byte limit is confirmed on the local write path; no matching explicit receive-side 16,384-byte cap was recovered in `readMessage`.
- The receive goroutine's `io.ReadFull` framing is important: KCP stream-mode reads may return arbitrary chunks of the byte stream, but `readMessage` continues reading until the prefixed Noise record body is complete. KCP datagram boundaries, KCP segment boundaries, and Noise record boundaries therefore do not have to coincide.
- In the ordinary post-authentication branch, `authenticateAutomatic` calls `slowdns.newClientMultiplexer` with the Noise connection. That function builds a smux config and calls `smux.Client(conn, config)`; smux therefore operates on the **decrypted Noise plaintext stream** and adds its own multiplexed frame/stream protocol above Noise.
- The post-Noise mux decision uses bit 0 of `automaticSession+0x50`, the same field that selects the FF10 Noise constructor. When clear, `authenticateAutomatic` calls `newClientMultiplexer` over the Noise connection. When set—as in the two traced short-TXT calibration-measurement helpers—it takes a separate callback/state branch and does **not** call `newClientMultiplexer` in this function. The exact higher-level consumer/framing for the bit-set branch remains unresolved; do not assume smux is used there merely because the bit-clear branch uses it.

The observed ordinary-path layering is therefore: **ST packet body → KCP stream → length-prefixed AEAD Noise records → decrypted byte stream → smux frames/streams**. For the short-TXT-specific post-Noise branch, the transport through Noise is mapped, but the layer above it remains open.

### 3.38 Poll gating, one-outstanding behaviour, and the actual role of +0x08 (8.1.22 build)

The full send scheduler was re-read from shortTXTWindow.wait (0x1c9f5b0–0x1c9f6f0), shortTXTWindow.expire (0x1c9f6f0–0x1c9f940), pollShortTXT (0x1c9efd0–0x1c9f1c0), and sendShortTXTLoop (0x1c9ea00–0x1c9ef10):

- wait first calls expire, then shortTXTEDNS.probeWait. If the probe wait is positive, it returns that wait immediately. Otherwise it checks the EDNS deadline at window +0x38..+0x4f.
- When the EDNS deadline is absent, wait writes the constant 4 to +0x08 (PC 0x1c9f644–0x1c9f64c). It then compares the **constant 1** against the pending map's current count. It does not compare map count with +0x08: the load of +0x08 at PC 0x1c9f63c is overwritten by the constant-1 assignment at 0x1c9f654 before the comparison at 0x1c9f66c.
- If the pending map is empty, wait computes delay from the pacing timestamp at +0x20..+0x37. If one or more pending entries exist, it computes delay from the cached earliest expiry at +0x50..+0x67. pollShortTXT calls wait at PC 0x1c9f028 and returns without writing whenever the resulting wait is positive. sendShortTXTLoop contains the single recovered direct call to pollShortTXT at PC 0x1c9edac.
- Thus the recovered 955 sender loop behaves as **at most one outstanding poll**: while a key remains pending and unexpired, the next pollShortTXT call waits for that expiry or an incoming event to consume the key. This is a property of this loop's gate, not a claim that the entire application or unseen external paths can never create another map entry.
- +0x08 is not a hard concurrency cap. receive conditionally increments it (capped 64) using the post-reply map count and half of its previous value; expire reduces it with a floor of 4. The field may be adaptive bookkeeping for other conditions, but the inspected wait send gate does not use it as the pending-count threshold. The former hard-cap hypothesis is withdrawn.
- The rest of the receive-window writes are now separated: +0x10 holds the EWMA response-time estimate; +0x08 is the adaptive scalar above; +0x38..+0x4f is the EDNS eligibility deadline; and +0x50..+0x67 caches the earliest pending-map expiry. receive does not reset the base pacing interval at +0x18 or the next-pacing timestamp at +0x20..+0x37.

This corrects any earlier reading of +0x08 as a dynamic outbound window size. The conclusion is scoped to the recovered 8.1.22 (955) call graph.

### 3.39 Reply correlation, one-shot pending consumption, and the KCP queue boundary (8.1.22 build)

The structured nonzero-tier reply path was traced through handleShortTXTReply and shortTXTWindow.receive:

- handleShortTXTReply first expires stale entries, performs a lookup of the response's three-u16 pending key, and rejects the event if the key is absent. It then checks the live short-TXT EDNS state and verifies that the event's EDNS size corresponds to the selected/current tier and the value recorded in the pending entry. The queue path is reached only after these checks.
- For an accepted event, handleShortTXTReply calls queueShortTXTPackets and then shortTXTWindow.receive (direct call at PC 0x1c9f520). receive repeats the pending-key/value validation, removes the entry with runtime.mapdelete (PC 0x1c9fe5c), updates response EWMA and deadline state, and refreshes the earliest-expiry cache.
- Once that key has been consumed, a later event with the same key fails the pending-map lookup and does not reach the accepted queue path. This establishes client-side one-shot suppression for duplicate structured poll responses; it does not establish the server's duplicate-request policy or wire authentication.
- queueShortTXTPackets parses a sequence of two-byte BigEndian length-prefixed packet bodies. Each complete body is passed as one QueuePacketConn datagram; it does not itself collect separate byte-12 ST fragment indices into a cross-response assembly buffer. The inspected receiveShortTXT → handleShortTXTReply → queueShortTXTPackets chain contains no separate ST count/index reassembly routine. KCP's own frg-based grouping is downstream and must remain a separate protocol layer.
- Accordingly, client-side poll ACK/correlation and per-body packet framing are now mapped, but they do **not** reveal whether the server sends already-assembled TXT RDATA, how it orders fragments, or how the server handles missing, repeated or reordered fragments.

### 3.40 Attempt watchdogs and context-driven cleanup callback (8.1.22 build)

The attempt-level lifecycle was separated from the poll-loop timer and the first-response watchdog:

- stopUnansweredExtendedST installs an independent time.AfterFunc watchdog on the first-qualifying-response channel at short-TXT config +0x28. Its callback performs a non-blocking receive and cancels the attempt context if that channel is still open. Its delay is positive attempt timeout divided by three, capped at 2 s (default 6 s therefore produces 2 s). The returned timer-stop closure is invoked after authenticateAutomatic returns. This timer is not the 100 ms poll pacing timer.
- Separately, attemptRecord installs the function value attemptRecord.func1 at DNSPacketConn+0x80. After Noise opens, authenticateAutomatic invokes that function value; its body at 0x1c83f50 calls time.Timer.Reset(6s) (PC 0x1c83f78). This refreshes the attempt guard; it does not start sendShortTXTLoop, attach probe evidence, or create smux.
- A context cancellation handler is registered through context.AfterFunc in attemptRecord. Its callback is attemptRecord.func2 at 0x1c83ef0: it invokes QueuePacketConn.closeWithError(nil) (PC 0x1c83f24) and then invokes a captured interface cleanup hook (PC 0x1c83f34). A guarded branch also closes two optional session resource handles when the captured mode byte's bit 0 is set. The concrete identity of the captured hook is not stable from the closure body alone and remains caller-specific/opaque.
- The correct lifecycle reading is therefore: the Noise-success callback rearms an attempt-level 6 s guard; when the parent attempt context is cancelled (by timeout or another cancellation path), the registered cleanup closes the queue connection and invokes the captured cleanup hook. The separate first-response watchdog may cancel the context earlier. The three timer paths—poll pacing, first-response watchdog, and attempt guard—must not be conflated.

These are static lifecycle facts for build 955. They do not complete the missing server-side ST response/reassembly contract.
### 3.41 Resolver-selected entrypoint cross-check (8.1.22 build 955)

This section records the direct-call audit that corrects the earlier session-pool attribution. The relevant function ranges and PCs are preserved so the call chain can be reproduced from the original arm64 `libaio.so`:

- `StartResolverSelectedSessionsWithSocketProtector`: **0x1c87640–0x1c87910**; `net/netip.ParseAddr` at **0x1c87730**; `isPublicResolverIP` at **0x1c877ac**; call into `startConfiguredSessionsOptions` at **0x1c878dc**.
- `startConfiguredSessionsOptions`: **0x1c87ae0–0x1c88130**; `configureRecord` at **0x1c87c54**; `startAutomaticInstance` at **0x1c880c8**.
- `startAutomaticInstance.func4`: **0x1c7f070–0x1c7f260**; `runAutomatic` at **0x1c7f19c**.
- `runAutomatic`: **0x1c7e620–0x1c7ea60**; `selectAuthenticatedRecord` at **0x1c7e7c8**; `acceptLocalStreams` at **0x1c7e9d4**.
- Separate pool functions: `authenticateSessionPool` **0x1c9a6b0–0x1c9ad40** and `runSessionPool` **0x1c9b0e0–0x1c9b3c0**. `runSessionPool` calls `authenticateSessionPool` and `sessionPool.accept`; no direct call from the resolver-selected automatic chain into this pool path was identified.

The implementation implication is strict: a C resolver/cache supervisor must not be called APK-equivalent merely because both involve multiple DNS resolvers or because the APK also contains session-pool functions. Before changing the C runtime, decode the resolver-selected method's full inputs, address policy, resolver lifecycle, and its relationship to `selectAuthenticatedRecord`. The APKM contains client code only; no external server contract or interoperability result is established by this call graph.

### 3.42 Resolver UDP admission and the one-time IPv4 fallback (8.1.22 build 955)

The resolver transport helpers were followed separately from the top-level resolver-selected wrapper. The following facts are directly visible in the original arm64 binary:

**Address admission**

- `resolvePublicUDPResolver` calls Go's `net.ResolveUDPAddr("udp", address)`, converts the resulting 4-byte or 16-byte IP representation to `netip.Addr`, and passes it to `isPublicResolverIP`. Unsupported IP lengths and a failed public-address check return no resolver address.
- `isPublicResolverIP` reads a package-initialized `netip.Prefix`. The initialization code stores the literal **`64:ff9b::/96`**. The predicate calls the prefix containment check and Go `netip.Addr` classification helpers, including the global-unicast and private-address checks. Do not simplify this to “accept every public IP” or infer a generic NAT64 conversion; the exact branch semantics must be retained when implementing the predicate.
- The resolver-selected public wrapper separately parses one bare IP argument with `netip.ParseAddr` and calls `isPublicResolverIP`. This is distinct from the transport address processed later by `resolverSelection.dialAddress`, which uses `net.SplitHostPort`. Do not pass a `host:port` string into the bare-IP parser.

**Bounded IPv6 to IPv4 fallback table**

- `fallbackIPv4ResolverAddr` returns no alternate address when its mode byte's bit 0 is set, the UDP address is nil, or the UDP address already contains a 4-byte IPv4 address.
- For a 16-byte IPv6 address, `fallbackIPv4ResolverIP` performs exact string/length comparisons against six entries. It does not extract arbitrary IPv4-embedded IPv6 values and does not implement a general prefix translation:

  | IPv6 input | IPv4 fallback |
  |---|---|
  | `2620:fe::9` | `9.9.9.10` |
  | `2620:fe::fe` | `9.9.9.9` |
  | `2001:4860:4860::8844` | `8.8.4.4` |
  | `2001:4860:4860::8888` | `8.8.8.8` |
  | `2606:4700:4700::1001` | `1.0.0.1` |
  | `2606:4700:4700::1111` | `1.1.1.1` |

- The constructed IPv4 UDP address retains the original port. If the original port is zero, the helper supplies **53**. An unmatched IPv6 address produces no fallback.

**Opening and switching the UDP connection**

- `resolverTransport.newObservedUDPPacketConn` first opens the primary UDP packet connection. It then calls `fallbackIPv4ResolverAddr`; if a mapped alternate exists, it tries to open a second UDP connection to that alternate. If no alternate exists or opening it fails, the function returns the ordinary primary connection. It wraps the two connections in `switchingPacketConn` only when both are available.
- `switchingPacketConn.WriteTo` writes through the active primary connection. After a write returns without an error, it calls `armFallbackTimer`. The timer is armed only when a fallback connection exists, no response has been marked seen, and no timer is already pending.
- The timer duration is exactly **1,200,000,000 ns (1.2 s)**. Its callback calls `switchToFallback`. This is a one-shot grace period measured from the first successful write; later writes do not keep extending an already armed timer.
- A successful `ReadFrom` calls `markResponseSeen`, which sets the response-seen state and stops/clears the pending fallback timer. Thus any successfully received response prevents the timer-triggered switch.
- The `ReadFrom` and `WriteTo` timeout-error paths can also call `switchToFallback` before returning to their retry path.
- `switchToFallback` closes the current primary connection, moves the fallback connection and destination into the active slots, clears the fallback slots and stops/clears the timer. No reverse switch or second fallback slot is present in this wrapper.

The observed behavior is therefore **one primary UDP endpoint plus at most one pre-opened mapped IPv4 fallback, with a one-time switch after 1.2 s without a response or on a UDP timeout**. It is not a ranked list of DNS resolvers, a per-resolver cache, a rotating candidate cursor, or a reconnect-time ranking policy.

Function/body references from the inspected binary: `resolvePublicUDPResolver` body **0x1c99b10**; `isPublicResolverIP` body **0x1c99c30**; `fallbackIPv4ResolverAddr` body **0x1c99630**; `fallbackIPv4ResolverIP` body **0x1c99790**; `resolverTransport.newObservedUDPPacketConn` body **0x1c86fa0**; `switchingPacketConn.WriteTo` body **0x1c86060**; `ReadFrom` body **0x1c85f40**; `armFallbackTimer` body **0x1c86960**; `markResponseSeen` body **0x1c86b10**; and `switchToFallback` body **0x1c86c40**.


### 3.43 Resolver transport scheme dispatch (8.1.22 build 955)

The body of `resolverTransport.openObservedResolverPacketConn` contains explicit byte-prefix comparisons for these transport strings:

- **`https://`**: a separate prefix guard checks at least eight bytes and takes an error-return path. This is consistent with the resolver-selected wrapper's independent HTTPS-prefix rejection. Do not implement this as a DoH transport.
- **`tls://`** and **`dot://`**: both six-byte prefixes are tested in the scheme-selection body and converge on the branch that calls `resolverSelection.dotDialer` (direct call at PC **0x1c85640**). The exact TLS configuration, handshake, and fallback behavior inside this branch remain under audit; the symbol name and dispatch target are not enough to copy a presumed DoT configuration.
- **`udp://`**: the six-byte prefix has a separate branch. That branch calls `resolvePublicUDPResolver` (PC **0x1c857b0**) and then opens the observed UDP packet connection. The IPv6-to-IPv4 fallback described in §3.42 belongs to this UDP branch.
- `resolverSelection.dialAddress` is called by the configured-options setup path before `resolveUDPContext`; it parses a host-and-port pair with `net.SplitHostPort` and canonicalizes IP literals with `netip.ParseAddr`. `resolveUDPContext` again splits host and port, parses the port numerically and validates its range. A literal IP follows the local address-construction branch. For a hostname, the helper calls `(*net.Resolver).lookupIPAddr(ctx, "ip", host)`; the `+0x28` interface dispatches are `context.Context.Value` calls, not a custom DNS-resolver interface. See §3.45 for the exact first-answer behavior.

The dispatch proves distinct UDP and TLS/DoT setup branches, and an explicit HTTPS rejection. It does **not** yet prove the full option semantics or that every string accepted by one helper is accepted by every public entrypoint. Keep UDP fallback behavior isolated from the TLS/DoT dialer until the latter's own call graph is decoded.

Relevant bodies/call sites: `openObservedResolverPacketConn` **0x1c84fb0**; `resolverSelection.dialAddress` **0x1c99080**; `resolverSelection.dotDialer` **0x1c992f0**; `resolveUDPContext` **0x1c99d90**; UDP branch to `resolvePublicUDPResolver` at PC **0x1c857b0**; TLS/DoT branch to `dotDialer` at PC **0x1c85640**.



### 3.44 Standard resolver-selected startup disables the UDP IPv4 fallback (8.1.22 build 955)

The six-entry IPv6-to-IPv4 mapper and the one-shot switching connection described in §3.42 are present in the APK, but the standard resolver-selected startup path passes the disable bit. The value was traced from the public wrapper through the configured-session closure to the UDP connection constructor:

- In `StartResolverSelectedSessionsWithSocketProtector` (body **0x1c87690**), the caller writes byte value **1** to its stack argument at **SP+0x60** (PC **0x1c878cc–0x1c878d0**) immediately before calling `startConfiguredSessionsOptions` at PC **0x1c878dc**.
- `startConfiguredSessionsOptions` has a **0x3f0-byte** stack frame (body **0x1c87b30**). Its closure setup reads the incoming stack byte at **SP+0x450**, which aliases the caller's **SP+0x60**, and copies it into closure-context offset **+0x18** (PC **0x1c87f94–0x1c87f98**).
- The configured-options closure (body **0x1c88180**) copies that byte into the resolver-transport mode field at offset **+0x20** (PC **0x1c881ec–0x1c88248**).
- The UDP branch of `openObservedResolverPacketConn` (body **0x1c84fb0**) calls `newObservedUDPPacketConn` at PC **0x1c85958**. That constructor (body **0x1c86fa0**) reads the mode byte at receiver offset **+0x20** and passes it to `fallbackIPv4ResolverAddr` (PC **0x1c87008**).
- `fallbackIPv4ResolverAddr` tests bit 0 at PC **0x1c9964c** and returns no alternate address when that bit is set.

Therefore the standard `StartResolverSelectedSessionsWithSocketProtector` UDP route has **fallback disabled**. The six-address map and 1.2 s switch remain verified helper behavior, but they are not exercised by this standard resolver-selected route. For the UDP-only first C slice, retaining one primary UDP socket is consistent with the observed selected path; do not add the fallback wrapper to this route. Other startup paths with a zero mode byte would require separate evidence before being treated as in-scope.

### 3.45 Hostname lookup uses Go's combined IP network and the first answer (8.1.22 build 955)

The hostname branch of `resolveUDPContext` was traced through the call to Go's resolver and the resulting `net.UDPAddr` construction:

- After `net.SplitHostPort`, numeric port parsing, and `netip.ParseAddr(host)`, a hostname that is not a literal IP takes the resolver branch at PC **0x1c99fb4**.
- At PC **0x1c99fd8**, the code calls `(*net.Resolver).lookupIPAddr` (body **0x150d260**) with the supplied context, the two-byte network string **`"ip"`** (rodata VA **0x4b16d7**, length 2), and the hostname. This is the combined IP lookup network, rather than an explicit `"ip4"`-only query or separate sequential A-then-AAAA calls.
- The resolver returns a slice of `net.IPAddr`. A resolver error returns through the error path; an empty result produces an error. For a non-empty slice, `resolveUDPContext` reads the first element and copies its IP bytes and zone into the returned `net.UDPAddr` (PCs **0x1c9a048–0x1c9a0b4**). No loop over subsequent results appears in this helper. Thus this helper selects the **first address returned by Go's resolver** and does not retry the remaining A/AAAA results if later socket opening fails.
- The interface method calls at receiver/itab offset **+0x28** in this function are `context.Context.Value` dispatches. They are not the identity of a custom resolver interface. Their caller-specific context values are not needed to establish the hostname's `lookupIPAddr(ctx, "ip", host)` call and first-slice-element selection.
- Literal IPv4/IPv6 input bypasses hostname lookup and is converted locally to the UDP address. This remains distinct from the public wrapper's separate bare-IP parsing/admission check described in §§3.41–3.42.

**C implementation alignment:** the UDP transport now gives hostname lookups `AF_UNSPEC` and uses the first `getaddrinfo` result, matching the APK's dual-stack lookup shape and first-answer-only policy at a high level. The ordering produced by the host libc resolver is not proven identical to Go 1.26.8's Android resolver path, so this is not a claim of byte-for-byte resolver-selection equivalence. The C path does not iterate over later addresses after a first-result open failure.

This is static client evidence for the inspected 8.1.22 (955) arm64 library. It does not establish the DNS implementation's A/AAAA ordering on every Android device or external resolver.

### 3.46 Resolver-selected wrapper argument positions and endpoint handoff (8.1.22 build 955)

The relevant public-wrapper inputs are now mapped by their exact DEX parameter positions. The native method on `dev.epro.slowdns.Slowdns` has 18 explicit parameters and this descriptor:

```text
(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;JZLjava/lang/String;Ldev/epro/slowdns/DestinationObserver;Ldev/epro/slowdns/SocketProtector;Ljava/lang/String;Ljava/lang/String;JZJJZLjava/lang/String;)V
```

Parameter names are not present in the native DEX declaration; the positional labels below are therefore deliberate and do not assign guessed source-level names.

- **String parameter #4** is passed in the Go string register pair `x6/x7`. The wrapper checks the length is at least eight and compares the first eight bytes with the literal `https://` at PCs **0x1c877b8–0x1c877e0**. This is the URL/scheme input, not the bare IP parsed below.
- **String parameter #18** is the final string pair in the incoming stack argument area: data pointer at wrapper `SP+0x190`, length at `SP+0x198`. The wrapper passes this pair to `netip.ParseAddr` at PCs **0x1c87728–0x1c87730**. On parse success, it calls `isPublicResolverIP` at **0x1c877ac**; a false result returns an error through **0x1c878ec**. This parameter must therefore be a bare IP literal, not a `host:port` endpoint.
- The successful `netip.ParseAddr` result is a three-word `netip.Addr` value. The wrapper forwards those three words to `startConfiguredSessionsOptions` at stack offsets **+0x68, +0x70, +0x78**, and writes mode byte **1** at **+0x60** immediately before the call at **0x1c878dc**. The mode byte's bit 0 disables the IPv4 fallback, as already traced in §3.44.
- Within `startConfiguredSessionsOptions`, String parameter #4 is captured by the configured-options closure. The closure splits the scheme-bearing value at the `://` delimiter; the resulting resolver `host:port` value is passed into `resolverSelection.dialAddress` at **0x1c88348**, then into `resolveUDPContext` at **0x1c88358**.
- The same `dialAddress` call receives the three-word `netip.Addr` created from String parameter #18, alongside the String #4-derived endpoint. Therefore the wrapper's public-IP admission value and its scheme/host-port endpoint are **two distinct caller inputs that converge in resolver selection**. They are not interchangeable and must not be collapsed into one C string or compared for equality by assumption.

**What remains unresolved:** the full semantic use of the supplied `netip.Addr` inside `resolverSelection.dialAddress`—in particular, the precise branch that relates it to a literal endpoint versus a hostname's later `lookupIPAddr` result—still needs to be decoded before implementing resolver-selected API parity. The remaining DEX parameters also have not all been assigned source-level names.

**Implementation consequence:** the current C `-udp ENDPOINT` argument remains an endpoint parser, not an implementation of the APK's two-input resolver-selected API. Do not impose String #18's bare-IP requirement on every C `-udp` endpoint, and do not silently treat String #4 as the admission IP.

This is static evidence for the HTTP Custom 8.1.22 (955) arm64 library. It does not establish behavior for other APK versions or startup entrypoints.

### 3.47 Standard resolver-selected startup pins the destination IP before resolveUDPContext (8.1.22 build 955)

The call through `resolverSelection.dialAddress` now establishes how the two arguments from §3.46 converge:

- `dialAddress` receives the parsed three-word `netip.Addr` from String parameter #18 and the scheme-derived `host:port` value from String parameter #4.
- It calls `net.SplitHostPort` on the endpoint at **0x1c990c8**, then calls `netip.ParseAddr` on the split host at **0x1c990e0**.
- If the endpoint host parses as an IP literal, the parsed address is compared with the separately supplied `netip.Addr`. A mismatch takes the error return at **0x1c99240**; a matching literal is accepted.
- If the endpoint host does not parse as an IP literal, the function stringifies the supplied `netip.Addr` through `netip.Addr.String` at **0x1c991ac** and uses that IP as the destination host. It checks whether the canonical IP string contains a colon at **0x1c991b8** so the IPv6 form can be bracketed when rebuilding the host-and-port string. The port comes from the original `net.SplitHostPort` result.
- The normalized IP-and-port string is then passed by the configured closure into `resolveUDPContext` at **0x1c88358**. `resolveUDPContext` immediately applies `net.SplitHostPort` to that string; because `dialAddress` has supplied an IP literal, this standard resolver-selected path takes the literal-IP construction branch, not the hostname `lookupIPAddr(ctx, "ip", host)` branch described in §3.45.

Therefore, on this standard resolver-selected startup path, String parameter #18 is the **authoritative destination IP**. String parameter #4 supplies the scheme-bearing endpoint and port; a literal host in it must match the authoritative IP, while a non-literal host is replaced with that IP before UDP dialing. The hostname lookup behavior in §3.45 remains a real helper branch, but it is not exercised after this wrapper's `dialAddress` normalization.

**C implementation boundary:** the current C `-udp ENDPOINT` form accepts one endpoint and resolves a hostname itself. It does not yet represent the APK wrapper's distinct `endpoint + authoritative bare IP` inputs. Do not claim resolver-selected API parity from the current one-argument endpoint parser, and do not remove generic hostname support merely because this specific wrapper pins an IP.

This is static call-path evidence for HTTP Custom 8.1.22 (955). It does not establish how the app UI obtains the two input strings; DEX call-site tracing remains necessary before deciding how C should expose the two-input form.

### 3.48 JNI bridge exists, but no direct DEX caller was recovered (8.1.22 build 955)

The resolver-selected wrapper is exposed through JNI, but its application-side caller has not been identified:

- The DEX declaration `Slowdns.startResolverSelectedSessionsWithSocketProtector` is a static native method (method index **4016** in the supplied `classes4.dex`) with the 18-parameter descriptor recorded in §3.46.
- The arm64 library exports `Java_dev_epro_slowdns_Slowdns_startResolverSelectedSessionsWithSocketProtector` at **0x22b0c68**. This JNI trampoline converts the Java String arguments into Go string values and calls `proxyslowdns__StartResolverSelectedSessionsWithSocketProtector` at **0x22b0ed8**. The native bridge confirms that the DEX parameter sequence is forwarded into the Go wrapper; it does not identify which app screen or configuration supplies those values.
- A scan of all five DEX files in the supplied base APK found **no direct `invoke-*` instruction whose method reference targets this native method**. The method-name string appears as its declaration in `classes4.dex`; no corresponding declaration-name string or direct invoke reference was found in the other four DEX files. The DEX files also contain no call-site IDs for `invoke-custom`.
- This absence does **not** prove the native entrypoint is dead or never called. Reflection, dynamically loaded code, an external module, or a caller outside the supplied base APK could still invoke it. No such caller has yet been demonstrated.

**Current evidence boundary:** the native argument positions and resolver behavior are decoded, but the app-side source of String #4 and String #18 remains unknown. Do not infer a user-facing setting, default value, or C CLI mapping from the existence of the JNI method alone.

### 3.49 Static DEX/JNI and dynamic-class-loader audit of the resolver-selected wrapper (8.1.22 build 955)

This follow-up checked whether the resolver-selected native entrypoint is reached indirectly from the supplied application package rather than by a direct DEX invocation.

**Reproducible input set**

- APKM: `Engine-A.apkm`, SHA-256 **564ac41154414a0124e4add25b3236baac57c9aadc3d123379f3afeeb19db9ad**.
- Extracted `base.apk`, SHA-256 **7b5e6f3d579d9e73507c3b68e6c366ae03aad4fa5b083a4a198ee48c6bad2ba0**.
- The base APK contains five DEX files: `classes.dex`, `classes2.dex`, `classes3.dex`, `classes4.dex`, and `classes5.dex`. Their SHA-256 values, in that order, are **1df4da13925f515e1d83d8ee1b3358e0c6c4976aefd188335f522b1d154da722**, **70c2941108691e78335eed2b7271e9a5751816ebe926a59f4e3dfa5228b6a8c6**, **8bd4225935f8f40e23a6df1f4144a48e5dbd78f69740d80b089840d57ae9cc98**, **6b7f62e4989ac99fc279b8cb61bd2cf7fb5efc47ecbb7b3e200e6062c2e7bc37**, and **b13e2fdaf6af189545be64410538f3b862073f1b15921325cc317a838d435d6f**.
- Arm64 `libaio.so`, SHA-256 **83755753ad69c4c2bebef9c8daf532aa9060e0b69523cfd8d771a3a95d49012a**.

**DEX call-site results**

- `Slowdns.startResolverSelectedSessionsWithSocketProtector` is a static native declaration in `classes4.dex` (method-id index **4016**). It has no DEX code body.
- Scanning code items in all five DEX files found **zero** `invoke-virtual`, `invoke-static`, `invoke-direct`, `invoke-interface`, or range-invoke instructions whose method reference targets this native declaration.
- The same scan found **zero** `const-class`/type-use code references to `Ldev/epro/slowdns/Slowdns;` outside the declaration's own class metadata, and no code `const-string` containing either the dotted class name `dev.epro.slowdns.Slowdns` or the exact method name `startResolverSelectedSessionsWithSocketProtector`.
- Reflection APIs are present elsewhere in the APK. The reviewed `Class.forName`, `Class.getMethod`, `Class.getDeclaredMethod`, `Method.invoke`, and `ClassLoader.loadClass` call sites do not contain a target class/method string or a DEX type reference to this wrapper. This rules out a directly visible constant-name reflection call in the supplied DEX; it cannot rule out a name assembled at runtime from fragments, native code, or code delivered from outside the package.

**JNI export and registration**

- The arm64 library exports `Java_dev_epro_slowdns_Slowdns_startResolverSelectedSessionsWithSocketProtector` at **0x22b0c68**. That JNI trampoline converts the supplied Java arguments and calls `proxyslowdns__StartResolverSelectedSessionsWithSocketProtector` at **0x22aa14c**, consistent with the Go wrapper mapping recorded in §§3.41 and 3.46–3.47.
- `JNI_OnLoad` at **0x22b7ee0** obtains the JNI environment through the JavaVM function-table entry at offset **0x30**, passing version **0x00010006** (JNI 1.6). It returns that version on success or **-1** on failure. Its 104-byte body contains no `RegisterNatives` call; the inspected wrapper is exported under its ordinary `Java_...` JNI symbol.
- The DEX declaration is therefore available as a conventional native method, but the supplied DEX does not demonstrate an application-side call to it.

**Dynamic code and split inventory**

- The APKM contains `base.apk` plus density and ABI configuration splits. It does not contain a separate feature split with additional DEX files or a packaged secondary application JAR.
- The DEX contains dynamic class-loader code, but the concrete `DexClassLoader` sites are in `ads_mobile_sdk` classes (one formats a temporary `.dex` path; another names `com.google.ccc.abuse.droidguard.DroidGuard`). A `PathClassLoader` site names the Google Play Services Cronet module `com.google.android.gms.cronet_dynamite`. A generic `DelegateLastClassLoader` helper also exists under an obfuscated `dev/epro/r0` class, but no DEX reference from that helper to `dev/epro/slowdns/Slowdns` was found. None of these call sites establishes that an external module invokes the resolver-selected wrapper.
- `assets/mcodes.json` is a mobile-operator MCC/MNC data file (top-level `operators` array), not an application DEX/JAR payload.

**Conclusion and limit**

No static caller was recovered in the supplied 8.1.22 (955) base APK. The JNI export makes the native method callable through JNI, but the base package does not show which app component, external module, or runtime-reflection path (if any) invokes it. Do not assign String #4 or String #18 to a user-visible field, do not add a second C CLI argument, and do not claim the resolver-selected wrapper is used during the observed app flow without a runtime trace or another package containing its caller.


### 3.50 Broader DEX cross-reference of all Slowdns methods (8.1.22 build 955)

A final pass broadened the call-site scan from the resolver-selected wrapper to every method owned by `Ldev/epro/slowdns/Slowdns;` across all five DEX files in the supplied base APK.

- The scan found exactly four direct DEX method-reference call sites targeting any `Slowdns` method: `Slowdns.touch` is invoked from the class initializers (`<clinit>`) of `DNSPacketConn`, `HTTPPacketConn`, and `TLSPacketConn`; `Slowdns._init` is invoked once from `Slowdns.<clinit>`.
- No direct DEX `invoke-*` call site targets a native network-start method on `Slowdns`. This includes the resolver-selected entrypoint and the other `start...` startup methods declared by the class. The previously observed `touch` and `_init` calls are initialization hooks, not demonstrated network-session startup calls.
- This expands the negative static result beyond the single wrapper in §3.49: the supplied base APK contains no statically visible Java/DEX call to a `Slowdns.start...` entrypoint. It still does **not** prove that those methods are dead or never called. Runtime-assembled reflection names, JNI/native callers, code loaded from outside the APK, or a different app package remain outside this static DEX call-site result.

**Consequence:** there is still no evidence-based way to assign String #4 or String #18 to a user-visible control or configuration field. Keep EA-5 blocked for APK call-path alignment until a runtime invocation trace or another package containing the caller is available.
