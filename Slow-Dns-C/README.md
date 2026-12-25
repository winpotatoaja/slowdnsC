# SlowDNS C implementation

> **Current Engine B objective:** complete a native C Engine B XQ tunnel (DNS carrier → XQ reliability → Noise → smux → SSH) and verify bidirectional SSH traffic against the real Engine B server. The current repository contains both the legacy DNSTT/KCP implementation and ongoing Engine B XQ work; they are separate protocol paths. Engine B XQ must not be treated as classic DNSTT/KCP.

**Execution plan:** [Engine B XQ Roadmap](ENGINEB-XQ-ROADMAP.md). This is the source of truth for milestones, acceptance gates, scope boundaries and the next implementation action. The [QTYPE implementation roadmap](QTYPE-IMPLEMENTATION-ROADMAP.md) is a separate research/implementation track and does not replace the Engine B XQ roadmap.

The Go client under `../Slow-Dns` is not the implementation target for this work. It may be used only as a narrow reference/oracle where that adds evidence.


The feature, CLI and build notes below describe the **existing legacy DNSTT/KCP path**. They are not the Engine B XQ implementation and must not be used as its completion criteria. The Go client under `../Slow-Dns` is not a development target; consult it only as a narrow reference/oracle when a specific protocol question requires it.

## Existing legacy DNSTT/KCP path

This path keeps the same user-facing executable name: **`slowdns`**.

### Implemented

- legacy DNSTT carrier framing: ClientID, E3 data / E8 poll markers, random padding, one-byte KCP datagram size, Base32 carriers and the custom compact Base64 carrier for NULL.
- UDP DNS transport supporting AUTO, NS, CNAME, NULL, MX, TXT and SRV; supported RR metadata and payload codecs are centralized in `src/carrier_registry.c`.
- AUTO probe order matches the Go client: TXT, NS, CNAME, SRV, MX, NULL. It probes every 2 seconds, replays cached initial KCP handshake PUSH packets when changing carriers, and locks only after receiving a KCP PUSH for the active conversation ID.
- DNS response parsing for TXT chunks, NULL RDATA, and name-carrier RDATA (NS/CNAME/MX/SRV), including MX/SRV fixed prefixes, compressed names and the `dnstt.invalid` placeholder suffix.
- QTYPE-aware domain-derived MTU, using the Base32-safe capacity for AUTO.
- KCP with 10 ms update worker, 512/512 windows, stream mode, immediate ACK flush and the native nodelay profile.
- Noise_NK_25519_ChaChaPoly_BLAKE2s and smux v2 implementation, with the existing C/Go interoperability coverage.

### Legacy build and run

The standalone build and OpenWrt package both produce the same executable name, `slowdns`:

```sh
make -C Slow-Dns-C
Slow-Dns-C/build/slowdns -udp 1.1.1.1:53 -pubkey-file server.pub -qtype auto \
  YOUR_DNS_ZONE 127.0.0.1:7000
```

QTYPE can be `auto`, `ns`, `cname`, `null`, `mx`, `txt` or `srv`. AUTO is the default. The CLI accepts `-kcp-window` (default `512`, range `1..4096`) and `-noise-timeout` (default `60s`; `0` disables the deadline) from the existing Passwall-SSH service. `-pubkey` accepts a 64-digit hexadecimal server public key; `-pubkey-file` accepts the same key on one line.

The OpenWrt package defined in this directory installs `/usr/bin/slowdns`. No LuCI, init, supervisor or `package/passwall-ssh` files are changed by the C implementation work.

### Legacy operational behavior

- The local TCP listener stays bound while the client retries a failed tunnel session.
- Failed initial handshakes and disconnected sessions are retried with exponential backoff from 1 to 30 seconds; the backoff resets after a session remains established for at least 30 seconds.
- The Noise NK handshake has a 60-second deadline and checks SIGINT/SIGTERM cancellation every 250 ms.
- KCP dead-link detection marks a session failed when the peer stops acknowledging retransmissions.
- Each accepted local TCP connection receives its own smux v2 stream; TCP EOF is forwarded as smux FIN.

### Legacy validation status

The repository tests cover QTYPE parsing, probe order, MTU calculation, the C/Go DNS echo transport, KCP, Noise, smux and the local TCP tunnel for the legacy path. These results do not establish Engine B XQ interoperability. Engine B acceptance criteria and current evidence are tracked only in [ENGINEB-XQ-ROADMAP.md](ENGINEB-XQ-ROADMAP.md).
