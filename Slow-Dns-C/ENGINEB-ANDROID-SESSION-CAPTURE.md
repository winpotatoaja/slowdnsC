# Engine B Android handshake packet capture

This capture is the next M2 evidence gate for the native C XQ investigation. Its purpose is to observe how the official Android app performs DNS AUTO, the first XQ packets, and the Noise handshake.

**A successful SSH login or a CONNECTED indicator is not required.** The existing test profile may have expired SSH credentials. That is still useful: capture one connection attempt and preserve the packets up to the point where the app reports an authentication/expiry error or disconnects. SSH authentication occurs after the DNS/XQ/Noise/smux layers; do not use SSH login success as the M2 handshake gate.

Do not change the profile, resolver, or network between the Android attempt and the C-side comparison. Do not share SSH passwords, private keys, or account credentials.

## Capture point

Capture on the OpenWrt router/gateway that carries the Android phone's Wi-Fi traffic. Prefer the LAN bridge (usually `br-lan`) rather than `any`: the previous C diagnostic used `any`, which recorded duplicate observations of packets on multiple virtual interfaces.

1. Connect the Android phone to that router's Wi-Fi. Temporarily disable mobile data so the session cannot silently use the cellular route.
2. On the router, identify the phone's current LAN address from the neighbor/DHCP table:

   ```sh
   ip neigh show dev br-lan
   cat /tmp/dhcp.leases
   ```

   Check the MAC/IP pair against the Android device. Do not guess the address.
3. Confirm the capture interface exists:

   ```sh
   tcpdump -D
   ```

   Use the bridge that actually carries the phone's traffic. If this router uses a different bridge name, substitute it below.
4. Start a short capture, replacing `PHONE_IP` with the confirmed address:

   ```sh
   tcpdump -ni br-lan -s0 -B 4096 -U \
     -w /tmp/engineb-android-session.pcap \
     "host PHONE_IP and (udp port 53 or tcp port 53 or tcp port 853)"
   ```

   While it is running, make exactly one connection attempt in the official Engine B Android app using the same profile under investigation. **Do not wait for CONNECTED.** Keep capturing until the app reports failure/expiry/disconnect, then leave the capture running for another 3–5 seconds and stop tcpdump with Ctrl-C. A failure after the Noise/smux stages is expected to be useful evidence.
5. Check that the capture is non-empty:

   ```sh
   ls -lh /tmp/engineb-android-session.pcap
   tcpdump -nn -r /tmp/engineb-android-session.pcap | head -60
   ```

6. Copy the PCAP from the router to a trusted computer using SCP, then attach the PCAP file here. Delete the temporary router copy after confirming the transfer.

If there are no DNS packets, first verify that the phone is using this router and that the selected interface sees its traffic. Do not broaden the capture to all devices as the first reaction. The filter includes DNS over TLS on TCP/853 but not DNS-over-HTTPS on TCP/443; if the app uses DoH or another resolver transport, note that and preserve the app log instead of treating an empty UDP/53 capture as proof that the DNS carrier did not run.

## What the comparison will extract

The comparison is about protocol behavior, not account credentials. The PCAP will be decoded for:

- source/destination IP and port, resolver/authoritative destination, packet direction and timing;
- DNS transaction ID, QNAME labels (including the AUTO and normal carrier-label `0` distinction), QTYPE, QCLASS, RD, EDNS UDP size and response RCODE/answer data;
- decoded Base32 carrier envelope, ClientID, mask seed and XQ packet flags/counter/ACK/SACK/DATA sequence;
- the order of Android requests, retries, acknowledgements and server responses around the two-byte Noise length-prefix write and the separate Noise message-body write.

The existing C-side reference is the single-flight capture from [Run #51821465397](https://github.com/winpotatoaja/slowdnsC/actions/runs/51821465397), artifact `engineb-xq-singleflight-51821465397`. The decisive comparison is whether Android sends the same first XQ sequence and how the server responds after the 48-byte Noise message 1 body.

Interpret results by layer:

- If AUTO succeeds and XQ exchanges begin, the expired SSH credential does not prevent us from analyzing the M2 handshake.
- If XQ sequence 0/1 and a Noise reply are observed, analyze the reply and test whether C authenticates it.
- If the app fails before any XQ DATA/Noise exchange, record the exact app log and DNS evidence; that attempt does not establish a successful handshake.
- If the app proceeds to smux/SSH and only then reports expired credentials, that is sufficient for M2 even though SSH authentication fails.

## Privacy and handling

The capture filter records only DNS/DoT traffic from/to the selected phone IP, not the phone's SSH/TCP payloads. DNS tunnel QNAMEs contain encoded protocol payloads and should still be treated as private diagnostic material. Capture only one short attempt and review the file before sharing it. Never include profile exports, passwords, client private keys, or GitHub secret values.
