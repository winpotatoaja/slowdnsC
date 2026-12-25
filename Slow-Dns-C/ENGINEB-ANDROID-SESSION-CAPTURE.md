# Engine B Android live-session packet capture

This capture is the next evidence gate for the native C XQ investigation. It must come from one successful connection made by the official Android app using the profile that currently works on the device.

Do not change the profile, resolver, or network between the Android session and the comparison. Do not share the SSH password, private keys, or account credentials.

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

   Use the bridge that actually carries the phone's traffic. If this router uses a different bridge name, substitute that interface below.
4. Start a short DNS-only capture, replacing `PHONE_IP` with the confirmed address:

   ```sh
   tcpdump -ni br-lan -s0 -B 4096 -U \
     -w /tmp/engineb-android-session.pcap \
     "host PHONE_IP and udp port 53"
   ```

   Leave this running while performing exactly one connection attempt in the official Engine B Android app with the profile that is known to work. Wait until the app reports connected and leave it connected for a few seconds so the first XQ exchange and follow-up packets are captured. Stop tcpdump with Ctrl-C.
5. Check that the capture is non-empty:

   ```sh
   ls -lh /tmp/engineb-android-session.pcap
   tcpdump -nn -r /tmp/engineb-android-session.pcap | head -40
   ```

6. Copy the PCAP from the router to a trusted computer using SCP, then attach the PCAP file here. Delete the temporary router copy after confirming the transfer.

If there are no packets, first verify that the phone is using this router and that the selected interface sees its traffic. Do not broaden the capture to all devices as the first reaction. If the working app uses a non-UDP/53 resolver transport, report that fact before changing the capture filter.

## What the comparison will extract

The comparison is about protocol behavior, not account credentials. The PCAP will be decoded for:

- source/destination IP and port, resolver/authoritative destination, packet direction and timing;
- DNS transaction ID, QNAME labels (including the AUTO and `0` carrier-label distinction), QTYPE, QCLASS, RD, EDNS UDP size and response RCODE/answer data;
- decoded Base32 carrier envelope, ClientID, mask seed and XQ packet flags/counter/ACK/SACK/DATA sequence;
- the sequence of Android requests, retries, acknowledgements and server responses before and after the first Noise length-prefix/body writes.

The existing C-side reference is the single-flight capture from [Run #51821465397](https://github.com/winpotatoaja/slowdnsC/actions/runs/51821465397), artifact `engineb-xq-singleflight-51821465397`. The decisive comparison is whether Android sends the same first XQ sequence and whether it receives a response for the Noise body where C observed a retry followed by REJECT.

## Privacy and handling

The filter records only DNS UDP packets from/to the selected phone IP, not the phone's SSH/TCP payloads. DNS tunnel QNAMEs contain encoded protocol payloads and should still be treated as private diagnostic material. Capture only one short session and review the file before sharing it. Never include profile exports, passwords, client private keys, or GitHub secret values.
