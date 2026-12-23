# Engine B DNS carrier test vectors

**Status:** synthetic positive vectors derived from Engine B ARM64 APK disassembly. They are not captured live DNS responses and have not been executed against the APK decoder.

| QTYPE | Code | Carrier format |
|---|---:|---|
| A | 1 | Indexed 4-byte address fragments |
| AAAA | 28 | Indexed 16-byte address fragments |
| CERT | 37 | Raw RDATA |
| CNAME | 5 | Base32 in DNS name RDATA |
| HTTPS | 65 | Private SvcParam key 0xff00 |
| MX | 15 | 2-byte preference + Base32 DNS name |
| NS | 2 | Base32 in DNS name RDATA |
| NULL | 10 | Raw RDATA |
| OPENPGPKEY | 61 | Raw RDATA |
| SRV | 33 | 6-byte header + Base32 DNS name |
| SSHFP | 44 | Raw RDATA |
| SVCB | 64 | Private SvcParam key 0xff00 |
| TLSA | 52 | Raw RDATA |
| TXT | 16 | Concatenated TXT character-strings |

Payload used by every positive vector: DE AD BE EF. Base32 sample: 32W353Y (standard uppercase alphabet without padding). Question: q0.ns-sgt.vipreem.my.id., QCLASS IN, flags 0x8180, DNS ID 0x1234.

A/AAAA use one-byte fragment indices; fragment zero begins with the two-byte big-endian total payload length. NS/CNAME carry Base32 in DNS name RDATA; MX skips a two-byte preference and SRV skips a six-byte header. SVCB/HTTPS use private SvcParam key 0xff00 with a root target. TXT character-string length bytes are excluded from the concatenated payload. CERT, NULL, OPENPGPKEY, SSHFP and TLSA return raw RDATA bytes.

The four-byte raw RDATA examples are decoder fixtures, not semantically complete records for those RR types. These vectors are synthetic, not live server captures, and have not been executed against the original APK decoder.
