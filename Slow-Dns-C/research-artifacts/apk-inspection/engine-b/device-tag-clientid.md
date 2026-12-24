# Engine B SC_DEVICE_TAG and ClientID construction

**Status:** statically reconstructed from the supplied Engine B APK and its embedded Go ARM64 library. This is not a live packet capture.

## Android wrapper evidence

- DEX class `Lw3/f0;` has a lazy static field `a`.
- Its initializer creates `La6/l;` and wraps it in `Lp4/j;` (lazy value).
- `La6/l.a()` allocates a byte array of length 3, instantiates `java.security.SecureRandom`, and calls `nextBytes(byte[])`.
- The three bytes are converted through the byte-array string helper before the lazy value is returned.
- The native-process launcher `Ls3/y2.e()` inserts that value into `ProcessBuilder.environment()` under the exact key `SC_DEVICE_TAG`, before starting `libdnstt.so`.

The random tag is therefore process-local; the APK does not use a fixed 3-byte constant in this path. The Go side's `hex.DecodeString` validation establishes that the environment representation is six hexadecimal characters (case-insensitive), decoding to the original three bytes.

## Go library evidence

The embedded library is a Go 1.27.3 Android ARM64 executable. Its Go pclntab identifies these functions:

- `main.deviceTagFromEnv`
- `main.stampDeviceTag`
- `main.scNewClientID`

Disassembly of `deviceTagFromEnv` shows the exact environment key `SC_DEVICE_TAG`, whitespace trimming, hexadecimal decoding, and acceptance only when the decoded length is 3 bytes.

Disassembly of `scNewClientID` shows an 8-byte cryptographically random ClientID is created first. When `deviceTagFromEnv` returns a valid tag, `stampDeviceTag` mutates that ClientID.

Disassembly of `stampDeviceTag` shows:
1. SHA-256 over the 20-byte ASCII prefix `sc-slowdns-device-v1` followed by the three raw tag bytes.
2. Copy of the three raw tag bytes into ClientID bytes 0..2.
3. Copy of the first two SHA-256 digest bytes into ClientID bytes 3..4.
4. ClientID bytes 5..7 remain from the original random 8-byte value.

Equivalent operation:

```python
client_id = bytearray(random_bytes(8))
stamp = sha256(b"sc-slowdns-device-v1" + device_tag).digest()
client_id[0:3] = device_tag
client_id[3:5] = stamp[0:2]
# client_id[5:8] remain random
```

## Probe changes

The live Noise NK probe now generates one random 3-byte device tag per probe process, then stamps each simulated process ClientID using the procedure above. The actual generated tag and ClientID are not printed into the report. The probe still uses a fresh ClientID for every resolver/QTYPE trial, as each trial models a separate client session.

## Limits

- This confirms the Android-side generation shape and Go-side ClientID mutation from static code evidence.
- It does not prove that the remote test server has the same device-tag feature enabled.
- A successful Noise NK response would validate the supplied server public key, but would not alone prove smux or application-level connectivity.
