# SlowDNS APK Research Archive

This directory contains the persistent, text-based artifacts produced while inspecting two user-supplied Android packages. Neutral labels are used throughout:

- **Engine A**: the APKM bundle with arm64-v8a and armeabi-v7a splits.
- **Engine B**: the standalone APK containing the Go DNSTT client library.

The archive is intended to let future sessions continue the analysis without depending on the original chat session or its temporary extraction directory.

## Contents

| Path | Contents |
|---|---|
| `input-checksums.sha256` | SHA-256 fingerprints of the two supplied input packages. |
| `engine-a/dex-inspection.txt` | Targeted DEX strings, classes, method signatures, and fields from all five DEX files inspected for Engine A. |
| `engine-a/go-build-info.txt` | Go build metadata and embedded module/dependency versions from the arm64 native library. |
| `engine-a/native-symbol-evidence.txt` | Filtered printable native symbol/string evidence for calibration, short-TXT, ST-query, and session-related routines. |
| `engine-a/extracted-file-inventory.txt` | Extraction counts, total size, DEX and native-library inventory summary. |
| `engine-a/oss-notices.md` | The OSS notice file bundled with the supplied package. |
| `engine-b/dex-inspection.txt` | Targeted DEX strings, the `SlowDnsRecordType` enum fields, configuration fields, and related method signatures. |
| `engine-b/go-build-info.txt` | Go build metadata, VCS revision, and embedded module/dependency versions for the DNSTT client library. |
| `engine-b/native-symbol-evidence.txt` | Filtered native strings identifying record selection and the `dns/sc_records.go` code path. |
| `engine-b/extracted-file-inventory.txt` | Extraction counts, total size, DEX and native-library inventory summary. |
| `engine-b/slowdns-notices-manifest.txt` | Provenance, size, first line, and SHA-256 of the bundled SlowDNS notice. |
| `tools/dex_metadata_inspector.py` | Small Python parser used to extract targeted DEX metadata from DEX files. |

## Evidence limits

- This is a **static inspection archive**, not a decompiled source-code distribution.
- The original APK/APKM files, DEX binaries, native `.so` libraries, compiled resources, and proprietary application assets are deliberately not committed here. Extraction inventory files are summaries rather than full file-by-file archives.
- Native symbol names and printable strings are evidence that names/data are present in the binary; they do not, by themselves, prove the full behavior or exact wire encoding.
- The Engine B enum lists selectable DNS RR names, but actual interoperability still requires client/server test vectors.
- No comparative runtime throughput or latency benchmark was performed as part of this static archive.
- `input-checksums.sha256` can be used to verify that a subsequently supplied source package is byte-for-byte identical to the one inspected. The original inputs must be supplied again for deeper binary-level work. Bundled broad OSS notices are recorded by manifest and fingerprint rather than copied in full.

## Reproducibility

The DEX inspector can be run with Python 3 against extracted DEX files:

```sh
python3 tools/dex_metadata_inspector.py --engine a path/to/classes.dex
# or use --engine b for Engine B
```

The parser prints only targeted strings and selected class signatures relevant to the inspection. Native build metadata was collected with `go version -m`; focused symbol/string evidence was collected with `strings` and text filtering.

## Naming policy

Engine A and Engine B are research labels only. Future project modules, C source files, configuration keys, and LuCI labels must use neutral names and must not reuse either application's brand or package identity.
