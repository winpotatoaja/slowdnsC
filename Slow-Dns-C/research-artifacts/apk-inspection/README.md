# SlowDNS APK Research Archive

This directory contains persistent text-based inspection artifacts for two user-supplied Android packages. They use neutral research labels:

- **Engine A** — `Engine-A.apkm`, an APKM container with a base APK and ABI/resource splits.
- **Engine B** — `Engine-B.apk`, a standalone APK.

The archive lets future sessions continue static analysis without depending on temporary files from the original chat session.

## Contents

| Path | Contents |
|---|---|
| `input-checksums.sha256` | SHA-256 fingerprints of the original packages under neutral filenames. |
| `engine-a/` | Engine A DEX, Go build, native-symbol, extraction, and notice-manifest evidence. |
| `engine-b/` | Engine B DEX, Go build, native-symbol, extraction, and notice-manifest evidence. |
| `tools/unpack_engines.py` | Safe APK/APKM extraction, inventory generation, and optional metadata collection. |
| `tools/dex_metadata_inspector.py` | Targeted DEX metadata parser; it does not decompile application code. |

## Input filenames

Place the inputs in one directory with these exact names:

- `Engine-A.apkm`
- `Engine-B.apk`

Renaming only changes the file names. It does not change the binary contents, package identifiers, signatures, or copyright status. The APK/APKM binaries are not currently included in this repository; only inspection reports and tools are stored here.

## Re-run extraction

Python 3 is sufficient for unpacking. Optional Go build metadata and native string collection require the `go` and `strings` utilities.

Unpack both packages:

```sh
python3 tools/unpack_engines.py --input-dir ./source-apks --output-dir ./unpacked-engines
```

Unpack only one package:

```sh
python3 tools/unpack_engines.py --engine a --input-dir ./source-apks
python3 tools/unpack_engines.py --engine b --input-dir ./source-apks
```

Use `--force` only when intentionally replacing existing Engine-A / Engine-B output folders. An explicit source path can also be supplied with `--engine-a-file` or `--engine-b-file`.

Expected output:

```text
unpacked-engines/
├── Engine-A/
│   ├── container-metadata/
│   ├── split-apks/
│   │   ├── base/
│   │   └── split_config.*
│   ├── dex-inspection.txt
│   ├── go-build-info.txt
│   ├── native-symbol-evidence.txt
│   └── file-inventory.tsv
├── Engine-B/
│   └── apk/
│       ├── classes.dex
│       └── lib/
└── unpack-summary.json
```

The extractor checks ZIP CRCs and rejects path traversal, non-regular ZIP members, and expanded data above its safety limits. It does not execute APK code. The DEX inspector prints selected strings, class fields, and method signatures; it is not a Java/Kotlin decompiler.

## Evidence limits

- This is a **static inspection archive**, not a decompiled source-code distribution.
- The original APK/APKM files, DEX binaries, native `.so` libraries, compiled resources, and proprietary application assets are deliberately not committed here.
- Native symbol names and printable strings are evidence that names/data are present in a binary; they do not, by themselves, prove full behavior or exact wire encoding.
- The Engine B enum lists selectable DNS RR names, but actual interoperability still requires client/server test vectors.
- No comparative runtime throughput or latency benchmark was performed.
- `input-checksums.sha256` verifies that a re-supplied input is byte-for-byte identical to the package previously inspected. Original package files are still required for deeper binary-level work.

## Naming policy

Engine A and Engine B are research labels only. Future project modules, C source files, configuration keys, and LuCI labels must use neutral names. Standard DNS RR names remain protocol identifiers.
