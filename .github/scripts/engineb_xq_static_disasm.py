#!/usr/bin/env python3
"""Produce a focused, reproducible disassembly report for Engine B's XQ path."""
# Static review workflow: retain the Noise selection/boundary window for analysis.
from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
from pathlib import Path


EXPECTED_SHA256 = "518d5ff51d47542d7cb7f44f6ba9426aafcddcfb858ebb7954eec5c227214819"

WINDOWS = {
    "xq-path-and-tunnel": (0x715800, 0x719C00),
    "xq-endpoint-and-mask": (0x6EA900, 0x6EC000),
    "xq-sender-reliability": (0x6ECFE0, 0x6EDFC0),
    "noise-mode-and-boundaries": (0x6E8700, 0x6EA700),
}

SYMBOL_TERMS = (
    "xq", "noise.newclient", "noise.scclientstatickeypair",
    "scnewclientid", "stamdevicetag", "deviceTagFromEnv".lower(),
)


def run(command: list[str], output: Path) -> tuple[int, str]:
    result = subprocess.run(command, text=True, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, check=False)
    output.write_text(result.stdout, encoding="utf-8")
    return result.returncode, result.stdout


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", required=True, type=Path)
    parser.add_argument("--apk", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()

    args.out.mkdir(parents=True, exist_ok=True)
    if not args.binary.is_file() or not args.apk.is_file():
        raise SystemExit("APK or extracted ARM64 libdnstt.so is missing")

    apk_sha = hashlib.sha256(args.apk.read_bytes()).hexdigest()
    lib_sha = hashlib.sha256(args.binary.read_bytes()).hexdigest()
    (args.out / "sha256.txt").write_text(
        f"apk_sha256={apk_sha}\nlibdnstt_so_sha256={lib_sha}\n"
        f"expected_apk_sha256={EXPECTED_SHA256}\n",
        encoding="utf-8",
    )
    if apk_sha != EXPECTED_SHA256:
        raise SystemExit("APK SHA-256 does not match the previously inspected build")

    run(["file", str(args.binary)], args.out / "file.txt")
    run(["readelf", "-h", str(args.binary)], args.out / "elf-header.txt")
    run(["readelf", "-S", str(args.binary)], args.out / "elf-sections.txt")
    run(["readelf", "-Ws", str(args.binary)], args.out / "elf-symbols.txt")
    run(["go", "version", "-m", str(args.binary)], args.out / "go-build-info.txt")

    nm_code, nm_text = run(
        ["go", "tool", "nm", "-size", "-sort", "address", str(args.binary)],
        args.out / "go-nm-full.txt",
    )
    selected = []
    for line in nm_text.splitlines():
        parts = line.split(maxsplit=2)
        if len(parts) < 3:
            continue
        symbol = parts[2]
        lower = symbol.lower()
        if any(term in lower for term in SYMBOL_TERMS):
            selected.append(line)
    (args.out / "go-nm-xq-related.txt").write_text(
        "\n".join(selected) + ("\n" if selected else ""), encoding="utf-8"
    )
    (args.out / "tool-status.json").write_text(json.dumps({
        "go_tool_nm_exit_code": nm_code,
        "go_tool_nm_symbol_count": len(nm_text.splitlines()),
        "selected_xq_related_symbol_count": len(selected),
        "disassembly_windows": {
            name: {"start": hex(bounds[0]), "stop": hex(bounds[1])}
            for name, bounds in WINDOWS.items()
        },
        "note": "Function semantics must be inferred from disassembly and cross-checked; symbol names alone are not proof."
    }, indent=2) + "\n", encoding="utf-8")

    for name, (start, stop) in WINDOWS.items():
        run([
            "llvm-objdump", "-d", "-C", "--no-show-raw-insn",
            f"--start-address=0x{start:x}",
            f"--stop-address=0x{stop:x}",
            str(args.binary),
        ], args.out / f"{name}.asm")

    # Retain a small address-indexed view of likely control-flow symbols too.
    # This is supplemental: if Go has stripped its symbol table, the raw
    # disassembly windows still remain available for follow-up analysis.
    (args.out / "README.txt").write_text(
        "Engine B APK static XQ disassembly artifact.\n"
        "APK SHA-256 was checked against the prior inspection.\n"
        "ARM64 libdnstt.so is disassembled over the known XQ tunnel, endpoint/mask, "
        "and Noise selection/write-boundary address ranges.\n"
        "No runtime key material is extracted. No modified APK is produced.\n"
        "The disassembly is research evidence, not proof of server interoperability.\n",
        encoding="utf-8",
    )
    print(f"APK SHA-256 verified: {apk_sha}")
    print(f"ARM64 libdnstt.so SHA-256: {lib_sha}")
    print(f"Go symbol rows: {len(nm_text.splitlines())}; XQ-related selected rows: {len(selected)}")
    for name in WINDOWS:
        path = args.out / f"{name}.asm"
        print(f"{name}: {path.stat().st_size} bytes")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
