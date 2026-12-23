#!/usr/bin/env python3
"""Safely unpack Engine-A.apkm and Engine-B.apk into separate research folders.

Uses only Python's standard library. It extracts APKM splits and APK contents,
writes SHA-256/file inventories, and runs the companion DEX metadata inspector.
Go build metadata and selected native strings are collected when tools exist.
It does not decompile or execute the app.
"""
from __future__ import annotations
import argparse, hashlib, io, json, re, shutil, stat, subprocess, sys, zipfile
from pathlib import Path, PurePosixPath

DEFAULT_NAMES = {"a": "Engine-A.apkm", "b": "Engine-B.apk"}
MAX_FILE = 1024 * 1024 * 1024
MAX_TOTAL = 2 * 1024 * 1024 * 1024

def sha256(path):
    h = hashlib.sha256()
    with Path(path).open("rb") as f:
        for block in iter(lambda: f.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()

def safe_path(root, name):
    name = name.replace("\\", "/")
    p = PurePosixPath(name)
    if p.is_absolute() or not p.parts or any(x in ("", ".", "..") for x in p.parts):
        raise ValueError(f"Unsafe ZIP path: {name!r}")
    out = root.joinpath(*p.parts)
    base, resolved = root.resolve(), out.resolve()
    if resolved != base and base not in resolved.parents:
        raise ValueError(f"ZIP path escapes output: {name!r}")
    return out

def extract_zip(zf, root, budget):
    count = 0
    for info in zf.infolist():
        if info.is_dir():
            continue
        if info.file_size < 0 or info.file_size > MAX_FILE:
            raise ValueError(f"ZIP member exceeds 1 GiB limit: {info.filename}")
        budget[0] += info.file_size
        if budget[0] > MAX_TOTAL:
            raise ValueError("Expanded data exceeds 2 GiB safety limit")
        mode = (info.external_attr >> 16) & 0xFFFF
        if stat.S_IFMT(mode) not in (0, stat.S_IFREG):
            raise ValueError(f"Non-regular ZIP member rejected: {info.filename}")
        target = safe_path(root, info.filename)
        target.parent.mkdir(parents=True, exist_ok=True)
        written = 0
        with zf.open(info) as src, target.open("wb") as dst:
            while True:
                block = src.read(1024 * 1024)
                if not block:
                    break
                written += len(block)
                if written > info.file_size or written > MAX_FILE:
                    raise ValueError(f"Expanded-size mismatch: {info.filename}")
                dst.write(block)
        if written != info.file_size:
            raise ValueError(f"Truncated ZIP member: {info.filename}")
        count += 1
    return count

def wrap_member(outer, info):
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w", compression=zipfile.ZIP_STORED) as z:
        z.writestr(info.filename, outer.read(info))
    return stream.getvalue()

def collect_metadata(engine_dir, engine):
    inspector = Path(__file__).with_name("dex_metadata_inspector.py")
    dex_files = sorted(engine_dir.rglob("*.dex"))
    if inspector.is_file() and dex_files:
        r = subprocess.run(
            [sys.executable, str(inspector), "--engine", engine, *map(str, dex_files)],
            capture_output=True, text=True, check=False)
        report = r.stdout
        if r.stderr:
            report += "\n\n# STDERR\n" + r.stderr
        if r.returncode:
            report += f"\n# Inspector exit code: {r.returncode}\n"
    else:
        report = "No DEX files found or dex_metadata_inspector.py is missing.\n"
    (engine_dir / "dex-inspection.txt").write_text(report, encoding="utf-8")

    target = "libaio.so" if engine == "a" else "libdnstt.so"
    native = sorted(p for p in engine_dir.rglob(target) if p.is_file())
    go, strings = shutil.which("go"), shutil.which("strings")
    go_lines = ["# Go build metadata; binaries are not executed."]
    symbol_lines = ["# Filtered printable strings; evidence only, not source code."]
    pattern = re.compile(
        r"slowdns|calibr|record.?type|chooseRecordType|sc_records|qname|edns|"
        r"short.?txt|extendedST|automaticSession|bonded|Start.*Sessions|"
        r"DNSPacketConn|HTTPPacketConn|TLSPacketConn", re.I)
    for so in native:
        rel = so.relative_to(engine_dir).as_posix()
        go_lines.append(f"\n## {rel}")
        if go:
            r = subprocess.run([go, "version", "-m", str(so)], capture_output=True, text=True)
            go_lines.append((r.stdout or r.stderr).rstrip())
        else:
            go_lines.append("Go toolchain unavailable; skipped.")
        symbol_lines.append(f"\n## {rel}")
        if strings:
            r = subprocess.run([strings, "-a", str(so)], capture_output=True, text=True)
            matches = [line for line in r.stdout.splitlines() if pattern.search(line)]
            symbol_lines.extend(matches[:1000] or ["No matching strings found."])
        else:
            symbol_lines.append("strings utility unavailable; skipped.")
    if not native:
        go_lines.append("Target native library not found.")
        symbol_lines.append("Target native library not found.")
    (engine_dir / "go-build-info.txt").write_text("\n".join(go_lines) + "\n", encoding="utf-8")
    (engine_dir / "native-symbol-evidence.txt").write_text(
        "\n".join(symbol_lines) + "\n", encoding="utf-8")

def unpack(engine, source, output_root, force):
    if not source.is_file():
        raise FileNotFoundError(source)
    dest = output_root / f"Engine-{engine.upper()}"
    if dest.exists():
        if not force:
            raise FileExistsError(f"{dest} exists; use --force to replace it")
        shutil.rmtree(dest)
    dest.mkdir(parents=True)
    budget, splits = [0], []
    try:
        with zipfile.ZipFile(source) as outer:
            bad = outer.testzip()
            if bad:
                raise ValueError(f"Archive CRC error: {bad}")
            if engine == "a":
                meta, parts = dest / "container-metadata", dest / "split-apks"
                meta.mkdir(); parts.mkdir()
                for info in outer.infolist():
                    if info.is_dir() or info.filename.startswith("META-INF/"):
                        continue
                    name = PurePosixPath(info.filename.replace("\\", "/")).name
                    if name.lower().endswith(".apk"):
                        payload = outer.read(info)
                        split_dir = parts / Path(name).stem
                        split_dir.mkdir(parents=True)
                        with zipfile.ZipFile(io.BytesIO(payload)) as nested:
                            bad = nested.testzip()
                            if bad:
                                raise ValueError(f"Split APK CRC error: {name}:{bad}")
                            files = extract_zip(nested, split_dir, budget)
                        splits.append({
                            "archive_member": info.filename,
                            "output": split_dir.relative_to(dest).as_posix(),
                            "size_bytes": len(payload),
                            "sha256": hashlib.sha256(payload).hexdigest(),
                            "files_extracted": files})
                    elif info.file_size <= 10 * 1024 * 1024:
                        with zipfile.ZipFile(io.BytesIO(wrap_member(outer, info))) as one:
                            extract_zip(one, meta, budget)
            else:
                apk_dir = dest / "apk"
                apk_dir.mkdir()
                extract_zip(outer, apk_dir, budget)
    except zipfile.BadZipFile as exc:
        raise ValueError(f"Invalid APK/APKM ZIP archive: {source}") from exc

    digest = sha256(source)
    (dest / "source.sha256").write_text(f"{digest}  {source.name}\n", encoding="utf-8")
    (dest / "nested-apks.json").write_text(json.dumps(splits, indent=2) + "\n", encoding="utf-8")
    inventory = [(p.relative_to(dest).as_posix(), p.stat().st_size)
                 for p in sorted(dest.rglob("*")) if p.is_file()]
    with (dest / "file-inventory.tsv").open("w", encoding="utf-8") as f:
        f.write("path\tsize_bytes\n")
        for name, size in inventory:
            f.write(f"{name}\t{size}\n")
    collect_metadata(dest, engine)
    return {
        "engine": engine.upper(), "input": str(source), "sha256": digest,
        "output": str(dest), "expanded_bytes": budget[0],
        "files_extracted": len(inventory), "splits": splits,
        "dex_files": [p.relative_to(dest).as_posix() for p in sorted(dest.rglob("*.dex"))]}

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--engine", choices=("a", "b", "all"), default="all")
    p.add_argument("--input-dir", type=Path, default=Path.cwd())
    p.add_argument("--output-dir", type=Path, default=Path("unpacked-engines"))
    p.add_argument("--engine-a-file", type=Path)
    p.add_argument("--engine-b-file", type=Path)
    p.add_argument("--force", action="store_true",
                   help="replace existing Engine-A/Engine-B output folders")
    args = p.parse_args()
    input_dir, output_dir = args.input_dir.expanduser().resolve(), args.output_dir.expanduser().resolve()
    selected = ("a", "b") if args.engine == "all" else (args.engine,)
    results = []
    try:
        for engine in selected:
            explicit = args.engine_a_file if engine == "a" else args.engine_b_file
            source = explicit.expanduser().resolve() if explicit else input_dir / DEFAULT_NAMES[engine]
            if not source.is_file() and not explicit:
                suffix = ".apkm" if engine == "a" else ".apk"
                found = [p for p in input_dir.iterdir() if p.is_file() and p.suffix.lower() == suffix]
                if len(found) == 1:
                    source = found[0]
            results.append(unpack(engine, source, output_dir, args.force))
    except (OSError, ValueError, zipfile.BadZipFile, subprocess.SubprocessError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    output_dir.mkdir(parents=True, exist_ok=True)
    summary = output_dir / "unpack-summary.json"
    summary.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(results, indent=2))
    print(f"\nSummary: {summary}")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
