#!/usr/bin/env python3
"""Focused Engine B XQ first-packet acceptance matrix (TXT/QTYPE 16)."""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import secrets
import socket
import struct
import time
from datetime import datetime, timezone
from pathlib import Path

import engineb_live_noise_probe as base
from engineb_live_qtype_probe import build_dns_query, encode_qname, safe_name, split_domain, wire_name
from engineb_carrier_vector_test import decode_response, unpack_dns


def make_variants(server_pub: bytes, device_tag: bytes):
    noise = base.NoiseNKInitiator(server_pub)
    stream = struct.pack("!H", len(noise.message1)) + noise.message1

    def tagged(packet: bytes):
        return base.new_sc_client_id(device_tag), packet

    def untagged(packet: bytes):
        return secrets.token_bytes(8), packet

    return [
        ("control_counter1_tagged", lambda: tagged(b"\x10" + struct.pack("!HH", 1, 0))),
        ("control_no_counter_tagged", lambda: tagged(b"\x00" + struct.pack("!H", 0))),
        ("noise_counter1_tagged_seq0", lambda: tagged(
            b"\x11" + struct.pack("!HHH", 1, 0, 0) + stream)),
        ("noise_no_counter_tagged_seq0", lambda: tagged(
            b"\x01" + struct.pack("!HH", 0, 0) + stream)),
        ("noise_counter1_tagged_seq1", lambda: tagged(
            b"\x11" + struct.pack("!HHH", 1, 0, 1) + stream)),
        ("noise_counter0_tagged_seq0", lambda: tagged(
            b"\x11" + struct.pack("!HHH", 0, 0, 0) + stream)),
        ("noise_counter2_tagged_seq0", lambda: tagged(
            b"\x11" + struct.pack("!HHH", 2, 0, 0) + stream)),
        ("noise_counter1_untagged_seq0", lambda: untagged(
            b"\x11" + struct.pack("!HHH", 1, 0, 0) + stream)),
    ]


def run_one(resolver: str, domain: str, zone_labels: list[str],
            name: str, factory, timeout: float, capture_dir: Path) -> dict:
    client_id, xq_packet = factory()
    dns_id = secrets.randbelow(65536)
    qname, _ = encode_qname(client_id, dns_id & 0xff, xq_packet, zone_labels)
    query = build_dns_query(qname, 16, dns_id)
    result = {
        "resolver": resolver,
        "variant": name,
        "dns_id": dns_id,
        "qtype": 16,
        "xq_request_len": len(xq_packet),
        "xq_request_hex": xq_packet.hex(),
        "client_id_tagged": name.endswith("_tagged_seq0") or "_tagged_" in name or name.endswith("_tagged"),
        "qname_wire_len": len(wire_name(qname.rstrip(".").split("."))),
    }

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    started = time.monotonic()
    try:
        sock.connect((resolver, 53))
        sock.send(query)
        wire = sock.recv(65535)
        result["elapsed_ms"] = round((time.monotonic() - started) * 1000)
        capture_dir.mkdir(parents=True, exist_ok=True)
        (capture_dir / f"{safe_name(resolver)}-{name}.dns").write_bytes(wire)

        flags, qd, ns, questions, answers, _ = unpack_dns(wire)
        result.update({
            "dns_flags": f"0x{flags:04x}",
            "dns_rcode": flags & 0x0f,
            "answer_count": len(answers),
        })
        if not flags & 0x8000:
            result["status"] = "DNS_NOT_RESPONSE"
            return result
        if struct.unpack_from("!H", wire, 0)[0] != dns_id:
            result["status"] = "DNS_ID_MISMATCH"
            return result
        if flags & 0x0f:
            result["status"] = f"DNS_RCODE_{flags & 0x0f}"
            return result

        payload = decode_response(wire, domain, 16)
        result["response_payload_hex"] = payload.hex()
        response = base.extract_xq(payload)
        result["xq_response"] = {k: v for k, v in response.items() if k != "data"}
        status = response.get("status", "XQ_UNCLASSIFIED")
        result["status"] = "XQ_REJECT" if status == "XQ_INVALID_OR_REJECT" else status
    except socket.timeout:
        result["elapsed_ms"] = round((time.monotonic() - started) * 1000)
        result["status"] = "DNS_TIMEOUT"
    except Exception as exc:
        result["elapsed_ms"] = round((time.monotonic() - started) * 1000)
        result["status"] = "PROBE_ERROR"
        result["error"] = str(exc)[:200]
    finally:
        sock.close()
    return result


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--domain", default="ns-sgt.vipreem.my.id")
    p.add_argument("--resolvers", default="1.1.1.1,8.8.8.8")
    p.add_argument("--timeout", type=float, default=3.0)
    p.add_argument("--delay", type=float, default=0.2)
    p.add_argument("--capture-dir", default="engineb-xq-matrix-captures")
    p.add_argument("--report", default="engineb-xq-initial-matrix.json")
    args = p.parse_args()

    keyhex = os.environ.get("SERVER_PUBKEY", "").strip()
    try:
        server_pub = bytes.fromhex(keyhex)
        if len(keyhex) != 64 or len(server_pub) != 32:
            raise ValueError("SERVER_PUBKEY must be 64 hexadecimal characters")
        zone_labels = split_domain(args.domain)
        resolvers = [str(ipaddress.IPv4Address(x.strip()))
                     for x in args.resolvers.split(",") if x.strip()]
        if not resolvers:
            raise ValueError("at least one resolver is required")
        if not 0.5 <= args.timeout <= 10 or not 0 <= args.delay <= 2:
            raise ValueError("timeout must be 0.5..10s and delay 0..2s")
    except ValueError as exc:
        p.error(str(exc))

    base.self_test()
    device_tag = secrets.token_bytes(3)
    capture_dir = Path(args.capture_dir)
    variants = make_variants(server_pub, device_tag)
    results = []

    for resolver in resolvers:
        for name, factory in variants:
            row = run_one(resolver, args.domain, zone_labels, name, factory,
                          args.timeout, capture_dir)
            results.append(row)
            print(
                f"[{resolver}] {name}: {row['status']} "
                f"payload={row.get('response_payload_hex', '-')} "
                f"rtt={row.get('elapsed_ms', 0)}ms",
                flush=True,
            )
            if args.delay:
                time.sleep(args.delay)

    summary = {}
    for row in results:
        summary.setdefault(row["variant"], {})
        status = row["status"]
        summary[row["variant"]][status] = summary[row["variant"]].get(status, 0) + 1

    report = {
        "scope": "Focused first-packet acceptance matrix for TXT/QTYPE 16. Each variant uses a new ClientID and one DNS request; it is diagnostic and not a production transport implementation.",
        "domain": args.domain,
        "resolvers": resolvers,
        "started_at": datetime.now(timezone.utc).isoformat(),
        "client_id_device_tag": "one random process-local 3-byte tag for tagged variants; value omitted",
        "variants": [name for name, _ in variants],
        "summary": summary,
        "results": results,
    }
    Path(args.report).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print("MATRIX_SUMMARY " + json.dumps(summary, sort_keys=True), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
