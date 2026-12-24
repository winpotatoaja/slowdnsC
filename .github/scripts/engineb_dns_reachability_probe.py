#!/usr/bin/env python3
"""Test direct delegated DNS service reachability before interpreting XQ failures."""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import secrets
import socket
import struct
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import dns.edns
import dns.exception
import dns.flags
import dns.message
import dns.query
import dns.rcode
import dns.rdatatype

from engineb_live_qtype_probe import build_dns_query, encode_qname, split_domain
from engineb_live_noise_probe import new_sc_client_id


EXPECTED_NS = "sgt.vipreem.my.id"
EXPECTED_IP = "129.226.95.101"


def query_summary(wire: bytes, expected_id: int) -> dict:
    msg = dns.message.from_wire(wire, one_rr_per_rrset=True)
    result = {
        "id": msg.id,
        "id_matches": msg.id == expected_id,
        "rcode": dns.rcode.to_text(msg.rcode()),
        "flags": f"0x{msg.flags:04x}",
        "aa": bool(msg.flags & dns.flags.AA),
        "ra": bool(msg.flags & dns.flags.RA),
        "tc": bool(msg.flags & dns.flags.TC),
        "rd": bool(msg.flags & dns.flags.RD),
        "answer_rrsets": len(msg.answer),
        "authority_rrsets": len(msg.authority),
        "additional_rrsets": len(msg.additional),
        "answer_types": sorted({dns.rdatatype.to_text(x.rdtype) for x in msg.answer}),
        "authority_types": sorted({dns.rdatatype.to_text(x.rdtype) for x in msg.authority}),
        "additional_types": sorted({dns.rdatatype.to_text(x.rdtype) for x in msg.additional}),
        "ede": [],
    }
    for opt in msg.options:
        if isinstance(opt, dns.edns.EDEOption):
            result["ede"].append({
                "info_code": int(opt.code),
                "info_text": getattr(dns.edns.EDECode(int(opt.code)), "name", "UNKNOWN").replace("_", " ").title(),
                "text": opt.text,
            })
    return result


def make_query(name: str, rdtype: str) -> dns.message.Message:
    msg = dns.message.make_query(name, rdtype, use_edns=False)
    msg.flags &= ~dns.flags.RD
    return msg


def probe_udp(target: str, name: str, rdtype: str, timeout: float) -> dict:
    msg = make_query(name, rdtype)
    started = time.monotonic()
    row = {"transport": "udp", "target": target, "name": name, "type": rdtype}
    try:
        response = dns.query.udp(msg, target, timeout=timeout, ignore_unexpected=True)
        row["elapsed_ms"] = round((time.monotonic() - started) * 1000)
        row["dns"] = query_summary(response.to_wire(), msg.id)
        row["status"] = "DNS_RESPONSE"
    except Exception as exc:
        row["elapsed_ms"] = round((time.monotonic() - started) * 1000)
        row["status"] = "DNS_TIMEOUT" if isinstance(exc, dns.exception.Timeout) else "DNS_ERROR"
        row["error"] = f"{type(exc).__name__}: {exc}"[:240]
    return row


def probe_tcp(target: str, name: str, rdtype: str, timeout: float) -> dict:
    msg = make_query(name, rdtype)
    started = time.monotonic()
    row = {"transport": "tcp", "target": target, "name": name, "type": rdtype}
    try:
        response = dns.query.tcp(msg, target, timeout=timeout)
        row["elapsed_ms"] = round((time.monotonic() - started) * 1000)
        row["dns"] = query_summary(response.to_wire(), msg.id)
        row["status"] = "DNS_RESPONSE"
    except Exception as exc:
        row["elapsed_ms"] = round((time.monotonic() - started) * 1000)
        row["status"] = "DNS_TIMEOUT" if isinstance(exc, dns.exception.Timeout) else "DNS_ERROR"
        row["error"] = f"{type(exc).__name__}: {exc}"[:240]
    return row


def probe_xq_control(target: str, domain: str, timeout: float) -> dict:
    device_tag = secrets.token_bytes(3)
    client_id = new_sc_client_id(device_tag)
    dns_id = secrets.randbelow(65536)
    seed = dns_id & 0xff
    # COUNTER-only packet: counter=1, cumulative ACK=0, no DATA/SACK.
    xq = b"\x10" + struct.pack("!HH", 1, 0)
    qname, _ = encode_qname(client_id, seed, xq, split_domain(domain))
    query = build_dns_query(qname, 16, dns_id)
    row = {
        "transport": "udp",
        "target": target,
        "purpose": "Engine B XQ empty/control poll",
        "name": qname,
        "type": "TXT",
        "dns_id": dns_id,
        "client_id": client_id.hex(),
        "qname_has_literal_zero_label": qname.rstrip(".").split(".")[-len(split_domain(domain))-1] == "0",
        "query_len": len(query),
        "xq_packet_hex": xq.hex(),
    }
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    started = time.monotonic()
    try:
        sock.connect((target, 53))
        sock.send(query)
        wire = sock.recv(65535)
        row["elapsed_ms"] = round((time.monotonic() - started) * 1000)
        row["response_len"] = len(wire)
        row["dns"] = query_summary(wire, dns_id)
        row["response_hex"] = wire.hex()
        row["status"] = "DNS_RESPONSE"
    except socket.timeout:
        row["elapsed_ms"] = round((time.monotonic() - started) * 1000)
        row["status"] = "DNS_TIMEOUT"
    except OSError as exc:
        row["elapsed_ms"] = round((time.monotonic() - started) * 1000)
        row["status"] = "SOCKET_ERROR"
        row["error"] = str(exc)[:240]
    finally:
        sock.close()
    return row


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--domain", default="ns-sgt.vipreem.my.id")
    ap.add_argument("--target", default=EXPECTED_IP)
    ap.add_argument("--timeout", type=float, default=3.0)
    ap.add_argument("--report", default="engineb-dns-reachability-report.json")
    args = ap.parse_args()

    try:
        target = str(ipaddress.IPv4Address(args.target))
    except ValueError:
        ap.error("target must be a single IPv4 address")
    if target != EXPECTED_IP:
        ap.error(f"refusing unexpected target; expected delegated glue {EXPECTED_IP}")
    if not 0.5 <= args.timeout <= 8:
        ap.error("timeout must be between 0.5 and 8 seconds")

    zone = args.domain.rstrip(".")
    probes = [
        ("udp", zone, "SOA"),
        ("udp", zone, "NS"),
        ("tcp", zone, "SOA"),
        ("tcp", zone, "NS"),
    ]
    rows = []
    print("DIRECT DNS BASELINE", flush=True)
    for transport, name, rdtype in probes:
        row = probe_udp(target, name, rdtype, args.timeout) if transport == "udp" else probe_tcp(target, name, rdtype, args.timeout)
        rows.append(row)
        print(json.dumps(row, sort_keys=True), flush=True)

    control = probe_xq_control(target, zone, args.timeout)
    rows.append(control)
    print("XQ CONTROL " + json.dumps(control, sort_keys=True), flush=True)

    # Recursive comparison: does the public resolver still report authority unreachability?
    for resolver in ("1.1.1.1", "8.8.8.8"):
        row = probe_udp(resolver, zone, "TXT", args.timeout)
        row["purpose"] = "recursive resolver comparison"
        rows.append(row)
        print("RECURSIVE " + json.dumps(row, sort_keys=True), flush=True)

    counts = {}
    for row in rows:
        counts[row["status"]] = counts.get(row["status"], 0) + 1
    report = {
        "scope": "DNS endpoint reachability baseline; does not alter or test C implementation",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "domain": zone,
        "delegated_nameserver": EXPECTED_NS,
        "delegated_glue": target,
        "results": rows,
        "status_counts": counts,
        "interpretation_limits": [
            "A DNS response from the direct target establishes transport reachability, not Engine B XQ acceptance.",
            "A direct timeout on UDP and TCP indicates the endpoint is not responding to this runner's queries; it does not identify the server-side cause.",
            "Recursive resolver SERVFAIL/EDE is supporting evidence only and is not itself an Engine B XQ response."
        ]
    }
    Path(args.report).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print("SUMMARY " + json.dumps(counts, sort_keys=True), flush=True)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print("FATAL: " + str(exc), file=sys.stderr, flush=True)
        raise SystemExit(2)
