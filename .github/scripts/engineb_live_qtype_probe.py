#!/usr/bin/env python3
"""Live Engine B XQ carrier probe. Sends empty XQ polls only; no app data/Noise."""
from __future__ import annotations

import argparse
import base64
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

from engineb_carrier_vector_test import decode_response, unpack_dns, read_name

QTYPE_LIST = [
    ("A", 1), ("AAAA", 28), ("CERT", 37), ("CNAME", 5),
    ("HTTPS", 65), ("MX", 15), ("NS", 2), ("NULL", 10),
    ("OPENPGPKEY", 61), ("SRV", 33), ("SSHFP", 44),
    ("SVCB", 64), ("TLSA", 52), ("TXT", 16),
]
MASK64 = (1 << 64) - 1
GAMMA = 0x61C8864680B583EB
MIX1 = 0xBF58476D1CE4E5B9
MIX2 = 0x94D049BB133111EB
DNS_EDNS_SIZE = 4096


def split_domain(name: str) -> list[str]:
    name = name.strip().rstrip(".")
    if not name:
        raise ValueError("empty DNS zone suffix")
    labels = name.split(".")
    wire_len = 1
    for label in labels:
        raw = label.encode("ascii")
        if not raw or len(raw) > 63:
            raise ValueError("invalid DNS suffix label")
        if any(b <= 0x20 or b >= 0x7f for b in raw):
            raise ValueError("suffix must contain printable ASCII labels")
        wire_len += 1 + len(raw)
    if wire_len > 255:
        raise ValueError("DNS suffix exceeds 255 wire bytes")
    return labels


def wire_name(labels: list[str]) -> bytes:
    out = bytearray()
    for label in labels:
        raw = label.encode("ascii")
        if not raw or len(raw) > 63:
            raise ValueError("invalid DNS label")
        out.append(len(raw))
        out.extend(raw)
    out.append(0)
    return bytes(out)


def mix_word(seed: int) -> int:
    z = seed & MASK64
    z = ((z ^ (z >> 30)) * MIX1) & MASK64
    z = ((z ^ (z >> 27)) * MIX2) & MASK64
    return (z ^ (z >> 31)) & MASK64


def xq_mask(seed: int, payload: bytes) -> bytes:
    """Exact SplitMix64 XOR mask recovered from Engine B ARM64 binary."""
    state = seed & 0xff
    out = bytearray(payload)
    offset = 0
    while len(out) - offset >= 8:
        state = (state - GAMMA) & MASK64
        key = mix_word(state)
        block = int.from_bytes(out[offset:offset + 8], "little") ^ key
        out[offset:offset + 8] = block.to_bytes(8, "little")
        offset += 8
    remaining = len(out) - offset
    if remaining:
        state = (state - GAMMA) & MASK64
        key = mix_word(state)
        for i in range(remaining):
            out[offset + i] ^= (key >> (8 * i)) & 0xff
    return bytes(out)


def encode_qname(client_id: bytes, seed: int, xq_packet: bytes, zone_labels: list[str]) -> tuple[str, bytes]:
    masked = xq_mask(seed, xq_packet)
    envelope = client_id + bytes([seed & 0xff]) + masked
    encoded = base64.b32encode(envelope).decode("ascii").rstrip("=")
    payload_labels = [encoded[i:i + 63] for i in range(0, len(encoded), 63)]
    # Engine B xqTunnel.newXqTunnel appends a literal one-byte "0" label
    # between the Base32 carrier labels and the configured profile suffix.
    labels = payload_labels + ["0"] + zone_labels
    raw_name = wire_name(labels)
    if len(raw_name) > 255:
        raise ValueError("generated QNAME exceeds DNS 255-byte limit")
    return ".".join(labels) + ".", envelope


def build_dns_query(qname: str, qtype: int, dns_id: int) -> bytes:
    labels = qname.rstrip(".").split(".")
    question = wire_name(labels) + struct.pack("!HH", qtype, 1)
    # Root owner OPT RR; EDNS UDP payload size 4096, no options.
    opt = b"\x00" + struct.pack("!HHIH", 41, DNS_EDNS_SIZE, 0, 0)
    header = struct.pack("!HHHHHH", dns_id & 0xffff, 0x0100, 1, 0, 0, 1)
    return header + question + opt


def parse_xq_packet(packet: bytes) -> dict:
    if not packet:
        return {"status": "EMPTY_XQ_PAYLOAD", "packet_len": 0}
    flags = packet[0]
    if flags & 0xe0:
        return {"status": "XQ_INVALID_FLAGS", "flags": flags, "packet_len": len(packet)}
    if flags & 0x04:
        return {"status": "XQ_REJECT_FLAG", "flags": flags, "packet_len": len(packet)}
    pos = 1
    result = {"flags": flags, "packet_len": len(packet)}
    if flags & 0x10:
        if pos + 2 > len(packet):
            return {"status": "XQ_TRUNCATED_COUNTER", **result}
        result["counter"] = int.from_bytes(packet[pos:pos + 2], "big")
        pos += 2
    if pos + 2 > len(packet):
        return {"status": "XQ_TRUNCATED_ACK", **result}
    result["cumulative_ack"] = int.from_bytes(packet[pos:pos + 2], "big")
    pos += 2
    if flags & 0x02:
        if pos + 3 > len(packet):
            return {"status": "XQ_TRUNCATED_SACK_HEADER", **result}
        sack_len = packet[pos]
        sack_base = int.from_bytes(packet[pos + 1:pos + 3], "big")
        pos += 3
        if pos + sack_len > len(packet):
            return {"status": "XQ_TRUNCATED_SACK_BITMAP", **result}
        result["sack_base"] = sack_base
        result["sack_bitmap_len"] = sack_len
        pos += sack_len
    if flags & 0x01:
        if pos + 2 > len(packet):
            return {"status": "XQ_TRUNCATED_DATA_SEQUENCE", **result}
        result["data_sequence"] = int.from_bytes(packet[pos:pos + 2], "big")
        pos += 2
        result["data_len"] = len(packet) - pos
        result["data_present"] = True
    else:
        result["data_len"] = 0
        result["data_present"] = False
    if pos != len(packet):
        result["trailing_bytes"] = len(packet) - pos
    result["status"] = "XQ_PACKET_VALID"
    return result


def safe_name(value: str) -> str:
    return "".join(c if c.isalnum() or c in "-_." else "_" for c in value)


def summarize_response(wire: bytes) -> dict:
    if len(wire) < 12:
        return {"dns_status": "SHORT_RESPONSE", "response_len": len(wire)}
    ident, flags, qd, an, ns, ar = struct.unpack_from("!HHHHHH", wire, 0)
    return {
        "response_len": len(wire),
        "dns_id": ident,
        "dns_flags": f"0x{flags:04x}",
        "rcode": flags & 0x000f,
        "qr": bool(flags & 0x8000),
        "truncated": bool(flags & 0x0200),
        "question_count": qd,
        "answer_count": an,
        "authority_count": ns,
        "additional_count": ar,
    }


def probe_one(resolver: str, port: int, zone_labels: list[str],
              client_id: bytes, dns_id: int, xq_counter: int,
              qtype_name: str, qtype: int, timeout: float,
              capture_dir: Path) -> dict:
    seed = dns_id & 0xff
    # First Endpoint.Build(): counter=1, cumulative ACK=0, no data/SACK.
    xq_packet = bytes([0x10]) + struct.pack("!HH", xq_counter & 0xffff, 0)
    qname, _ = encode_qname(client_id, seed, xq_packet, zone_labels)
    query = build_dns_query(qname, qtype, dns_id)
    item = {
        "resolver": f"{resolver}:{port}",
        "qtype": qtype_name,
        "qtype_code": qtype,
        "dns_id": dns_id,
        "mask_seed": seed,
        "xq_counter": xq_counter,
        "query_wire_len": len(query),
        "qname_wire_len": len(wire_name(qname.rstrip(".").split("."))),
    }
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    started = time.monotonic()
    try:
        sock.connect((resolver, port))
        sock.send(query)
        response = sock.recv(65535)
        item["elapsed_ms"] = round((time.monotonic() - started) * 1000)
        item.update(summarize_response(response))
        capture_path = capture_dir / f"{safe_name(resolver)}-type-{qtype}.dns"
        capture_path.write_bytes(response)
        item["capture"] = str(capture_path)
        try:
            parsed = unpack_dns(response)
            flags, qd, ns, questions, answers, _ = parsed
            item["dns_id_matches"] = item.get("dns_id") == struct.unpack_from("!H", response, 0)[0]
            item["answer_records"] = [
                {
                    "owner": ".".join(x.decode("ascii", errors="replace") for x in rr.owner),
                    "type": rr.rrtype,
                    "class": rr.rrclass,
                    "rdata_hex": rr.rdata.hex(),
                }
                for rr in answers
            ]
            if not (flags & 0x8000):
                item["status"] = "DNS_NOT_RESPONSE"
            elif item["dns_id_matches"] is not True:
                item["status"] = "DNS_ID_MISMATCH"
            elif flags & 0x000f:
                rcode = flags & 0x000f
                item["status"] = "DNS_NXDOMAIN" if rcode == 3 else f"DNS_RCODE_{rcode}"
            elif not answers:
                item["status"] = "DNS_NO_ANSWER"
            else:
                try:
                    # Name-based RR types can return the literal DNSTT fallback
                    # target. Its letters happen to be valid Base32 symbols,
                    # so decoding it blindly creates a false 7-byte XQ packet.
                    name_prefix = {2: 0, 5: 0, 15: 2, 33: 6}.get(qtype)
                    targets = []
                    if name_prefix is not None:
                        for rr in answers:
                            if rr.rrtype == qtype and rr.rrclass == 1:
                                labels, end = read_name(rr.rdata, name_prefix)
                                if end == len(rr.rdata):
                                    targets.append(".".join(x.decode("ascii", errors="replace") for x in labels))
                    if any(x.lower() == "dnstt.invalid" for x in targets):
                        item["carrier_status"] = "SERVER_SENTINEL_DNSTT_INVALID"
                        item["carrier_target_names"] = targets
                        item["carrier_payload_len"] = 0
                        item["status"] = "SERVER_SENTINEL_DNSTT_INVALID"
                    else:
                        decoded = decode_response(response, ".".join(zone_labels), qtype)
                        item["carrier_payload_len"] = len(decoded)
                        if not decoded:
                            item["carrier_status"] = "CARRIER_EMPTY"
                            item["xq"] = {"status": "EMPTY_XQ_PAYLOAD", "packet_len": 0}
                            item["status"] = "EMPTY_XQ_PAYLOAD"
                        else:
                            item["carrier_status"] = "CARRIER_DECODE_OK"
                            item["carrier_payload_hex"] = decoded.hex()
                            xq = parse_xq_packet(decoded)
                            item["xq"] = xq
                            item["status"] = "XQ_PACKET_VALID" if xq["status"] == "XQ_PACKET_VALID" else xq["status"]
                except Exception as exc:
                    item["carrier_status"] = "CARRIER_DECODE_FAILED"
                    item["decode_error"] = str(exc)[:240]
                    item["status"] = "DNS_RESPONSE_NO_VALID_CARRIER"
        except Exception as exc:
            item["status"] = "DNS_RESPONSE_PARSE_FAILED"
            item["parse_error"] = str(exc)[:240]
    except socket.timeout:
        item["elapsed_ms"] = round((time.monotonic() - started) * 1000)
        item["status"] = "DNS_TIMEOUT"
    except OSError as exc:
        item["elapsed_ms"] = round((time.monotonic() - started) * 1000)
        item["status"] = "SOCKET_ERROR"
        item["socket_error"] = str(exc)[:240]
    finally:
        sock.close()
    return item


def self_test() -> None:
    client_id = bytes.fromhex("0011223344556677")
    packet = bytes.fromhex("1000010000")
    seed = 0x34
    encoded = xq_mask(seed, packet)
    if xq_mask(seed, encoded) != packet:
        raise AssertionError("XQ mask must be reversible with the same seed")
    qname, envelope = encode_qname(client_id, seed, packet, split_domain("ns-sgt.vipreem.my.id"))
    labels = qname.rstrip(".").split(".")
    if labels[-5:] != ["0", "ns-sgt", "vipreem", "my", "id"]:
        raise AssertionError("Engine B carrier label '0' must precede the profile suffix")
    decoded = base64.b32decode(base64.b32encode(envelope))
    if decoded != client_id + bytes([seed]) + encoded:
        raise AssertionError("Base32 envelope round-trip failed")
    query = build_dns_query(qname, 1, 0x1234)
    if struct.unpack_from("!HHHHHH", query, 0) != (0x1234, 0x0100, 1, 0, 0, 1):
        raise AssertionError("DNS query header mismatch")
    if len(query) > 512:
        raise AssertionError("empty XQ poll query unexpectedly exceeds 512 bytes")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--domain", default="ns-sgt.vipreem.my.id")
    parser.add_argument("--resolvers", default="1.1.1.1,8.8.8.8")
    parser.add_argument("--port", type=int, default=53)
    parser.add_argument("--timeout", type=float, default=2.0)
    parser.add_argument("--delay", type=float, default=0.10)
    parser.add_argument("--capture-dir", default="engineb-live-captures")
    parser.add_argument("--report", default="engineb-live-qtype-report.json")
    args = parser.parse_args()

    if not 1 <= args.port <= 65535:
        parser.error("port must be between 1 and 65535")
    if not 0.5 <= args.timeout <= 10:
        parser.error("timeout must be between 0.5 and 10 seconds")
    if not 0 <= args.delay <= 2:
        parser.error("delay must be between 0 and 2 seconds")
    try:
        zone_labels = split_domain(args.domain)
        resolvers = [str(ipaddress.IPv4Address(x.strip())) for x in args.resolvers.split(",") if x.strip()]
        if not resolvers:
            raise ValueError("at least one IPv4 resolver is required")
    except ValueError as exc:
        parser.error(str(exc))

    self_test()
    capture_dir = Path(args.capture_dir)
    capture_dir.mkdir(parents=True, exist_ok=True)
    all_results = []
    for resolver in resolvers:
        for qtype_name, qtype in QTYPE_LIST:
            # Each QTYPE is an independent tunnel/client endpoint. Reuse its
            # ClientID only within its own probe; first Endpoint.Build counter=1.
            client_id = secrets.token_bytes(8)
            dns_id = secrets.randbelow(65536)
            item = probe_one(
                resolver, args.port, zone_labels, client_id, dns_id, 1,
                qtype_name, qtype, args.timeout, capture_dir
            )
            all_results.append(item)
            print(
                f"[{resolver}] {qtype_name}({qtype}): {item['status']} "
                f"{item.get('elapsed_ms', 0)}ms "
                f"answers={item.get('answer_count', '-')}",
                flush=True,
            )
            if args.delay:
                time.sleep(args.delay)

    counts = {}
    for item in all_results:
        counts[item["status"]] = counts.get(item["status"], 0) + 1
    report = {
        "scope": "Live Engine B XQ-format empty-poll DNS carrier probe; no Noise handshake and no application data.",
        "method": {
            "envelope": "random 8-byte ClientID || low DNS-ID seed || XQ-masked serialized empty XQ packet",
            "xq_packet_hex_before_mask": "1000010000",
            "base32": "RFC 4648 standard uppercase, no padding; labels max 63 bytes",
            "dns_edns_udp_size": DNS_EDNS_SIZE,
            "qtypes": [{"name": n, "code": q} for n, q in QTYPE_LIST],
            "client_id_scope": "A distinct random ClientID is used for each independent QTYPE probe; initial XQ counter is 1.",
            "sentinel_handling": "Name-carrier target dnstt.invalid is classified as a server placeholder, not Base32/XQ payload.",
            "note": "A non-empty valid XQ packet is still not proof that a full XQ/Noise/smux session works."
        },
        "domain": ".".join(zone_labels),
        "resolvers": resolvers,
        "timeout_seconds": args.timeout,
        "delay_seconds": args.delay,
        "started_at": datetime.now(timezone.utc).isoformat(),
        "query_count": len(all_results),
        "summary": counts,
        "results": all_results,
    }
    Path(args.report).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    valid_carriers = sum(1 for x in all_results if x.get("carrier_status") == "CARRIER_DECODE_OK")
    valid_xq = sum(1 for x in all_results if x["status"] == "XQ_PACKET_VALID")
    print(f"SUMMARY queries={len(all_results)} valid_carriers={valid_carriers} valid_xq_packets={valid_xq} statuses={json.dumps(counts,sort_keys=True)}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print(f"FATAL: {exc}", file=sys.stderr)
        raise SystemExit(1)
