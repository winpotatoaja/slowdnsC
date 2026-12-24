#!/usr/bin/env python3
"""Low-rate DNSTT-shaped UDP DNS poll probe.

Builds a real DNSTT upstream poll QNAME:
  Base32(ClientID[8] || E8 || random_padding[8]).<configured-zone>
It sends no KCP payload and does not attempt to establish or modify a tunnel.
The test measures resolver/zone behavior for the requested DNS QTYPEs.
"""
import argparse
import base64
import ipaddress
import json
import os
import random
import socket
import struct
import sys
import time
from datetime import datetime, timezone

QTYPE_NAMES = {
    1: "A", 2: "NS", 5: "CNAME", 10: "NULL", 15: "MX", 16: "TXT",
    28: "AAAA", 33: "SRV", 37: "CERT", 44: "SSHFP", 52: "TLSA",
    61: "OPENPGPKEY", 64: "SVCB", 65: "HTTPS",
}
RCODES = {
    0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN",
    4: "NOTIMP", 5: "REFUSED", 6: "YXDOMAIN", 7: "YXRRSET",
    8: "NXRRSET", 9: "NOTAUTH", 10: "NOTZONE",
}


def encode_name(name):
    labels = name.rstrip(".").split(".")
    wire = bytearray()
    for label in labels:
        raw = label.encode("idna")
        if not raw or len(raw) > 63:
            raise ValueError("invalid DNS label")
        wire.append(len(raw))
        wire.extend(raw)
    wire.append(0)
    if len(wire) > 255:
        raise ValueError("QNAME exceeds 255 wire bytes")
    return bytes(wire)


def build_tunnel_qname(domain, client_id):
    if len(client_id) != 8:
        raise ValueError("DNSTT ClientID must be exactly 8 bytes")
    frame = client_id + b"\xe8" + os.urandom(8)
    encoded = base64.b32encode(frame).decode("ascii").rstrip("=").lower()
    prefix_labels = [encoded[i:i + 63] for i in range(0, len(encoded), 63)]
    suffix_labels = domain.rstrip(".").split(".")
    full_name = ".".join(prefix_labels + suffix_labels)
    return encode_name(full_name), full_name


def build_query(domain, client_id, qtype, edns_size):
    ident = random.randrange(0, 65536)
    qname_wire, full_name = build_tunnel_qname(domain, client_id)
    header = struct.pack("!HHHHHH", ident, 0x0100, 1, 0, 0, 1)
    question = qname_wire + struct.pack("!HH", qtype, 1)
    opt = b"\x00" + struct.pack("!HHIH", 41, edns_size, 0, 0)
    return ident, header + question + opt, full_name


def read_name(packet, offset):
    labels = []
    cursor = offset
    resume = None
    jumps = 0
    while True:
        if cursor >= len(packet):
            raise ValueError("truncated DNS name")
        length = packet[cursor]
        if length & 0xC0 == 0xC0:
            if cursor + 1 >= len(packet):
                raise ValueError("truncated DNS compression pointer")
            pointer = ((length & 0x3F) << 8) | packet[cursor + 1]
            if pointer >= len(packet):
                raise ValueError("DNS compression pointer out of range")
            if resume is None:
                resume = cursor + 2
            cursor = pointer
            jumps += 1
            if jumps > 32:
                raise ValueError("DNS compression loop")
            continue
        if length & 0xC0:
            raise ValueError("unsupported DNS label encoding")
        cursor += 1
        if length == 0:
            return ".".join(labels), (resume if resume is not None else cursor)
        if cursor + length > len(packet):
            raise ValueError("truncated DNS label")
        labels.append(packet[cursor:cursor + length].decode("ascii", "replace"))
        cursor += length


def parse_response(packet, expected_id, expected_name, expected_qtype, edns_size):
    if len(packet) < 12:
        raise ValueError("DNS response shorter than header")
    ident, flags, qd, an, ns, ar = struct.unpack("!HHHHHH", packet[:12])
    if ident != expected_id:
        raise ValueError("DNS transaction ID mismatch")
    if not (flags & 0x8000):
        raise ValueError("packet is not a DNS response")
    if qd != 1:
        raise ValueError("response question count is not one")
    qname, off = read_name(packet, 12)
    if off + 4 > len(packet):
        raise ValueError("truncated DNS question")
    qtype, qclass = struct.unpack("!HH", packet[off:off + 4])
    off += 4
    if qname.lower().rstrip(".") != expected_name.lower().rstrip("."):
        raise ValueError("response question QNAME mismatch")
    if qtype != expected_qtype or qclass != 1:
        raise ValueError("response question type/class mismatch")

    records = []
    opt_sizes = []
    for section, count in (("answer", an), ("authority", ns), ("additional", ar)):
        for _ in range(count):
            owner, off = read_name(packet, off)
            if off + 10 > len(packet):
                raise ValueError("truncated resource record")
            rrtype, rrclass, ttl, rdlen = struct.unpack("!HHIH", packet[off:off + 10])
            off += 10
            if off + rdlen > len(packet):
                raise ValueError("truncated RDATA")
            if rrtype == 41:
                opt_sizes.append(rrclass)
            else:
                records.append({
                    "section": section, "owner": owner,
                    "type": rrtype, "type_name": QTYPE_NAMES.get(rrtype, str(rrtype)),
                    "class": rrclass, "rdlength": rdlen, "ttl": ttl,
                })
            off += rdlen

    rcode = flags & 0x000F
    return {
        "status": "response",
        "rcode": rcode,
        "rcode_name": RCODES.get(rcode, str(rcode)),
        "flags": {
            "aa": bool(flags & 0x0400), "tc": bool(flags & 0x0200),
            "rd": bool(flags & 0x0100), "ra": bool(flags & 0x0080),
            "ad": bool(flags & 0x0020),
        },
        "question_echoed": True,
        "question_type": qtype,
        "answer_count": an,
        "authority_count": ns,
        "additional_count": ar,
        "edns_udp_size": opt_sizes[0] if opt_sizes else None,
        "response_bytes": len(packet),
        "records": records,
        "advertised_edns_size": edns_size,
    }


def run_probe(resolver, port, domain, client_id, qtype, edns_size, timeout, response_dir):
    ident, query, qname = build_query(domain, client_id, qtype, edns_size)
    started = time.monotonic()
    result = {
        "zone_suffix": domain, "qname_is_tunnel_shaped": True,
        "qtype": qtype, "qtype_name": QTYPE_NAMES[qtype],
        "resolver": resolver, "port": port, "advertised_edns_size": edns_size,
    }
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(query, (resolver, port))
        packet, _ = sock.recvfrom(65535)
        response_file = f"qtype-{qtype}-edns-{edns_size}.bin"
        response_path = os.path.join(response_dir, response_file)
        with open(response_path, "wb") as response_stream:
            response_stream.write(packet)
        result["response_file"] = response_path
        result.update(parse_response(packet, ident, qname, qtype, edns_size))
    except socket.timeout:
        result["status"] = "timeout"
    except Exception as exc:
        result["status"] = "error"
        result["error"] = f"{type(exc).__name__}: {exc}"
    finally:
        sock.close()
    result["latency_ms"] = round((time.monotonic() - started) * 1000, 2)
    return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--domain", required=True, help="SlowDNS tunnel zone suffix")
    parser.add_argument("--resolver", required=True)
    parser.add_argument("--port", type=int, default=53)
    parser.add_argument("--timeout", type=float, default=2.5)
    parser.add_argument("--delay", type=float, default=0.15)
    parser.add_argument("--output", default="live-resolver-probe.json")
    parser.add_argument("--response-dir", default="live-responses")
    args = parser.parse_args()

    try:
        resolver = str(ipaddress.IPv4Address(args.resolver))
        encode_name(args.domain)
        if not 1 <= args.port <= 65535 or args.timeout <= 0 or args.delay < 0:
            raise ValueError("invalid port, timeout, or delay")
    except Exception as exc:
        parser.error(str(exc))

    # Use one client ID for this small probe batch, as a tunnel client does.
    client_id = os.urandom(8)
    matrix = [(qtype, 1232) for qtype in QTYPE_NAMES]
    for qtype in (1, 28, 16, 65):
        matrix.extend((qtype, size) for size in (512, 4096))

    os.makedirs(args.response_dir, exist_ok=True)
    results = []
    for index, (qtype, size) in enumerate(matrix):
        results.append(run_probe(resolver, args.port, args.domain, client_id,
                                 qtype, size, args.timeout, args.response_dir))
        if index + 1 < len(matrix):
            time.sleep(args.delay)

    report = {
        "created_at": datetime.now(timezone.utc).isoformat(),
        "scope": "DNSTT-shaped empty poll QNAME; resolver/zone QTYPE baseline only",
        "domain_suffix": args.domain,
        "resolver": resolver, "port": args.port,
        "query_count": len(results), "client_id_redacted": True,
        "results": results,
    }
    with open(args.output, "w", encoding="utf-8") as stream:
        json.dump(report, stream, indent=2)

    print(f"DNSTT poll baseline: *.{args.domain} via {resolver}:{args.port}/UDP")
    print("QNAME format: Base32(ClientID[8] || E8 || random[8]) + zone suffix")
    print(f"{'QTYPE':<12} {'EDNS':>5} {'STATUS':<10} {'RCODE':<9} {'ANS':>3} {'BYTES':>5} {'MS':>8}")
    for item in results:
        print(f"{item['qtype_name']:<12} {item['advertised_edns_size']:>5} "
              f"{item['status']:<10} {item.get('rcode_name', '-'): <9} "
              f"{item.get('answer_count', '-'):>3} "
              f"{item.get('response_bytes', '-'):>5} "
              f"{item['latency_ms']:>8.2f}")
    responses = sum(item["status"] == "response" for item in results)
    timeouts = sum(item["status"] == "timeout" for item in results)
    errors = sum(item["status"] == "error" for item in results)
    print(f"Responses: {responses}/{len(results)}; timeouts: {timeouts}; errors: {errors}")
    print(f"Report: {args.output}")
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
