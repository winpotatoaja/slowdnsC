#!/usr/bin/env python3
"""Low-rate UDP DNS baseline probe for one explicitly supplied hostname.

This tests ordinary DNS QTYPE handling and EDNS behavior through a recursive
resolver. It does not establish AutoSC/DNSTT tunnel interoperability.
"""
import argparse
import ipaddress
import json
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


def build_query(name, qtype, edns_size):
    ident = random.randrange(0, 65536)
    header = struct.pack("!HHHHHH", ident, 0x0100, 1, 0, 0, 1)
    question = encode_name(name) + struct.pack("!HH", qtype, 1)
    opt = b"\x00" + struct.pack("!HHIH", 41, edns_size, 0, 0)
    return ident, header + question + opt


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
        raise ValueError("response question name mismatch")
    if qtype != expected_qtype or qclass != 1:
        raise ValueError("response question type/class mismatch")

    sections = []
    opt_sizes = []
    for section, count in (("answer", an), ("authority", ns), ("additional", ar)):
        for _ in range(count):
            _, off = read_name(packet, off)
            if off + 10 > len(packet):
                raise ValueError("truncated resource record")
            rrtype, rrclass, ttl, rdlen = struct.unpack("!HHIH", packet[off:off + 10])
            off += 10
            if off + rdlen > len(packet):
                raise ValueError("truncated RDATA")
            if rrtype == 41:
                opt_sizes.append(rrclass)
            else:
                sections.append({"section": section, "type": rrtype,
                                 "type_name": QTYPE_NAMES.get(rrtype, str(rrtype)),
                                 "rdlength": rdlen, "ttl": ttl})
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
        "records": sections,
        "advertised_edns_size": edns_size,
    }


def run_probe(resolver, port, name, qtype, edns_size, timeout):
    ident, query = build_query(name, qtype, edns_size)
    started = time.monotonic()
    result = {
        "name": name, "qtype": qtype, "qtype_name": QTYPE_NAMES[qtype],
        "resolver": resolver, "port": port, "advertised_edns_size": edns_size,
    }
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(query, (resolver, port))
        packet, _ = sock.recvfrom(65535)
        result.update(parse_response(packet, ident, name, qtype, edns_size))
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
    parser.add_argument("--domain", required=True)
    parser.add_argument("--resolver", required=True)
    parser.add_argument("--port", type=int, default=53)
    parser.add_argument("--timeout", type=float, default=2.5)
    parser.add_argument("--delay", type=float, default=0.15)
    parser.add_argument("--output", default="live-resolver-probe.json")
    args = parser.parse_args()

    try:
        resolver = str(ipaddress.IPv4Address(args.resolver))
        encode_name(args.domain)
        if not 1 <= args.port <= 65535 or args.timeout <= 0 or args.delay < 0:
            raise ValueError("invalid port or timeout")
    except Exception as exc:
        parser.error(str(exc))

    matrix = [(qtype, 1232) for qtype in QTYPE_NAMES]
    for qtype in (1, 28, 16, 65):
        matrix.extend((qtype, size) for size in (512, 4096))

    results = []
    for index, (qtype, size) in enumerate(matrix):
        results.append(run_probe(resolver, args.port, args.domain,
                                 qtype, size, args.timeout))
        if index + 1 < len(matrix):
            time.sleep(args.delay)

    report = {
        "created_at": datetime.now(timezone.utc).isoformat(),
        "scope": "ordinary DNS QTYPE and EDNS baseline only; not AutoSC tunnel interoperability",
        "domain": args.domain,
        "resolver": resolver,
        "port": args.port,
        "query_count": len(results),
        "results": results,
    }
    with open(args.output, "w", encoding="utf-8") as stream:
        json.dump(report, stream, indent=2)

    print(f"DNS UDP baseline: {args.domain} via {resolver}:{args.port}")
    print("This does not validate the AutoSC tunnel wire protocol.")
    print(f"{'QTYPE':<12} {'EDNS':>5} {'STATUS':<10} {'RCODE':<9} {'ANS':>3} {'BYTES':>5} {'MS':>8}")
    for item in results:
        print(f"{item['qtype_name']:<12} {item['advertised_edns_size']:>5} "
              f"{item['status']:<10} {item.get('rcode_name', '-'): <9} "
              f"{item.get('answer_count', '-'):>3} "
              f"{item.get('response_bytes', '-'):>5} "
              f"{item['latency_ms']:>8.2f}")
    received = sum(item["status"] == "response" for item in results)
    print(f"Responses: {received}/{len(results)}; report: {args.output}")
    if received == 0:
        print("ERROR: no DNS responses received from the resolver.", file=sys.stderr)
        return 2
    if any(item["status"] == "error" for item in results):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
