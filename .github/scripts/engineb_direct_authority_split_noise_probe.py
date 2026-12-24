#!/usr/bin/env python3
"""Focused Engine B XQ/Noise NK probe against the verified delegated authority.

Sends the native Noise stream's two writes as two distinct XQ DATA packets:
  write #1: sequence 0, bytes 00 30 (length prefix)
  write #2: sequence 1, 48-byte Noise NK message 1
Uses one ClientID, one UDP socket, TXT/QTYPE 16, and the literal QNAME label "0".
This is a diagnostic probe only; it does not modify or exercise the production C runtime.
"""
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

import dns.flags
import dns.message
import dns.name
import dns.query
import dns.rdatatype
import dns.resolver

from engineb_live_noise_probe import NoiseNKInitiator, new_sc_client_id
from engineb_live_qtype_probe import build_dns_query, encode_qname, split_domain, wire_name
from engineb_carrier_vector_test import read_name, read_rr


EXPECTED_NS = "sgt.vipreem.my.id"
EXPECTED_GLUE = "129.226.95.101"
QTYPE_TXT = 16


def label_text(labels: tuple[bytes, ...]) -> str:
    return ".".join(x.decode("ascii", errors="replace") for x in labels)


def discover_delegation(domain: str, timeout: float) -> dict:
    labels = domain.rstrip(".").split(".")
    if len(labels) < 3:
        raise ValueError("domain must contain a delegated child zone")
    parent_zone = ".".join(labels[1:])
    resolver = dns.resolver.Resolver(configure=True)
    resolver.nameservers = ["1.1.1.1", "8.8.8.8"]
    resolver.timeout = timeout
    resolver.lifetime = timeout * 2

    parent_ns = resolver.resolve(parent_zone, dns.rdatatype.NS)
    parent_servers = [str(x.target).rstrip(".") for x in parent_ns]
    query = dns.message.make_query(domain, dns.rdatatype.NS, use_edns=False)
    query.flags &= ~dns.flags.RD

    referral_rows = []
    for ns_name in parent_servers:
        try:
            addresses = [str(x) for x in resolver.resolve(ns_name, dns.rdatatype.A)]
        except Exception as exc:
            referral_rows.append({"parent_ns": ns_name, "error": "parent NS A lookup: " + str(exc)[:180]})
            continue
        for parent_ip in addresses:
            try:
                response = dns.query.udp(query, parent_ip, timeout=timeout)
                ns_targets = []
                for rrset in response.authority:
                    if rrset.rdtype == dns.rdatatype.NS and rrset.name.to_text().rstrip(".").lower() == domain.rstrip(".").lower():
                        ns_targets.extend(str(x.target).rstrip(".").lower() for x in rrset)
                glue = []
                for rrset in response.additional:
                    if rrset.rdtype == dns.rdatatype.A and rrset.name.to_text().rstrip(".").lower() in ns_targets:
                        glue.extend(str(x) for x in rrset)
                referral_rows.append({
                    "parent_ns": ns_name,
                    "parent_ip": parent_ip,
                    "rcode": dns.rcode.to_text(response.rcode()),
                    "flags": f"0x{response.flags:04x}",
                    "authority_ns": sorted(set(ns_targets)),
                    "additional_glue_a": sorted(set(glue)),
                    "response_wire_hex": response.to_wire().hex(),
                })
                if response.rcode() == dns.rcode.NOERROR and ns_targets:
                    for target in ns_targets:
                        target_ips = [x for x in glue]
                        if target == EXPECTED_NS and EXPECTED_GLUE in target_ips:
                            return {
                                "domain": domain,
                                "parent_zone": parent_zone,
                                "parent_nameservers": parent_servers,
                                "selected_parent_ns": ns_name,
                                "selected_parent_ip": parent_ip,
                                "delegated_nameservers": sorted(set(ns_targets)),
                                "glue_ipv4": sorted(set(glue)),
                                "target_ns": target,
                                "target_ip": EXPECTED_GLUE,
                                "referrals_checked": referral_rows,
                            }
            except Exception as exc:
                referral_rows.append({"parent_ns": ns_name, "parent_ip": parent_ip, "error": str(exc)[:220]})

    raise RuntimeError(
        "live referral did not confirm the expected delegation "
        f"({EXPECTED_NS} -> {EXPECTED_GLUE}); refusing to send XQ traffic. "
        + json.dumps(referral_rows, sort_keys=True)
    )


def parse_dns(wire: bytes) -> dict:
    if len(wire) < 12:
        raise ValueError("short DNS header")
    ident, flags, qd, an, ns, ar = struct.unpack_from("!HHHHHH", wire, 0)
    pos = 12
    questions = []
    for _ in range(qd):
        name, pos = read_name(wire, pos)
        if pos + 4 > len(wire):
            raise ValueError("truncated DNS question")
        qtype, qclass = struct.unpack_from("!HH", wire, pos)
        questions.append({"name_labels": name, "name": label_text(name), "qtype": qtype, "qclass": qclass})
        pos += 4
    sections = {"answer": [], "authority": [], "additional": []}
    for section, count in (("answer", an), ("authority", ns), ("additional", ar)):
        for _ in range(count):
            rr = read_rr(wire, pos)
            sections[section].append(rr)
            pos = rr.end
    if pos != len(wire):
        raise ValueError(f"{len(wire) - pos} trailing DNS bytes")

    ede = []
    for rr in sections["additional"]:
        if rr.rrtype != 41:
            continue
        p = 0
        while p + 4 <= len(rr.rdata):
            code, length = struct.unpack_from("!HH", rr.rdata, p)
            p += 4
            if p + length > len(rr.rdata):
                ede.append({"status": "malformed_opt_option", "option_code": code})
                break
            value = rr.rdata[p:p + length]
            p += length
            if code == 15 and len(value) >= 2:
                info = int.from_bytes(value[:2], "big")
                ede.append({
                    "info_code": info,
                    "info_text": getattr(dns.edns.EDECode(info), "name", "UNKNOWN").replace("_", " ").title(),
                    "extra_text": value[2:].decode("utf-8", errors="replace"),
                })

    return {
        "id": ident,
        "flags": f"0x{flags:04x}",
        "rcode": flags & 0x000f,
        "qr": bool(flags & 0x8000),
        "aa": bool(flags & 0x0400),
        "tc": bool(flags & 0x0200),
        "rd": bool(flags & 0x0100),
        "ra": bool(flags & 0x0080),
        "opcode": (flags >> 11) & 0x0f,
        "qdcount": qd,
        "ancount": an,
        "nscount": ns,
        "arcount": ar,
        "questions": [{k: v for k, v in q.items() if k != "name_labels"} for q in questions],
        "answer_types": [rr.rrtype for rr in sections["answer"]],
        "authority_types": [rr.rrtype for rr in sections["authority"]],
        "additional_types": [rr.rrtype for rr in sections["additional"]],
        "ede": ede,
        "_questions": questions,
        "_sections": sections,
    }


def decode_txt_payload(parsed: dict) -> bytes:
    questions = parsed["_questions"]
    if len(questions) != 1:
        raise ValueError("expected exactly one DNS question")
    qname = questions[0]["name_labels"]
    matches = [
        rr for rr in parsed["_sections"]["answer"]
        if tuple(x.lower() for x in rr.owner) == tuple(x.lower() for x in qname) and rr.rrtype == QTYPE_TXT and rr.rrclass == 1
    ]
    if not matches:
        raise ValueError("no matching TXT answer RR")
    out = bytearray()
    for rr in matches:
        p = 0
        while p < len(rr.rdata):
            n = rr.rdata[p]
            p += 1
            if p + n > len(rr.rdata):
                raise ValueError("truncated TXT character-string")
            out.extend(rr.rdata[p:p + n])
            p += n
    return bytes(out)


def parse_xq(packet: bytes) -> dict:
    if not packet:
        return {"status": "EMPTY_XQ_PAYLOAD"}
    flags = packet[0]
    p = 1
    result = {"flags": f"0x{flags:02x}", "counter_present": bool(flags & 0x10),
              "sack_present": bool(flags & 0x02), "data_present": bool(flags & 0x01),
              "reject": bool(flags & 0x04)}
    if flags & 0xe0:
        return {"status": "XQ_INVALID_FLAGS", **result}
    if flags & 0x10:
        if p + 2 > len(packet):
            return {"status": "XQ_TRUNCATED_COUNTER", **result}
        result["counter"] = int.from_bytes(packet[p:p + 2], "big")
        p += 2
    if p + 2 > len(packet):
        return {"status": "XQ_TRUNCATED_ACK", **result}
    result["cumulative_ack"] = int.from_bytes(packet[p:p + 2], "big")
    p += 2
    if flags & 0x02:
        if p + 3 > len(packet):
            return {"status": "XQ_TRUNCATED_SACK_HEADER", **result}
        n = packet[p]
        result["sack_bitmap_len"] = n
        result["sack_base"] = int.from_bytes(packet[p + 1:p + 3], "big")
        p += 3
        if p + n > len(packet):
            return {"status": "XQ_TRUNCATED_SACK_BITMAP", **result}
        result["sack_bitmap_hex"] = packet[p:p + n].hex()
        p += n
    if flags & 0x01:
        if p + 2 > len(packet):
            return {"status": "XQ_TRUNCATED_DATA_SEQUENCE", **result}
        result["data_sequence"] = int.from_bytes(packet[p:p + 2], "big")
        p += 2
        result["data_len"] = len(packet) - p
        result["_data"] = packet[p:]
        result["data_hex"] = packet[p:].hex()
    else:
        result["data_len"] = 0
    result["trailing_bytes"] = 0
    result["status"] = "XQ_REJECT" if flags & 0x04 else ("XQ_DATA" if flags & 0x01 else "XQ_CONTROL")
    return result


def queue_server_data(xq: dict, session: dict, noise: NoiseNKInitiator) -> None:
    data = xq.get("_data")
    seq = xq.get("data_sequence")
    if not isinstance(data, bytes) or not isinstance(seq, int):
        return
    if seq < session["rx_next"]:
        return
    session["pending"].setdefault(seq, data)
    while session["rx_next"] in session["pending"]:
        session["rx_stream"].extend(session["pending"].pop(session["rx_next"]))
        session["rx_next"] += 1
    stream = session["rx_stream"]
    if len(stream) >= 2 and not session["noise_authenticated"]:
        declared = int.from_bytes(stream[:2], "big")
        session["server_noise_declared_len"] = declared
        if declared == 48 and len(stream) >= 50:
            try:
                noise.verify_message2(bytes(stream[2:50]))
                session["noise_authenticated"] = True
                session["noise_auth_error"] = None
            except Exception as exc:
                session["noise_auth_error"] = str(exc)[:180]


def response_row(wire: bytes, expected_id: int, request: dict, domain: str,
                 noise: NoiseNKInitiator, session: dict, capture_path: Path) -> dict:
    capture_path.write_bytes(wire)
    row = {"step": request["step"], "request": request, "response_len": len(wire),
           "capture": str(capture_path), "response_hex": wire.hex()}
    try:
        parsed = parse_dns(wire)
        public = {k: v for k, v in parsed.items() if not k.startswith("_")}
        row["dns"] = public
        if parsed["id"] != expected_id:
            row["status"] = "DNS_ID_MISMATCH"
            return row
        if not parsed["qr"]:
            row["status"] = "DNS_NOT_RESPONSE"
            return row
        if parsed["rcode"] != 0:
            row["status"] = f"DNS_RCODE_{parsed['rcode']}"
            return row
        try:
            payload = decode_txt_payload(parsed)
        except Exception as exc:
            row["status"] = "DNS_NO_XQ_TXT_ANSWER"
            row["carrier_error"] = str(exc)[:200]
            return row
        row["carrier_payload_len"] = len(payload)
        row["carrier_payload_hex"] = payload.hex()
        xq = parse_xq(payload)
        row["xq"] = {k: v for k, v in xq.items() if not k.startswith("_")}
        if xq.get("cumulative_ack") is not None:
            session["peer_ack"] = max(session["peer_ack"], xq["cumulative_ack"])
        queue_server_data(xq, session, noise)
        row["peer_cumulative_ack"] = session["peer_ack"]
        row["server_data_rx_next"] = session["rx_next"]
        row["server_noise_declared_len"] = session.get("server_noise_declared_len")
        row["noise_nk_authenticated"] = session["noise_authenticated"]
        if session.get("noise_auth_error"):
            row["noise_auth_error"] = session["noise_auth_error"]
        row["status"] = xq["status"]
    except Exception as exc:
        row["status"] = "DNS_PARSE_FAILED"
        row["parse_error"] = str(exc)[:240]
    return row


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--domain", default="ns-sgt.vipreem.my.id")
    ap.add_argument("--timeout", type=float, default=3.0)
    ap.add_argument("--interwrite-delay-ms", type=int, default=75)
    ap.add_argument("--capture-dir", default="engineb-direct-authority-captures")
    ap.add_argument("--report", default="engineb-direct-authority-report.json")
    args = ap.parse_args()
    if not 0.5 <= args.timeout <= 10:
        ap.error("timeout must be between 0.5 and 10 seconds")
    if not 0 <= args.interwrite_delay_ms <= 500:
        ap.error("interwrite delay must be between 0 and 500 ms")

    key = os.environ.get("SERVER_PUBKEY", "").strip()
    try:
        server_pub = bytes.fromhex(key)
    except ValueError:
        ap.error("SERVER_PUBKEY must be hex")
    if len(server_pub) != 32:
        ap.error("SERVER_PUBKEY must decode to 32 bytes")

    capture_dir = Path(args.capture_dir)
    capture_dir.mkdir(parents=True, exist_ok=True)
    started = datetime.now(timezone.utc).isoformat()
    referral = discover_delegation(args.domain, args.timeout)
    print("VERIFIED_DELEGATION " + json.dumps({k: v for k, v in referral.items() if k != "referrals_checked"}), flush=True)

    # Native Noise writes the u16 prefix and Noise body through two separate Write calls.
    noise = NoiseNKInitiator(server_pub)
    device_tag = secrets.token_bytes(3)
    client_id = new_sc_client_id(device_tag)
    first_id = secrets.randbelow(65534)
    suffix = split_domain(args.domain)
    segments = [
        {"step": "noise-length-prefix", "sequence": 0, "counter": 1, "data": b"\x00\x30"},
        {"step": "noise-nk-message1-body", "sequence": 1, "counter": 2, "data": noise.message1},
    ]
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.connect((referral["target_ip"], 53))
    sock.settimeout(args.timeout)
    requests = []
    try:
        for i, segment in enumerate(segments):
            dns_id = (first_id + i) & 0xffff
            xq = b"\x11" + struct.pack("!HHH", segment["counter"], 0, segment["sequence"]) + segment["data"]
            qname, _ = encode_qname(client_id, dns_id & 0xff, xq, suffix)
            query = build_dns_query(qname, QTYPE_TXT, dns_id)
            request = {
                "step": segment["step"], "dns_id": dns_id, "mask_seed": dns_id & 0xff,
                "qtype": QTYPE_TXT, "qtype_name": "TXT", "xq_flags": "0x11",
                "xq_counter": segment["counter"], "xq_ack": 0,
                "xq_data_sequence": segment["sequence"], "xq_data_len": len(segment["data"]),
                "xq_data_hex": segment["data"].hex(), "client_id_hex": client_id.hex(),
                "qname": qname, "qname_has_literal_zero_label": qname.rstrip(".").split(".")[-len(suffix)-1] == "0",
                "qname_wire_len": len(wire_name(qname.rstrip(".").split("."))),
                "query_wire_len": len(query),
            }
            sock.send(query)
            requests.append(request)
            print("SENT " + json.dumps(request, sort_keys=True), flush=True)
            if i == 0 and args.interwrite_delay_ms:
                time.sleep(args.interwrite_delay_ms / 1000.0)

        session = {"peer_ack": 0, "rx_next": 0, "rx_stream": bytearray(),
                   "pending": {}, "noise_authenticated": False}
        unresolved = {x["dns_id"]: x for x in requests}
        responses = []
        deadline = time.monotonic() + args.timeout
        while unresolved:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            sock.settimeout(remaining)
            try:
                wire = sock.recv(65535)
            except socket.timeout:
                break
            if len(wire) < 2:
                continue
            response_id = struct.unpack_from("!H", wire, 0)[0]
            request = unresolved.pop(response_id, None)
            if request is None:
                # A duplicate or unrelated packet is retained for diagnosis.
                extra_path = capture_dir / f"unmatched-{response_id:04x}-{len(responses)}.dns"
                extra_path.write_bytes(wire)
                responses.append({"status": "UNMATCHED_OR_DUPLICATE_DNS_ID",
                                  "dns_id": response_id, "response_hex": wire.hex(),
                                  "capture": str(extra_path)})
                continue
            filename = f"{request['step']}-{response_id:04x}.dns"
            row = response_row(wire, response_id, request, args.domain, noise, session, capture_dir / filename)
            responses.append(row)
            print("RECV " + json.dumps({k: v for k, v in row.items() if k != "response_hex"}, sort_keys=True), flush=True)

        for dns_id, request in unresolved.items():
            responses.append({"step": request["step"], "dns_id": dns_id, "status": "DNS_TIMEOUT"})
        summary = {
            "responses_received": sum(1 for x in responses if x.get("dns", {}).get("qr")),
            "timeouts": sum(1 for x in responses if x.get("status") == "DNS_TIMEOUT"),
            "dns_rcodes": {},
            "xq_statuses": {},
        }
        for row in responses:
            if "dns" in row:
                code = str(row["dns"]["rcode"])
                summary["dns_rcodes"][code] = summary["dns_rcodes"].get(code, 0) + 1
            status = row.get("xq", {}).get("status") or row.get("status", "UNKNOWN")
            summary["xq_statuses"][status] = summary["xq_statuses"].get(status, 0) + 1
        report = {
            "scope": "single direct-authority QTYPE TXT split-write Noise NK first-flight diagnostic",
            "started_at": started,
            "domain": args.domain,
            "delegation": referral,
            "target": f"{referral['target_ip']}:53",
            "qtype": "TXT (16)",
            "client_id_hex": client_id.hex(),
            "device_tag_hex": device_tag.hex(),
            "stream_write_lengths": [2, 48],
            "interwrite_delay_ms": args.interwrite_delay_ms,
            "requests": requests,
            "responses": responses,
            "summary": summary,
            "peer_cumulative_ack": session["peer_ack"],
            "server_data_rx_next": session["rx_next"],
            "server_noise_declared_len": session.get("server_noise_declared_len"),
            "noise_nk_authenticated": session["noise_authenticated"],
            "limitations": [
                "NK only; this does not test conditional Engine B IK mode.",
                "The probe preserves separate prefix/body writes and sequence numbers but does not clone Engine B's concurrent resolver scheduler.",
                "A successful first Noise response authenticates the configured server public key; no such claim is made unless message 2 verifies.",
                "No production C runtime, build target, OpenWrt package, or legacy DNSTT/KCP path is exercised."
            ],
        }
        Path(args.report).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print("SUMMARY " + json.dumps({**summary, "peer_ack": session["peer_ack"],
                                         "noise_nk_authenticated": session["noise_authenticated"]},
                                        sort_keys=True), flush=True)
    finally:
        sock.close()
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print("FATAL: " + str(exc), file=sys.stderr, flush=True)
        raise SystemExit(2)
