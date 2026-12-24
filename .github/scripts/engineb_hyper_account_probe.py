#!/usr/bin/env python3
"""Host-side diagnostic for a newly supplied Engine B DNS/XQ/SSH endpoint."""
# The tunnel suffix (ns-hyper...) is distinct from its delegated NS host (hyper...).
from __future__ import annotations

import argparse
import hashlib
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
import dns.query
import dns.rcode
import dns.resolver
import dns.rdatatype

from engineb_direct_authority_split_noise_probe import (
    decode_txt_payload,
    parse_dns,
    parse_xq,
)
from engineb_live_noise_probe import NoiseNKInitiator, new_sc_client_id
from engineb_live_qtype_probe import build_dns_query, encode_qname, split_domain, wire_name


def resolve_addresses(resolver: dns.resolver.Resolver, name: str) -> list[str]:
    out: list[str] = []
    for rdtype in ("A", "AAAA"):
        try:
            answer = resolver.resolve(name, rdtype)
            for item in answer:
                value = str(item)
                if value not in out:
                    out.append(value)
        except Exception:
            pass
    return out


def discover_delegation(domain: str, expected_ns: str, timeout: float) -> dict:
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
    q = dns.message.make_query(domain, dns.rdatatype.NS, use_edns=False)
    q.flags &= ~dns.flags.RD

    rows = []
    targets: set[str] = set()
    ips: set[str] = set()
    for parent_name in parent_servers:
        parent_ips = resolve_addresses(resolver, parent_name)
        for parent_ip in parent_ips:
            try:
                response = dns.query.udp(q, parent_ip, timeout=timeout)
                ns_targets = []
                glue_ips = []
                for rrset in response.authority:
                    if rrset.rdtype == dns.rdatatype.NS and rrset.name.to_text().rstrip(".").lower() == domain.rstrip(".").lower():
                        ns_targets.extend(str(x.target).rstrip(".").lower() for x in rrset)
                for rrset in response.additional:
                    if rrset.name.to_text().rstrip(".").lower() in ns_targets:
                        if rrset.rdtype in (dns.rdatatype.A, dns.rdatatype.AAAA):
                            glue_ips.extend(str(x) for x in rrset)
                rows.append({
                    "parent_ns": parent_name,
                    "parent_ip": parent_ip,
                    "rcode": dns.rcode.to_text(response.rcode()),
                    "flags": f"0x{response.flags:04x}",
                    "authority_ns": sorted(set(ns_targets)),
                    "glue_ips": sorted(set(glue_ips)),
                })
                if response.rcode() == dns.rcode.NOERROR:
                    targets.update(ns_targets)
                    ips.update(glue_ips)
            except Exception as exc:
                rows.append({"parent_ns": parent_name, "parent_ip": parent_ip, "error": str(exc)[:200]})

    expected = expected_ns.rstrip(".").lower()
    verified = expected in targets
    if verified and not ips:
        ips.update(resolve_addresses(resolver, expected_ns))
    # If the NS is listed by the parent but glue is absent, resolve the NS host itself.
    if verified and not ips:
        ips.update(resolve_addresses(resolver, expected_ns))
    return {
        "domain": domain,
        "parent_zone": parent_zone,
        "parent_nameservers": parent_servers,
        "expected_ns": expected,
        "delegated_nameservers": sorted(targets),
        "target_ips": sorted(ips),
        "verified": bool(verified and ips),
        "referral_checks": rows,
    }


def dns_summary(wire: bytes, expected_id: int) -> dict:
    parsed = parse_dns(wire)
    return {
        "id": parsed["id"],
        "id_matches": parsed["id"] == expected_id,
        "flags": parsed["flags"],
        "rcode": dns.rcode.to_text(parsed["rcode"]),
        "aa": parsed["aa"],
        "tc": parsed["tc"],
        "answer_types": parsed["answer_types"],
        "authority_types": parsed["authority_types"],
        "additional_types": parsed["additional_types"],
        "ede": parsed["ede"],
    }


def direct_dns_probe(target: str, domain: str, rdtype: str, transport: str, timeout: float) -> dict:
    msg = dns.message.make_query(domain, rdtype, use_edns=False)
    msg.flags &= ~dns.flags.RD
    started = time.monotonic()
    row = {"target": target, "transport": transport, "name": domain, "type": rdtype}
    try:
        if transport == "udp":
            response = dns.query.udp(msg, target, timeout=timeout)
        else:
            response = dns.query.tcp(msg, target, timeout=timeout)
        row["elapsed_ms"] = round((time.monotonic() - started) * 1000)
        row["dns"] = dns_summary(response.to_wire(), msg.id)
        row["status"] = "DNS_RESPONSE"
    except Exception as exc:
        row["elapsed_ms"] = round((time.monotonic() - started) * 1000)
        row["status"] = "DNS_TIMEOUT" if "timeout" in type(exc).__name__.lower() else "DNS_ERROR"
        row["error"] = f"{type(exc).__name__}: {exc}"[:220]
    return row


def make_xq_query(domain: str, cid: bytes, dns_id: int, counter: int,
                  ack: int, sequence: int | None, data: bytes = b"") -> tuple[bytes, dict]:
    if sequence is None:
        packet = b"\x10" + struct.pack("!HH", counter, ack)
    else:
        packet = b"\x11" + struct.pack("!HHH", counter, ack, sequence) + data
    labels = split_domain(domain)
    qname, _ = encode_qname(cid, dns_id & 0xff, packet, labels)
    query = build_dns_query(qname, 16, dns_id)
    return query, {
        "dns_id": dns_id,
        "counter": counter,
        "ack": ack,
        "sequence": sequence,
        "data_len": len(data),
        "data_hex": data.hex() if data else "",
        "xq_packet_hex": packet.hex(),
        "qname": qname,
        "qname_has_literal_zero_label": qname.rstrip(".").split(".")[-len(labels)-1] == "0",
        "qname_wire_len": len(wire_name(qname.rstrip(".").split("."))),
        "query_wire_len": len(query),
        "client_id_hex": cid.hex(),
        "qtype": "TXT",
    }


def recv_xq(sock: socket.socket, dns_id: int, timeout: float,
            request: dict, capture_path: Path) -> dict:
    sock.settimeout(timeout)
    try:
        wire = sock.recv(65535)
    except socket.timeout:
        return {"step": request["step"], "request": request, "status": "DNS_TIMEOUT"}
    capture_path.write_bytes(wire)
    row = {
        "step": request["step"],
        "request": request,
        "response_len": len(wire),
        "response_hex": wire.hex(),
        "capture_file": str(capture_path),
    }
    try:
        parsed = parse_dns(wire)
        row["dns"] = dns_summary(wire, dns_id)
        if parsed["id"] != dns_id or not parsed["qr"]:
            row["status"] = "DNS_ID_OR_QR_MISMATCH"
            return row
        if parsed["rcode"] != 0:
            row["status"] = "DNS_RCODE_" + str(parsed["rcode"])
            return row
        payload = decode_txt_payload(parsed)
        row["carrier_payload_hex"] = payload.hex()
        xq = parse_xq(payload)
        row["xq"] = {k: v for k, v in xq.items() if not k.startswith("_")}
        if xq.get("status") == "XQ_DATA":
            row["_server_data"] = xq.get("_data", b"")
        row["status"] = xq.get("status", "XQ_UNKNOWN")
    except Exception as exc:
        row["status"] = "DNS_OR_XQ_PARSE_FAILED"
        row["error"] = f"{type(exc).__name__}: {exc}"[:220]
    return row


def observe_server_data(row: dict, state: dict, noise: NoiseNKInitiator) -> None:
    xq = row.get("xq", {})
    data = row.get("_server_data")
    seq = xq.get("data_sequence")
    if not isinstance(data, bytes) or not isinstance(seq, int):
        return
    if seq < state["rx_next"]:
        return
    state["pending"].setdefault(seq, data)
    while state["rx_next"] in state["pending"]:
        state["rx_stream"].extend(state["pending"].pop(state["rx_next"]))
        state["rx_next"] += 1
    stream = state["rx_stream"]
    if len(stream) >= 2 and not state["noise_nk_authenticated"]:
        declared = int.from_bytes(stream[:2], "big")
        state["server_noise_declared_len"] = declared
        if declared == 48 and len(stream) >= 50:
            try:
                noise.verify_message2(bytes(stream[2:50]))
                state["noise_nk_authenticated"] = True
            except Exception as exc:
                state["noise_auth_error"] = str(exc)[:180]


def ssh_probe(host: str, port: int, timeout: float) -> list[dict]:
    resolver = dns.resolver.Resolver(configure=True)
    resolver.nameservers = ["1.1.1.1", "8.8.8.8"]
    resolver.timeout = timeout
    resolver.lifetime = timeout * 2
    addresses = resolve_addresses(resolver, host)
    rows = []
    for address in addresses:
        started = time.monotonic()
        family = socket.AF_INET6 if ":" in address else socket.AF_INET
        sock = socket.socket(family, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        row = {"host": host, "port": port, "ip": address}
        try:
            sock.connect((address, port))
            row["elapsed_ms"] = round((time.monotonic() - started) * 1000)
            sock.settimeout(1.0)
            try:
                banner = sock.recv(256)
            except socket.timeout:
                banner = b""
            row["banner"] = banner.decode("ascii", errors="replace").strip()
            row["status"] = "SSH_BANNER" if row["banner"].startswith("SSH-") else "TCP_OPEN_NO_BANNER"
        except OSError as exc:
            row["elapsed_ms"] = round((time.monotonic() - started) * 1000)
            row["status"] = "TCP_CONNECT_ERROR"
            row["error"] = f"{type(exc).__name__}: {exc}"[:180]
        finally:
            sock.close()
        rows.append(row)
    if not addresses:
        rows.append({"host": host, "port": port, "status": "HOST_DNS_NO_ADDRESS"})
    return rows


def run_xq_session(target: str, domain: str, timeout: float,
                   server_pub: bytes, capdir: Path) -> dict:
    noise = NoiseNKInitiator(server_pub)
    tag = secrets.token_bytes(3)
    cid = new_sc_client_id(tag)
    first_id = secrets.randbelow(60000)
    state = {
        "peer_ack": 0, "rx_next": 0, "rx_stream": bytearray(),
        "pending": {}, "noise_nk_authenticated": False,
    }
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.connect((target, 53))
    requests, responses = [], []

    def transact(counter: int, step: str, sequence: int | None,
                 data: bytes = b"", wait: float | None = None) -> dict:
        dns_id = (first_id + len(requests)) & 0xffff
        query, request = make_xq_query(domain, cid, dns_id, counter,
                                       state["peer_ack"], sequence, data)
        request["step"] = step
        requests.append(request)
        print("SENT " + json.dumps(request, sort_keys=True), flush=True)
        sock.send(query)
        row = recv_xq(sock, dns_id, wait or timeout, request,
                      capdir / f"{step}-{dns_id:04x}.dns")
        observe_server_data(row, state, noise)
        ack = row.get("xq", {}).get("cumulative_ack")
        # REJECT is terminal; its ACK field is not interpreted as a normal ACK.
        if row.get("status") != "XQ_REJECT" and isinstance(ack, int):
            state["peer_ack"] = max(state["peer_ack"], ack)
        public = {k: v for k, v in row.items() if not k.startswith("_")}
        responses.append(public)
        print("RECV " + json.dumps(public, sort_keys=True), flush=True)
        return row

    try:
        # First, exercise the Go Noise framing boundary exactly: 2-byte prefix is XQ seq0.
        first = transact(1, "noise-length-prefix", 0, b"\x00\x30")
        if first.get("status") == "XQ_REJECT":
            outcome = "REJECT_ON_LENGTH_PREFIX"
        elif first.get("status") == "DNS_TIMEOUT":
            outcome = "TIMEOUT_ON_LENGTH_PREFIX"
        elif state["peer_ack"] < 1:
            outcome = "PREFIX_NOT_ACKNOWLEDGED"
        else:
            # Then send the complete 48-byte NK message as a separate XQ write.
            body = transact(2, "noise-nk-message1", 1, noise.message1)
            outcome = body.get("status", "UNKNOWN")
            if body.get("status") == "DNS_TIMEOUT":
                # One retransmission: same XQ sequence/payload, new DNS ID and packet counter.
                time.sleep(0.3)
                retry = transact(3, "noise-nk-message1-retry", 1, noise.message1)
                outcome = retry.get("status", "UNKNOWN")
            # Poll the same session only if no explicit XQ REJECT was observed.
            if outcome != "XQ_REJECT":
                time.sleep(0.2)
                poll = transact(4, "post-noise-control-poll", None)
                outcome = "POST_BODY_" + poll.get("status", "UNKNOWN")

        return {
            "client_id_hex": cid.hex(),
            "device_tag_hex": tag.hex(),
            "server_pubkey_sha256": hashlib.sha256(server_pub).hexdigest(),
            "stream_write_lengths": [2, 48],
            "requests": requests,
            "responses": responses,
            "peer_cumulative_ack": state["peer_ack"],
            "server_data_rx_next": state["rx_next"],
            "server_noise_declared_len": state.get("server_noise_declared_len"),
            "noise_nk_authenticated": state["noise_nk_authenticated"],
            "noise_auth_error": state.get("noise_auth_error"),
            "outcome": outcome,
        }
    finally:
        sock.close()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--domain", required=True)
    ap.add_argument("--expected-ns", required=True)
    ap.add_argument("--ssh-host", required=True)
    ap.add_argument("--ssh-port", type=int, default=22)
    ap.add_argument("--timeout", type=float, default=3.0)
    ap.add_argument("--report", default="engineb-hyper-account-report.json")
    ap.add_argument("--capture-dir", default="engineb-hyper-account-captures")
    args = ap.parse_args()

    if not 0.5 <= args.timeout <= 8 or not 1 <= args.ssh_port <= 65535:
        ap.error("invalid timeout or SSH port")
    try:
        server_pub = bytes.fromhex(os.environ.get("SERVER_PUBKEY", "").strip())
    except ValueError:
        ap.error("SERVER_PUBKEY must be hexadecimal")
    if len(server_pub) != 32:
        ap.error("SERVER_PUBKEY must decode to exactly 32 bytes")

    capdir = Path(args.capture_dir)
    capdir.mkdir(parents=True, exist_ok=True)
    report = {
        "scope": "host-side live diagnostic only; no account credentials are submitted",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "domain": args.domain,
        "ssh_host": args.ssh_host,
        "ssh_port": args.ssh_port,
        "server_pubkey_sha256": hashlib.sha256(server_pub).hexdigest(),
    }

    print("DISCOVERING DELEGATION", flush=True)
    delegation = discover_delegation(args.domain, args.expected_ns, args.timeout)
    report["delegation"] = delegation
    print("DELEGATION " + json.dumps(delegation, sort_keys=True), flush=True)

    dns_rows = []
    for target in delegation["target_ips"]:
        for transport, rdtype in (("udp", "SOA"), ("udp", "NS"), ("tcp", "SOA"), ("tcp", "NS")):
            row = direct_dns_probe(target, args.domain, rdtype, transport, args.timeout)
            dns_rows.append(row)
            print("DNS " + json.dumps(row, sort_keys=True), flush=True)
    report["dns_baseline"] = dns_rows

    # Use a dedicated client ID for a control-only poll, so the Noise session starts clean.
    control_result = {"status": "SKIPPED_NO_VERIFIED_DELEGATION"}
    if delegation["verified"] and delegation["target_ips"]:
        target = next((x for x in delegation["target_ips"] if ":" not in x), None)
        if target:
            cid = new_sc_client_id(secrets.token_bytes(3))
            dns_id = secrets.randbelow(65536)
            packet = b"\x10" + struct.pack("!HH", 1, 0)
            qname, _ = encode_qname(cid, dns_id & 0xff, packet, split_domain(args.domain))
            query = build_dns_query(qname, 16, dns_id)
            request = {
                "target": target, "dns_id": dns_id, "client_id_hex": cid.hex(),
                "xq_packet_hex": packet.hex(), "qname": qname, "qtype": "TXT",
            }
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.connect((target, 53))
            sock.settimeout(args.timeout)
            started = time.monotonic()
            try:
                sock.send(query)
                wire = sock.recv(65535)
                parsed = parse_dns(wire)
                control_result = {
                    "request": request,
                    "status": "DNS_RESPONSE",
                    "elapsed_ms": round((time.monotonic() - started) * 1000),
                    "dns": dns_summary(wire, dns_id),
                }
                payload = decode_txt_payload(parsed)
                xq = parse_xq(payload)
                control_result["carrier_payload_hex"] = payload.hex()
                control_result["xq"] = {k: v for k, v in xq.items() if not k.startswith("_")}
                control_result["status"] = xq.get("status", "XQ_UNKNOWN")
            except socket.timeout:
                control_result = {"request": request, "status": "DNS_TIMEOUT"}
            except Exception as exc:
                control_result = {"request": request, "status": "ERROR", "error": f"{type(exc).__name__}: {exc}"[:220]}
            finally:
                sock.close()
            print("XQ_CONTROL " + json.dumps(control_result, sort_keys=True), flush=True)
            report["noise_session"] = run_xq_session(target, args.domain, args.timeout, server_pub, capdir)
        else:
            report["noise_session"] = {"outcome": "SKIPPED_NO_IPV4_TARGET"}
    else:
        report["noise_session"] = {"outcome": "SKIPPED_UNVERIFIED_DELEGATION"}

    report["xq_control"] = control_result
    report["ssh_probe"] = ssh_probe(args.ssh_host, args.ssh_port, args.timeout)
    for row in report["ssh_probe"]:
        print("SSH " + json.dumps(row, sort_keys=True), flush=True)

    report["limitations"] = [
        "A verified DNS delegation and XQ response establish endpoint reachability, not that the SSH account is active.",
        "The SSH probe only resolves the host, opens TCP, and reads the SSH banner; no username/password authentication is attempted.",
        "A successful Noise NK message2 authentication verifies the supplied server public key for this NK session; absence of message2 does not by itself prove that the key is wrong.",
        "This diagnostic tests NK only. Engine B may use IK under device/install conditions not reproduced here.",
        "Only host-side diagnostic scripts are run; no production C runtime, DNSTT/KCP code, package, or release build is changed.",
    ]
    Path(args.report).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print("SUMMARY " + json.dumps({
        "delegation_verified": delegation["verified"],
        "target_ips": delegation["target_ips"],
        "xq_control": control_result.get("status"),
        "noise_outcome": report["noise_session"].get("outcome"),
        "noise_nk_authenticated": report["noise_session"].get("noise_nk_authenticated"),
        "ssh_statuses": [x.get("status") for x in report["ssh_probe"]],
    }, sort_keys=True), flush=True)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print("FATAL: " + str(exc), file=sys.stderr, flush=True)
        raise SystemExit(2)
