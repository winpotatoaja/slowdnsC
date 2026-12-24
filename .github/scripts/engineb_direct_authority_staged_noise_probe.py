#!/usr/bin/env python3
"""Stepwise direct-authority Noise NK probe: wait for ACK between XQ writes."""
from __future__ import annotations

import argparse
import json
import os
import secrets
import socket
import struct
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from engineb_direct_authority_split_noise_probe import (
    decode_txt_payload,
    discover_delegation,
    parse_dns,
    parse_xq,
)
from engineb_live_noise_probe import NoiseNKInitiator, new_sc_client_id
from engineb_live_qtype_probe import build_dns_query, encode_qname, split_domain, wire_name


def receive_response(sock: socket.socket, expected_id: int, timeout: float,
                     capture: Path, request: dict) -> dict:
    deadline = time.monotonic() + timeout
    extras = []
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return {
                "step": request["step"],
                "request": request,
                "status": "DNS_TIMEOUT",
                "unmatched_packets": extras,
            }
        sock.settimeout(remaining)
        try:
            wire = sock.recv(65535)
        except socket.timeout:
            return {
                "step": request["step"],
                "request": request,
                "status": "DNS_TIMEOUT",
                "unmatched_packets": extras,
            }
        if len(wire) < 2:
            extras.append({"status": "SHORT_UNMATCHED_PACKET", "hex": wire.hex()})
            continue
        dns_id = struct.unpack_from("!H", wire, 0)[0]
        if dns_id != expected_id:
            extras.append({"status": "UNMATCHED_DNS_ID", "dns_id": dns_id, "hex": wire.hex()})
            continue

        capture.write_bytes(wire)
        row = {
            "step": request["step"],
            "request": request,
            "response_len": len(wire),
            "response_hex": wire.hex(),
            "capture": str(capture),
            "unmatched_packets": extras,
        }
        try:
            parsed = parse_dns(wire)
            row["dns"] = {k: v for k, v in parsed.items() if not k.startswith("_")}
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
            row["carrier_payload_hex"] = payload.hex()
            row["carrier_payload_len"] = len(payload)
            xq = parse_xq(payload)
            row["xq"] = {k: v for k, v in xq.items() if not k.startswith("_")}
            if xq.get("status") == "XQ_DATA":
                row["_server_data"] = xq.get("_data", b"")
            row["status"] = xq.get("status", "XQ_UNKNOWN")
        except Exception as exc:
            row["status"] = "DNS_PARSE_FAILED"
            row["parse_error"] = str(exc)[:240]
        return row


def build_request(domain: str, client_id: bytes, dns_id: int, counter: int,
                  ack: int, sequence: int, data: bytes, step: str) -> tuple[bytes, dict]:
    xq = b"\x11" + struct.pack("!HHH", counter, ack, sequence) + data
    qname, _ = encode_qname(client_id, dns_id & 0xff, xq, split_domain(domain))
    query = build_dns_query(qname, 16, dns_id)
    request = {
        "step": step,
        "qtype": "TXT",
        "qtype_code": 16,
        "dns_id": dns_id,
        "mask_seed": dns_id & 0xff,
        "client_id_hex": client_id.hex(),
        "counter": counter,
        "ack": ack,
        "data_sequence": sequence,
        "data_len": len(data),
        "data_hex": data.hex(),
        "xq_flags": "0x11",
        "qname": qname,
        "qname_has_literal_zero_label": qname.rstrip(".").split(".")[-len(split_domain(domain))-1] == "0",
        "qname_wire_len": len(wire_name(qname.rstrip(".").split("."))),
        "query_wire_len": len(query),
    }
    return query, request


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
            except Exception as exc:
                session["noise_auth_error"] = str(exc)[:180]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--domain", default="ns-sgt.vipreem.my.id")
    ap.add_argument("--timeout", type=float, default=3.0)
    ap.add_argument("--capture-dir", default="engineb-direct-authority-staged-captures")
    ap.add_argument("--report", default="engineb-direct-authority-staged-report.json")
    args = ap.parse_args()
    if not 0.5 <= args.timeout <= 10:
        ap.error("timeout must be between 0.5 and 10 seconds")

    raw_key = os.environ.get("SERVER_PUBKEY", "").strip()
    try:
        server_pub = bytes.fromhex(raw_key)
    except ValueError:
        ap.error("SERVER_PUBKEY must be hex")
    if len(server_pub) != 32:
        ap.error("SERVER_PUBKEY must decode to 32 bytes")

    capdir = Path(args.capture_dir)
    capdir.mkdir(parents=True, exist_ok=True)
    started = datetime.now(timezone.utc).isoformat()
    delegation = discover_delegation(args.domain, args.timeout)
    print("VERIFIED_DELEGATION " + json.dumps({k:v for k,v in delegation.items() if k!="referrals_checked"}), flush=True)

    noise = NoiseNKInitiator(server_pub)
    tag = secrets.token_bytes(3)
    client_id = new_sc_client_id(tag)
    first_id = secrets.randbelow(65534)
    session = {"peer_ack": 0, "rx_next": 0, "rx_stream": bytearray(),
               "pending": {}, "noise_authenticated": False}
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.connect((delegation["target_ip"], 53))
    responses = []
    requests = []
    try:
        segments = [
            {"step": "noise-length-prefix", "counter": 1, "sequence": 0, "data": b"\x00\x30"},
            {"step": "noise-nk-message1-body", "counter": 2, "sequence": 1, "data": noise.message1},
        ]
        for index, segment in enumerate(segments):
            dns_id = (first_id + index) & 0xffff
            request_ack = session["peer_ack"]
            query, request = build_request(
                args.domain, client_id, dns_id, segment["counter"], request_ack,
                segment["sequence"], segment["data"], segment["step"]
            )
            requests.append(request)
            print("SENT " + json.dumps(request, sort_keys=True), flush=True)
            sock.send(query)
            row = receive_response(
                sock, dns_id, args.timeout,
                capdir / f"{segment['step']}-{dns_id:04x}.dns",
                request
            )
            xq = row.get("xq", {})
            if isinstance(xq.get("cumulative_ack"), int):
                session["peer_ack"] = max(session["peer_ack"], xq["cumulative_ack"])
            if row.get("_server_data") is not None:
                queue_server_data(xq, session, noise)
            public_row = {k:v for k,v in row.items() if not k.startswith("_")}
            responses.append(public_row)
            print("RECV " + json.dumps(public_row, sort_keys=True), flush=True)
            print("STATE " + json.dumps({
                "after_step": segment["step"],
                "peer_ack": session["peer_ack"],
                "server_rx_next": session["rx_next"],
                "server_noise_declared_len": session.get("server_noise_declared_len"),
                "noise_nk_authenticated": session["noise_authenticated"],
            }, sort_keys=True), flush=True)
            if row.get("status") == "DNS_TIMEOUT":
                print("STOP: no response for current DATA segment; later stream writes will not be sent.", flush=True)
                break
            if row.get("status") in ("XQ_REJECT", "XQ_INVALID_FLAGS", "DNS_NO_XQ_TXT_ANSWER", "DNS_PARSE_FAILED") or str(row.get("status", "")).startswith("DNS_RCODE_"):
                print("STOP: DNS/XQ layer rejected or failed to return a usable carrier response.", flush=True)
                break
            acknowledged = xq.get("cumulative_ack")
            if not isinstance(acknowledged, int) or acknowledged < segment["sequence"] + 1:
                print("STOP: cumulative ACK did not advance past the DATA sequence; do not send the next segment.", flush=True)
                break

        report = {
            "scope": "staged direct-authority TXT/QTYPE16 Noise NK test; each DATA write waits for its DNS response",
            "started_at": started,
            "domain": args.domain,
            "delegation": delegation,
            "target": delegation["target_ip"] + ":53",
            "client_id_hex": client_id.hex(),
            "device_tag_hex": tag.hex(),
            "stream_write_lengths": [2, 48],
            "write_policy": "send one DATA sequence; await matching DNS response; carry returned cumulative ACK into next write",
            "requests": requests,
            "responses": responses,
            "peer_cumulative_ack": session["peer_ack"],
            "server_data_rx_next": session["rx_next"],
            "server_noise_declared_len": session.get("server_noise_declared_len"),
            "noise_nk_authenticated": session["noise_authenticated"],
            "noise_auth_error": session.get("noise_auth_error"),
            "limitations": [
                "NK only, conditional IK is not tested.",
                "Stop after the first DATA write times out; do not mislabel the unattempted body write as a failure.",
                "This staged pacing is diagnostic and not a claim to clone the native concurrent resolver scheduler.",
                "No production C runtime, package, build target, or DNSTT/KCP code is exercised."
            ],
        }
        Path(args.report).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        summary = {
            "response_statuses": [x.get("status") for x in responses],
            "peer_ack": session["peer_ack"],
            "server_data_rx_next": session["rx_next"],
            "noise_nk_authenticated": session["noise_authenticated"],
        }
        print("SUMMARY " + json.dumps(summary, sort_keys=True), flush=True)
    finally:
        sock.close()
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print("FATAL: " + str(exc), file=sys.stderr, flush=True)
        raise SystemExit(2)
