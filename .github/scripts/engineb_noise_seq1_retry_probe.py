#!/usr/bin/env python3
"""Retry and liveness discriminator for the second Noise NK XQ DATA segment."""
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


def make_query(domain: str, client_id: bytes, dns_id: int,
               counter: int, ack: int, sequence: int | None,
               data: bytes = b"", step: str = "control") -> tuple[bytes, dict]:
    if sequence is None:
        packet = b"\x10" + struct.pack("!HH", counter, ack)
    else:
        packet = b"\x11" + struct.pack("!HHH", counter, ack, sequence) + data
    qname, _ = encode_qname(client_id, dns_id & 0xff, packet, split_domain(domain))
    query = build_dns_query(qname, 16, dns_id)
    request = {
        "step": step,
        "dns_id": dns_id,
        "mask_seed": dns_id & 0xff,
        "counter": counter,
        "ack": ack,
        "sequence": sequence,
        "data_len": len(data),
        "data_hex": data.hex() if sequence is not None else "",
        "xq_packet_hex": packet.hex(),
        "qtype": 16,
        "qname": qname,
        "qname_has_literal_zero_label": qname.rstrip(".").split(".")[-len(split_domain(domain))-1] == "0",
        "qname_wire_len": len(wire_name(qname.rstrip(".").split("."))),
        "query_wire_len": len(query),
        "client_id_hex": client_id.hex(),
    }
    return query, request


def recv_one(sock: socket.socket, dns_id: int, timeout: float,
             request: dict, capture: Path) -> dict:
    deadline = time.monotonic() + timeout
    unmatched = []
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return {"step": request["step"], "request": request,
                    "status": "DNS_TIMEOUT", "unmatched": unmatched}
        sock.settimeout(remaining)
        try:
            wire = sock.recv(65535)
        except socket.timeout:
            return {"step": request["step"], "request": request,
                    "status": "DNS_TIMEOUT", "unmatched": unmatched}
        if len(wire) < 2:
            unmatched.append({"status": "SHORT_PACKET", "hex": wire.hex()})
            continue
        got_id = struct.unpack_from("!H", wire, 0)[0]
        if got_id != dns_id:
            unmatched.append({"status": "UNMATCHED_ID", "dns_id": got_id, "hex": wire.hex()})
            continue
        capture.write_bytes(wire)
        row = {"step": request["step"], "request": request, "response_hex": wire.hex(),
               "response_len": len(wire), "capture": str(capture), "unmatched": unmatched}
        try:
            parsed = parse_dns(wire)
            row["dns"] = {k:v for k,v in parsed.items() if not k.startswith("_")}
            if parsed["rcode"] != 0:
                row["status"] = f"DNS_RCODE_{parsed['rcode']}"
                return row
            payload = decode_txt_payload(parsed)
            row["carrier_payload_hex"] = payload.hex()
            xq = parse_xq(payload)
            row["xq"] = {k:v for k,v in xq.items() if not k.startswith("_")}
            if xq.get("status") == "XQ_DATA":
                row["_data"] = xq.get("_data", b"")
            row["status"] = xq.get("status", "XQ_UNKNOWN")
        except Exception as exc:
            row["status"] = "DNS_OR_XQ_PARSE_FAILED"
            row["error"] = str(exc)[:240]
        return row


def observe_data(row: dict, session: dict, noise: NoiseNKInitiator) -> None:
    xq = row.get("xq", {})
    ack = xq.get("cumulative_ack")
    if isinstance(ack, int):
        session["peer_ack"] = max(session["peer_ack"], ack)
    data = row.get("_data")
    seq = xq.get("data_sequence")
    if not isinstance(data, bytes) or not isinstance(seq, int) or seq < session["rx_next"]:
        return
    session["pending"].setdefault(seq, data)
    while session["rx_next"] in session["pending"]:
        session["rx_stream"].extend(session["pending"].pop(session["rx_next"]))
        session["rx_next"] += 1
    stream = session["rx_stream"]
    if len(stream) >= 2 and not session["noise_authenticated"]:
        n = int.from_bytes(stream[:2], "big")
        session["noise_message2_declared_len"] = n
        if n == 48 and len(stream) >= 50:
            try:
                noise.verify_message2(bytes(stream[2:50]))
                session["noise_authenticated"] = True
            except Exception as exc:
                session["noise_auth_error"] = str(exc)[:180]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--domain", default="ns-sgt.vipreem.my.id")
    ap.add_argument("--timeout", type=float, default=2.0)
    ap.add_argument("--body-retries", type=int, default=3)
    ap.add_argument("--retry-delay-ms", type=int, default=250)
    ap.add_argument("--capture-dir", default="engineb-noise-seq1-retry-captures")
    ap.add_argument("--report", default="engineb-noise-seq1-retry-report.json")
    args = ap.parse_args()
    if not 0.5 <= args.timeout <= 8 or not 1 <= args.body_retries <= 5 or not 0 <= args.retry_delay_ms <= 2000:
        ap.error("invalid timeout/retry values")
    key = os.environ.get("SERVER_PUBKEY", "").strip()
    try:
        server_pub = bytes.fromhex(key)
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
    cid = new_sc_client_id(tag)
    first_id = secrets.randbelow(60000)
    session = {"peer_ack":0,"rx_next":0,"rx_stream":bytearray(),"pending":{},"noise_authenticated":False}
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.connect((delegation["target_ip"],53))
    requests, responses = [], []

    def transact(counter: int, step: str, sequence: int | None, data: bytes = b"", wait: float | None = None):
        dns_id = (first_id + len(requests)) & 0xffff
        query, request = make_query(args.domain,cid,dns_id,counter,session["peer_ack"],sequence,data,step)
        requests.append(request)
        print("SENT "+json.dumps(request,sort_keys=True),flush=True)
        sock.send(query)
        row=recv_one(sock,dns_id,wait or args.timeout,request,capdir/f"{step}-{dns_id:04x}.dns")
        observe_data(row,session,noise)
        public={k:v for k,v in row.items() if not k.startswith("_")}
        responses.append(public)
        print("RECV "+json.dumps(public,sort_keys=True),flush=True)
        print("STATE "+json.dumps({"after":step,"peer_ack":session["peer_ack"],"server_rx_next":session["rx_next"],
                                   "noise_nk_authenticated":session["noise_authenticated"],
                                   "noise_message2_declared_len":session.get("noise_message2_declared_len")},sort_keys=True),flush=True)
        return row

    try:
        # Establish XQ session and establish that sequence 0 is consumed.
        first=transact(1,"noise-length-prefix",0,b"\x00\x30")
        if first.get("status") != "XQ_CONTROL" or session["peer_ack"] < 1:
            print("STOP: prefix was not cumulatively acknowledged.",flush=True)
        else:
            # Retransmit identical sequence-1 body with new DNS IDs and increasing XQ counters.
            for retry in range(args.body_retries):
                if retry and args.retry_delay_ms:
                    time.sleep(args.retry_delay_ms/1000)
                row=transact(2+retry,f"noise-body-seq1-retry-{retry+1}",1,noise.message1)
                if session["peer_ack"] >= 2 or session["noise_authenticated"]:
                    break
                if row.get("status") not in ("DNS_TIMEOUT","XQ_CONTROL","XQ_DATA"):
                    print("STOP: body retry produced a terminal DNS/XQ status.",flush=True)
                    break

            # One control poll on the same ClientID checks whether the tunnel remains responsive.
            time.sleep(0.2)
            transact(2+args.body_retries,"post-body-control-poll",None)

        report={
            "scope":"same-ClientID direct-authority XQ DATA sequence-1 retransmission plus liveness poll",
            "started_at":started,"domain":args.domain,"delegation":delegation,
            "target":delegation["target_ip"]+":53","client_id_hex":cid.hex(),"device_tag_hex":tag.hex(),
            "server_pubkey_fingerprint_sha256":__import__("hashlib").sha256(server_pub).hexdigest(),
            "body_retries":args.body_retries,"requests":requests,"responses":responses,
            "peer_cumulative_ack":session["peer_ack"],"server_data_rx_next":session["rx_next"],
            "noise_message2_declared_len":session.get("noise_message2_declared_len"),
            "noise_nk_authenticated":session["noise_authenticated"],"noise_auth_error":session.get("noise_auth_error"),
            "interpretation":[
                "ACK advancing to 2 proves XQ accepted DATA sequence 1 even if Noise response is absent.",
                "A post-body control response with ACK 1 proves the XQ session remains responsive but has not cumulatively accepted sequence 1.",
                "No response to the control poll after a body attempt is consistent with server-side tunnel closure or path loss; it does not alone identify the cause.",
                "Noise NK is the only handshake pattern tested. An actual Engine B IK client mode remains a separate possibility."
            ]
        }
        Path(args.report).write_text(json.dumps(report,indent=2)+"\n",encoding="utf-8")
        print("SUMMARY "+json.dumps({"peer_ack":session["peer_ack"],"server_data_rx_next":session["rx_next"],
                                      "noise_nk_authenticated":session["noise_authenticated"],
                                      "statuses":[x["status"] for x in responses]},sort_keys=True),flush=True)
    finally:
        sock.close()
    return 0


if __name__=="__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print("FATAL: "+str(exc),file=sys.stderr,flush=True)
        raise SystemExit(2)
