#!/usr/bin/env python3
"""Repeated-poll Engine B XQ probe across all 14 QTYPEs exposed by Engine B."""
from __future__ import annotations
import argparse, ipaddress, json, os, secrets, socket, struct, time
from datetime import datetime, timezone
from pathlib import Path

import engineb_live_noise_probe as base
from engineb_live_qtype_probe import (
    build_dns_query, encode_qname, safe_name, split_domain, wire_name,
)
from engineb_carrier_vector_test import decode_response, unpack_dns

POLL_QTYPES = list(base.QTYPE_LIST)
if len(POLL_QTYPES) != 14 or len({code for _, code in POLL_QTYPES}) != 14:
    raise RuntimeError("Engine B QTYPE registry must contain 14 unique carriers")


def run_session(resolver: str, zone_labels: list[str], domain: str,
                server_pub: bytes, device_tag: bytes, qname_type: str,
                qtype: int, attempts: int, timeout: float, delay: float,
                capture_dir: Path) -> dict:
    # One Engine B tunnel session: stable tagged ClientID and Noise first flight.
    client_id = base.new_sc_client_id(device_tag)
    noise = base.NoiseNKInitiator(server_pub)
    stream_frame = struct.pack("!H", len(noise.message1)) + noise.message1
    next_counter = 1
    peer_data_ack = 0
    outbound_pending = True
    rx_next_seq = 0
    rx_buffer = bytearray()
    rx_out_of_order: dict[int, bytes] = {}
    attempts_log = []
    authenticated = False

    for attempt in range(1, attempts + 1):
        dns_id = secrets.randbelow(65536)
        seed = dns_id & 0xff
        if outbound_pending:
            xq_packet = b"\x11" + struct.pack(
                "!HHH", next_counter, peer_data_ack, 0
            ) + stream_frame
        else:
            xq_packet = b"\x10" + struct.pack("!HH", next_counter, peer_data_ack)

        qname, _ = encode_qname(client_id, seed, xq_packet, zone_labels)
        query = build_dns_query(qname, qtype, dns_id)
        item = {
            "attempt": attempt,
            "dns_id": dns_id,
            "xq_counter": next_counter,
            "outbound_data_retransmitted": outbound_pending,
            "outbound_ack": peer_data_ack,
            "qname_wire_len": len(wire_name(qname.rstrip(".").split("."))),
            "request_xq_len": len(xq_packet),
        }
        next_counter = (next_counter + 1) & 0xffff
        if next_counter == 0:
            next_counter = 1

        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(timeout)
        started = time.monotonic()
        try:
            sock.connect((resolver, 53))
            sock.send(query)
            wire = sock.recv(65535)
            item["elapsed_ms"] = round((time.monotonic() - started) * 1000)
            (capture_dir / f"{safe_name(resolver)}-{qtype_type_name(qtype)}-attempt-{attempt}.dns").write_bytes(wire)
            flags, qd, ns, questions, answers, _ = unpack_dns(wire)
            item.update({
                "dns_rcode": flags & 0x0f,
                "answer_count": len(answers),
                "response_len": len(wire),
            })
            if not flags & 0x8000:
                item["status"] = "DNS_NOT_RESPONSE"
            elif struct.unpack_from("!H", wire, 0)[0] != dns_id:
                item["status"] = "DNS_ID_MISMATCH"
            elif flags & 0x0f:
                item["status"] = f"DNS_RCODE_{flags & 0x0f}"
            elif not answers:
                item["status"] = "DNS_NO_ANSWER"
            elif base.sentinel(qtype, answers):
                item["status"] = "SERVER_SENTINEL_DNSTT_INVALID"
            else:
                try:
                    payload = decode_response(wire, domain, qtype)
                    item["carrier_payload_len"] = len(payload)
                    if not payload:
                        item["status"] = "EMPTY_XQ_PAYLOAD"
                    else:
                        response = base.extract_xq(payload)
                        item["xq_response"] = {k: v for k, v in response.items() if k != "data"}
                        if response.get("status") == "XQ_DATA":
                            peer_ack = response.get("ack", 0)
                            item["peer_ack"] = peer_ack
                            if peer_ack >= 1:
                                outbound_pending = False
                            seq = response.get("data_sequence")
                            data = response.get("data", b"")
                            if seq is not None:
                                if seq == rx_next_seq:
                                    rx_buffer.extend(data)
                                    rx_next_seq += 1
                                    while rx_next_seq in rx_out_of_order:
                                        rx_buffer.extend(rx_out_of_order.pop(rx_next_seq))
                                        rx_next_seq += 1
                                elif seq > rx_next_seq:
                                    rx_out_of_order.setdefault(seq, data)
                            peer_data_ack = rx_next_seq
                            if len(rx_buffer) >= 2:
                                declared = int.from_bytes(rx_buffer[:2], "big")
                                item["noise_message2_declared_len"] = declared
                                if declared == 48 and len(rx_buffer) >= 50:
                                    try:
                                        noise.verify_message2(bytes(rx_buffer[2:50]))
                                        authenticated = True
                                        item["status"] = "NOISE_NK_AUTHENTICATED"
                                    except Exception as exc:
                                        item["status"] = "NOISE_NK_AUTH_FAILED"
                                        item["noise_error"] = str(exc)[:200]
                                else:
                                    item["status"] = "XQ_DATA_INCOMPLETE_NOISE_RESPONSE"
                            else:
                                item["status"] = "XQ_DATA_INCOMPLETE_NOISE_RESPONSE"
                        elif response.get("status") == "XQ_NO_DATA":
                            item["peer_ack"] = response.get("ack")
                            if response.get("ack", 0) >= 1:
                                outbound_pending = False
                            item["status"] = "XQ_ACK_ONLY"
                        else:
                            item["status"] = response.get("status", "XQ_RESPONSE_UNCLASSIFIED")
                except Exception as exc:
                    item["status"] = "CARRIER_DECODE_FAILED"
                    item["decode_error"] = str(exc)[:200]
        except socket.timeout:
            item["elapsed_ms"] = round((time.monotonic() - started) * 1000)
            item["status"] = "DNS_TIMEOUT"
        except OSError as exc:
            item["elapsed_ms"] = round((time.monotonic() - started) * 1000)
            item["status"] = "SOCKET_ERROR"
            item["socket_error"] = str(exc)[:200]
        finally:
            sock.close()

        attempts_log.append(item)
        print(
            f"[{resolver}] {qname_type} attempt={attempt} "
            f"status={item['status']} rtt={item.get('elapsed_ms', 0)}ms "
            f"pending={outbound_pending} peer_ack={item.get('peer_ack', '-')}",
            flush=True,
        )
        if authenticated:
            break
        if attempt < attempts:
            time.sleep(delay * min(2 ** (attempt - 1), 4))

    counts = {}
    for item in attempts_log:
        counts[item["status"]] = counts.get(item["status"], 0) + 1
    return {
        "resolver": resolver,
        "qtype": qname_type,
        "qtype_code": qtype,
        "attempt_count": len(attempts_log),
        "noise_nk_authenticated": authenticated,
        "summary": counts,
        "attempts": attempts_log,
    }


def qtype_type_name(qtype: int) -> str:
    return next((name for name, code in POLL_QTYPES if code == qtype), f"type-{qtype}")


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--domain", default="ns-sgt.vipreem.my.id")
    p.add_argument("--resolvers", default="1.1.1.1,8.8.8.8")
    p.add_argument("--attempts", type=int, default=6)
    p.add_argument("--timeout", type=float, default=2.5)
    p.add_argument("--delay", type=float, default=0.5)
    p.add_argument("--capture-dir", default="engineb-live-noise-poll-captures")
    p.add_argument("--report", default="engineb-live-noise-poll-report.json")
    a = p.parse_args()
    keyhex = os.environ.get("SERVER_PUBKEY", "").strip()
    try:
        server_pub = bytes.fromhex(keyhex)
        if len(keyhex) != 64 or len(server_pub) != 32:
            raise ValueError("SERVER_PUBKEY must be 64 hexadecimal characters")
        # Reject an unusable low-order point before any DNS traffic.
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
        X25519PrivateKey.generate().exchange(X25519PublicKey.from_public_bytes(server_pub))
        zone_labels = split_domain(a.domain)
        resolvers = [str(ipaddress.IPv4Address(x.strip())) for x in a.resolvers.split(",") if x.strip()]
        if not resolvers:
            raise ValueError("at least one resolver is required")
        if not 1 <= a.attempts <= 12 or not 0.5 <= a.timeout <= 10 or not 0 <= a.delay <= 2:
            raise ValueError("attempts must be 1..12, timeout 0.5..10s, delay 0..2s")
    except ValueError as exc:
        p.error(str(exc))

    base.self_test()
    device_tag = secrets.token_bytes(3)
    capture_dir = Path(a.capture_dir)
    capture_dir.mkdir(parents=True, exist_ok=True)
    results = []
    for resolver in resolvers:
        for name, code in POLL_QTYPES:
            results.append(run_session(
                resolver, zone_labels, a.domain, server_pub, device_tag,
                name, code, a.attempts, a.timeout, a.delay, capture_dir
            ))

    summary = {
        "session_count": len(results),
        "request_count": sum(x["attempt_count"] for x in results),
        "noise_nk_authenticated_sessions": sum(x["noise_nk_authenticated"] for x in results),
        "qtype_summary": {},
    }
    for name, _ in POLL_QTYPES:
        selected = [x for x in results if x["qtype"] == name]
        counts = {}
        for session in selected:
            for status, n in session["summary"].items():
                counts[status] = counts.get(status, 0) + n
        summary["qtype_summary"][name] = counts

    report = {
        "scope": "Repeated-poll XQ probe covering all 14 DNS QTYPE carriers exposed by Engine B. It retransmits unacknowledged DATA sequence 0 with increasing packet counters, then sends ACK-only polls if peer ACKs the Noise first flight. It is a targeted protocol probe, not a full multi-socket Engine B runtime clone.",
        "method": {
            "noise": "Noise_NK_25519_ChaChaPoly_BLAKE2s",
            "prologue": "dnstt 2020-04-13",
            "client_id": "one process-local 3-byte SC_DEVICE_TAG; one tagged 8-byte ClientID per resolver/QTYPE session",
            "qtypes": [{"name": n, "code": c} for n, c in POLL_QTYPES],
            "attempts_per_session_max": a.attempts,
            "retransmit": "same DATA sequence 0 and length-prefixed Noise NK message 1; increasing XQ counter; peer cumulative ACK is carried forward",
            "key_handling": "public key read from SERVER_PUBKEY; not written into report or captures",
        },
        "domain": a.domain,
        "resolvers": resolvers,
        "started_at": datetime.now(timezone.utc).isoformat(),
        "summary": summary,
        "sessions": results,
    }
    Path(a.report).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print("SUMMARY " + json.dumps(summary, sort_keys=True), flush=True)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print(f"FATAL: {exc}", flush=True)
        raise SystemExit(2)
