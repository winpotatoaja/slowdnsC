#!/usr/bin/env python3
"""Discriminate XQ delivery boundary vs Noise NK/IK parsing on hyper account."""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import secrets
import socket
import struct
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import dns.message
import dns.query
import dns.rcode
import dns.resolver
import dns.rdatatype

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

from engineb_direct_authority_split_noise_probe import decode_txt_payload, parse_dns, parse_xq
from engineb_live_noise_probe import NoiseNKInitiator, new_sc_client_id
from engineb_live_qtype_probe import build_dns_query, encode_qname, split_domain, wire_name


PROLOGUE = b"dnstt 2020-04-13"
NK_PROTOCOL = b"Noise_NK_25519_ChaChaPoly_BLAKE2s"
IK_PROTOCOL = b"Noise_IK_25519_ChaChaPoly_BLAKE2s"


def h(data: bytes) -> bytes:
    return hashlib.blake2s(data, digest_size=32).digest()


def hkdf2(chaining_key: bytes, ikm: bytes) -> tuple[bytes, bytes]:
    temp = hmac.new(chaining_key, ikm, hashlib.blake2s).digest()
    out1 = hmac.new(temp, b"\x01", hashlib.blake2s).digest()
    out2 = hmac.new(temp, out1 + b"\x02", hashlib.blake2s).digest()
    return out1, out2


def noise_nonce(n: int) -> bytes:
    return b"\x00" * 4 + struct.pack("<Q", n)


def raw_public(private_key: X25519PrivateKey) -> bytes:
    return private_key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )


def initialize_noise(protocol: bytes, responder_static: bytes) -> tuple[bytes, bytes]:
    name_hash = h(protocol) if len(protocol) > 32 else protocol.ljust(32, b"\x00")
    handshake_hash = h(h(name_hash + PROLOGUE) + responder_static)
    return name_hash, handshake_hash


class NoiseIKInitiator:
    """Small, independently self-tested Noise_IK first-flight and response verifier."""

    def __init__(self, responder_static: bytes):
        if len(responder_static) != 32:
            raise ValueError("responder static key must be 32 bytes")
        self.s = X25519PrivateKey.generate()
        self.e = X25519PrivateKey.generate()
        self.s_public = raw_public(self.s)
        self.e_public = raw_public(self.e)
        self.ck, self.hh = initialize_noise(IK_PROTOCOL, responder_static)

        # IK -> e
        self.hh = h(self.hh + self.e_public)

        # IK -> es
        es = self.e.exchange(X25519PublicKey.from_public_bytes(responder_static))
        self.ck, key = hkdf2(self.ck, es)

        # IK -> s (encrypted static public key)
        encrypted_static = ChaCha20Poly1305(key).encrypt(
            noise_nonce(0), self.s_public, self.hh
        )
        self.hh = h(self.hh + encrypted_static)

        # IK -> ss
        ss = self.s.exchange(X25519PublicKey.from_public_bytes(responder_static))
        self.ck, key = hkdf2(self.ck, ss)

        # IK -> empty payload
        encrypted_empty = ChaCha20Poly1305(key).encrypt(
            noise_nonce(0), b"", self.hh
        )
        self.hh = h(self.hh + encrypted_empty)
        self.message1 = self.e_public + encrypted_static + encrypted_empty

        if len(self.message1) != 96:
            raise AssertionError(f"Noise IK message 1 is {len(self.message1)} bytes, expected 96")

    def verify_message2(self, message: bytes) -> None:
        # IK <- e, ee, se, payload
        if len(message) != 48:
            raise ValueError(f"Noise IK message 2 length={len(message)}, expected 48")
        responder_ephemeral = message[:32]
        encrypted_empty = message[32:]
        self.hh = h(self.hh + responder_ephemeral)

        ee = self.e.exchange(X25519PublicKey.from_public_bytes(responder_ephemeral))
        self.ck, key = hkdf2(self.ck, ee)

        se = self.s.exchange(X25519PublicKey.from_public_bytes(responder_ephemeral))
        self.ck, key = hkdf2(self.ck, se)

        plaintext = ChaCha20Poly1305(key).decrypt(
            noise_nonce(0), encrypted_empty, self.hh
        )
        if plaintext:
            raise ValueError("unexpected non-empty Noise IK response payload")


class _SelfTestIKResponder:
    """Independent local responder used only to validate the IK encoder/verifier."""

    def __init__(self):
        self.s = X25519PrivateKey.generate()
        self.s_public = raw_public(self.s)

    def respond(self, message1: bytes) -> bytes:
        if len(message1) != 96:
            raise ValueError("self-test IK message 1 must be 96 bytes")
        initiator_ephemeral = message1[:32]
        encrypted_static = message1[32:80]
        encrypted_empty = message1[80:96]

        ck, hh = initialize_noise(IK_PROTOCOL, self.s_public)
        hh = h(hh + initiator_ephemeral)

        es = self.s.exchange(X25519PublicKey.from_public_bytes(initiator_ephemeral))
        ck, key = hkdf2(ck, es)
        initiator_static = ChaCha20Poly1305(key).decrypt(
            noise_nonce(0), encrypted_static, hh
        )
        if len(initiator_static) != 32:
            raise ValueError("self-test decrypted initiator static key has wrong length")
        hh = h(hh + encrypted_static)

        ss = self.s.exchange(X25519PublicKey.from_public_bytes(initiator_static))
        ck, key = hkdf2(ck, ss)
        plaintext = ChaCha20Poly1305(key).decrypt(
            noise_nonce(0), encrypted_empty, hh
        )
        if plaintext:
            raise ValueError("self-test IK first-flight payload should be empty")
        hh = h(hh + encrypted_empty)

        responder_ephemeral_private = X25519PrivateKey.generate()
        responder_ephemeral = raw_public(responder_ephemeral_private)
        hh = h(hh + responder_ephemeral)

        ee = responder_ephemeral_private.exchange(
            X25519PublicKey.from_public_bytes(initiator_ephemeral)
        )
        ck, key = hkdf2(ck, ee)

        se = responder_ephemeral_private.exchange(
            X25519PublicKey.from_public_bytes(initiator_static)
        )
        ck, key = hkdf2(ck, se)

        response_payload = ChaCha20Poly1305(key).encrypt(
            noise_nonce(0), b"", hh
        )
        return responder_ephemeral + response_payload


def self_test_ik() -> None:
    responder = _SelfTestIKResponder()
    initiator = NoiseIKInitiator(responder.s_public)
    response = responder.respond(initiator.message1)
    initiator.verify_message2(response)


def resolve_addresses(resolver: dns.resolver.Resolver, name: str) -> list[str]:
    values: list[str] = []
    for rrtype in ("A", "AAAA"):
        try:
            answer = resolver.resolve(name, rrtype)
            for item in answer:
                ip = str(item)
                if ip not in values:
                    values.append(ip)
        except Exception:
            continue
    return values


def discover_delegation(domain: str, expected_ns: str, timeout: float) -> dict:
    labels = domain.rstrip(".").split(".")
    if len(labels) < 3:
        raise ValueError("domain must include a child zone beneath a parent")
    parent_zone = ".".join(labels[1:])
    resolver = dns.resolver.Resolver(configure=True)
    resolver.nameservers = ["1.1.1.1", "8.8.8.8"]
    resolver.timeout = timeout
    resolver.lifetime = timeout * 2
    parent_answers = resolver.resolve(parent_zone, dns.rdatatype.NS)
    parent_nameservers = [str(x.target).rstrip(".") for x in parent_answers]

    query = dns.message.make_query(domain, dns.rdatatype.NS, use_edns=False)
    query.flags &= ~dns.flags.RD
    checked = []
    delegated: set[str] = set()
    glue: set[str] = set()

    for parent_name in parent_nameservers:
        for parent_ip in resolve_addresses(resolver, parent_name):
            try:
                answer = dns.query.udp(query, parent_ip, timeout=timeout)
                ns_names = []
                glue_ips = []
                for rrset in answer.authority:
                    if rrset.rdtype == dns.rdatatype.NS and rrset.name.to_text().rstrip(".").lower() == domain.rstrip(".").lower():
                        ns_names.extend(str(x.target).rstrip(".").lower() for x in rrset)
                for rrset in answer.additional:
                    if rrset.name.to_text().rstrip(".").lower() in ns_names:
                        if rrset.rdtype in (dns.rdatatype.A, dns.rdatatype.AAAA):
                            glue_ips.extend(str(x) for x in rrset)
                checked.append({
                    "parent_ns": parent_name,
                    "parent_ip": parent_ip,
                    "rcode": dns.rcode.to_text(answer.rcode()),
                    "flags": f"0x{answer.flags:04x}",
                    "authority_ns": sorted(set(ns_names)),
                    "glue_ips": sorted(set(glue_ips)),
                })
                if answer.rcode() == dns.rcode.NOERROR:
                    delegated.update(ns_names)
                    glue.update(glue_ips)
            except Exception as exc:
                checked.append({
                    "parent_ns": parent_name,
                    "parent_ip": parent_ip,
                    "error": f"{type(exc).__name__}: {exc}"[:180],
                })

    expected = expected_ns.rstrip(".").lower()
    verified = expected in delegated
    if verified and not glue:
        glue.update(resolve_addresses(resolver, expected))
    return {
        "domain": domain,
        "parent_zone": parent_zone,
        "parent_nameservers": parent_nameservers,
        "expected_ns": expected,
        "delegated_nameservers": sorted(delegated),
        "target_ips": sorted(glue),
        "verified": bool(verified and glue),
        "referral_checks": checked,
    }


def build_xq_query(domain: str, client_id: bytes, dns_id: int, counter: int,
                   ack: int, sequence: int | None, data: bytes, step: str) -> tuple[bytes, dict]:
    if sequence is None:
        packet = b"\x10" + struct.pack("!HH", counter, ack)
    else:
        packet = b"\x11" + struct.pack("!HHH", counter, ack, sequence) + data
    labels = split_domain(domain)
    qname, _ = encode_qname(client_id, dns_id & 0xff, packet, labels)
    query = build_dns_query(qname, 16, dns_id)
    request = {
        "step": step,
        "dns_id": dns_id,
        "counter": counter,
        "ack": ack,
        "sequence": sequence,
        "data_len": len(data),
        "data_hex": data.hex(),
        "xq_packet_hex": packet.hex(),
        "qtype": "TXT",
        "qname": qname,
        "qname_has_literal_zero_label": qname.rstrip(".").split(".")[-len(labels)-1] == "0",
        "qname_wire_len": len(wire_name(qname.rstrip(".").split("."))),
        "query_wire_len": len(query),
        "client_id_hex": client_id.hex(),
    }
    return query, request


def receive_xq(sock: socket.socket, dns_id: int, timeout: float,
               request: dict, capture: Path) -> dict:
    deadline = time.monotonic() + timeout
    unmatched = []
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return {
                "step": request["step"],
                "request": request,
                "status": "DNS_TIMEOUT",
                "unmatched_packets": unmatched,
            }
        sock.settimeout(remaining)
        try:
            wire = sock.recv(65535)
        except socket.timeout:
            return {
                "step": request["step"],
                "request": request,
                "status": "DNS_TIMEOUT",
                "unmatched_packets": unmatched,
            }
        if len(wire) < 2:
            unmatched.append({"status": "SHORT_PACKET", "hex": wire.hex()})
            continue
        got_id = struct.unpack_from("!H", wire, 0)[0]
        if got_id != dns_id:
            unmatched.append({"status": "UNMATCHED_DNS_ID", "dns_id": got_id, "hex": wire.hex()})
            continue
        capture.write_bytes(wire)
        row = {
            "step": request["step"],
            "request": request,
            "response_len": len(wire),
            "response_hex": wire.hex(),
            "capture_file": str(capture),
        }
        try:
            parsed = parse_dns(wire)
            row["dns"] = {
                "flags": parsed["flags"],
                "rcode": dns.rcode.to_text(parsed["rcode"]),
                "aa": parsed["aa"],
                "tc": parsed["tc"],
                "answer_types": parsed["answer_types"],
            }
            if parsed["id"] != dns_id or not parsed["qr"]:
                row["status"] = "DNS_ID_OR_QR_MISMATCH"
                return row
            if parsed["rcode"] != 0:
                row["status"] = f"DNS_RCODE_{parsed['rcode']}"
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


def observe_server_data(row: dict, state: dict, noise) -> None:
    xq = row.get("xq", {})
    ack = xq.get("cumulative_ack")
    if row.get("status") != "XQ_REJECT" and isinstance(ack, int):
        state["peer_ack"] = max(state["peer_ack"], ack)

    data = row.get("_server_data")
    sequence = xq.get("data_sequence")
    if not isinstance(data, bytes) or not isinstance(sequence, int):
        return
    if sequence < state["server_rx_next"]:
        return
    state["server_pending"].setdefault(sequence, data)
    while state["server_rx_next"] in state["server_pending"]:
        state["server_stream"].extend(state["server_pending"].pop(state["server_rx_next"]))
        state["server_rx_next"] += 1

    stream = state["server_stream"]
    if len(stream) >= 2 and not state["noise_message2_verified"]:
        declared = int.from_bytes(stream[:2], "big")
        state["server_noise_message2_declared_len"] = declared
        if declared == 48 and len(stream) >= 50:
            try:
                noise.verify_message2(bytes(stream[2:50]))
                state["noise_message2_verified"] = True
            except Exception as exc:
                state["noise_message2_verify_error"] = str(exc)[:180]


def run_session(target: str, domain: str, label: str, noise,
                stream_length: int, chunks: list[tuple[int, bytes]],
                device_tag: bytes, timeout: float, capdir: Path) -> dict:
    client_id = new_sc_client_id(device_tag)
    first_dns_id = secrets.randbelow(60000)
    state = {
        "peer_ack": 0,
        "server_rx_next": 0,
        "server_pending": {},
        "server_stream": bytearray(),
        "noise_message2_verified": False,
    }
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.connect((target, 53))
    requests, responses = [], []
    terminal_reject = False

    def transact(counter: int, step: str, sequence: int | None,
                 data: bytes = b"", delay_before: float = 0.0) -> dict:
        nonlocal terminal_reject
        if delay_before:
            time.sleep(delay_before)
        dns_id = (first_dns_id + len(requests)) & 0xffff
        query, request = build_xq_query(
            domain, client_id, dns_id, counter, state["peer_ack"], sequence, data, step
        )
        requests.append(request)
        print("SENT " + json.dumps(request, sort_keys=True), flush=True)
        sock.send(query)
        row = receive_xq(
            sock, dns_id, timeout, request,
            capdir / f"{label}-{step}-{dns_id:04x}.dns"
        )
        observe_server_data(row, state, noise)
        if row.get("status") == "XQ_REJECT":
            terminal_reject = True
        public = {k: v for k, v in row.items() if not k.startswith("_")}
        responses.append(public)
        print("RECV " + json.dumps(public, sort_keys=True), flush=True)
        print("STATE " + json.dumps({
            "session": label,
            "after": step,
            "peer_cumulative_ack": state["peer_ack"],
            "server_rx_next": state["server_rx_next"],
            "server_noise_message2_declared_len": state.get("server_noise_message2_declared_len"),
            "noise_message2_verified": state["noise_message2_verified"],
            "terminal_reject": terminal_reject,
        }, sort_keys=True), flush=True)
        return row

    try:
        prefix = transact(1, f"{label}-length-prefix", 0, struct.pack("!H", stream_length))
        if terminal_reject:
            outcome = "REJECT_ON_LENGTH_PREFIX"
        elif state["peer_ack"] < 1:
            poll = transact(2, f"{label}-prefix-control-poll", None, delay_before=0.5)
            if terminal_reject:
                outcome = "REJECT_ON_PREFIX_POLL"
            elif state["peer_ack"] < 1:
                outcome = "PREFIX_NOT_ACKNOWLEDGED"
            else:
                outcome = "PREFIX_ACKED_AFTER_POLL"
        else:
            outcome = "PREFIX_ACKED"

        next_counter = 2
        next_sequence = 1
        if not terminal_reject and state["peer_ack"] >= 1:
            for chunk_index, chunk in enumerate(chunks):
                label_step = f"{label}-chunk-{chunk_index+1}"
                response = transact(next_counter, label_step, next_sequence, chunk)
                next_counter += 1
                next_sequence += 1

                # If a chunk response is lost, poll the same ClientID before deciding
                # whether the receiver cumulatively accepted the chunk.
                must_poll_between_nk_47_and_final_byte = (
                    label == "nk-boundary-47-plus-1" and chunk_index == 0
                )
                if not terminal_reject and (
                    state["peer_ack"] < next_sequence or must_poll_between_nk_47_and_final_byte
                ):
                    poll = transact(next_counter, f"{label}-poll-after-chunk-{chunk_index+1}", None, delay_before=0.5)
                    next_counter += 1

                if terminal_reject:
                    outcome = "XQ_REJECT_AFTER_" + label_step
                    break
                if state["peer_ack"] < next_sequence:
                    outcome = "CHUNK_NOT_CUMULATIVELY_ACKNOWLEDGED"
                    break
                if state["noise_message2_verified"]:
                    outcome = "NOISE_MESSAGE2_AUTHENTICATED"
                    break
                outcome = "ALL_CHUNKS_ACKNOWLEDGED"

        if not terminal_reject and not state["noise_message2_verified"]:
            # Final same-session poll reveals an asynchronously installed reject tombstone.
            final = transact(next_counter, f"{label}-final-control-poll", None, delay_before=0.5)
            if terminal_reject:
                outcome = "XQ_REJECT_CONFIRMED_BY_POLL"
            elif state["noise_message2_verified"]:
                outcome = "NOISE_MESSAGE2_AUTHENTICATED"
            elif final.get("status") == "DNS_TIMEOUT":
                outcome = "NO_REPLY_TO_FINAL_POLL"
            else:
                outcome = "SESSION_RESPONDS_WITHOUT_NOISE_MESSAGE2"

        return {
            "session_label": label,
            "client_id_hex": client_id.hex(),
            "device_tag_hex": device_tag.hex(),
            "noise_pattern": "NK" if isinstance(noise, NoiseNKInitiator) else "IK",
            "stream_length": stream_length,
            "chunk_lengths": [len(x[1]) for x in chunks],
            "noise_message1_len": len(noise.message1),
            "noise_message1_sha256": hashlib.sha256(noise.message1).hexdigest(),
            "initiator_static_public_sha256": (
                hashlib.sha256(noise.s_public).hexdigest()
                if isinstance(noise, NoiseIKInitiator) else None
            ),
            "requests": requests,
            "responses": responses,
            "peer_cumulative_ack": state["peer_ack"],
            "server_data_rx_next": state["server_rx_next"],
            "server_noise_message2_declared_len": state.get("server_noise_message2_declared_len"),
            "noise_message2_verified": state["noise_message2_verified"],
            "noise_message2_verify_error": state.get("noise_message2_verify_error"),
            "terminal_reject": terminal_reject,
            "outcome": outcome,
        }
    finally:
        sock.close()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--domain", default="ns-hyper.sunekvpn.cc.cd")
    parser.add_argument("--expected-ns", default="hyper.sunekvpn.cc.cd")
    parser.add_argument("--timeout", type=float, default=3.0)
    parser.add_argument("--report", default="engineb-hyper-boundary-ik-report.json")
    parser.add_argument("--capture-dir", default="engineb-hyper-boundary-ik-captures")
    args = parser.parse_args()
    if not 0.5 <= args.timeout <= 8:
        parser.error("--timeout must be between 0.5 and 8 seconds")

    raw_key = os.environ.get("SERVER_PUBKEY", "").strip()
    try:
        server_pub = bytes.fromhex(raw_key)
    except ValueError:
        parser.error("SERVER_PUBKEY must be hexadecimal")
    if len(server_pub) != 32:
        parser.error("SERVER_PUBKEY must decode to exactly 32 bytes")

    # Validate the IK encoder and response verifier locally before any live traffic.
    self_test_ik()
    print("LOCAL_NOISE_IK_SELF_TEST PASS (96-byte message1; 48-byte response)", flush=True)

    capdir = Path(args.capture_dir)
    capdir.mkdir(parents=True, exist_ok=True)
    started_at = datetime.now(timezone.utc).isoformat()
    delegation = discover_delegation(args.domain, args.expected_ns, args.timeout)
    print("VERIFIED_DELEGATION " + json.dumps(delegation, sort_keys=True), flush=True)
    if not delegation["verified"]:
        raise RuntimeError("expected NS delegation or glue IP was not confirmed; refusing XQ traffic")

    target = next((ip for ip in delegation["target_ips"] if ":" not in ip), None)
    if not target:
        raise RuntimeError("no IPv4 glue address found; this diagnostic currently sends IPv4 UDP only")

    device_tag = secrets.token_bytes(3)
    nk = NoiseNKInitiator(server_pub)
    nk_chunks = [
        (1, nk.message1[:47]),
        (2, nk.message1[47:]),
    ]
    nk_result = run_session(
        target, args.domain, "nk-boundary-47-plus-1", nk, 48,
        nk_chunks, device_tag, args.timeout, capdir
    )

    # Separate XQ ClientID/session; fresh Noise IK ephemeral and static keypair.
    ik = NoiseIKInitiator(server_pub)
    ik_chunks = [
        (1, ik.message1[:48]),
        (2, ik.message1[48:]),
    ]
    ik_result = run_session(
        target, args.domain, "ik-96-as-48-plus-48", ik, 96,
        ik_chunks, device_tag, args.timeout, capdir
    )

    report = {
        "scope": "Two-session host-side XQ/Noise discriminator. NK first flight split 47+1; IK first flight split 48+48. No SSH credentials, no C runtime, no package, no release build, no DNSTT/KCP modification.",
        "started_at": started_at,
        "domain": args.domain,
        "delegation": delegation,
        "target": target + ":53",
        "server_pubkey_sha256": hashlib.sha256(server_pub).hexdigest(),
        "device_tag_hex": device_tag.hex(),
        "local_ik_self_test": "PASS",
        "nk_boundary_session": nk_result,
        "ik_session": ik_result,
        "limitations": [
            "An XQ ACK for the 47-byte NK prefix proves XQ delivery of that chunk; the Noise parser remains blocked waiting for the 48th message byte.",
            "A REJECT exactly after the final NK byte strongly locates the transition at complete-message processing, but does not by itself distinguish wrong responder static key, wrong prologue, or wrong Noise pattern.",
            "The IK session uses a fresh random initiator static keypair. It verifies Noise IK cryptographic construction locally, but a server-side client-static allowlist or account/device binding could reject it even when IK is the expected pattern.",
            "A verified 48-byte Noise response authenticates the responder static key and confirms successful completion of the selected handshake pattern.",
            "The two sessions use separate ClientIDs and one persistent UDP socket per session; no credentials are submitted."
        ],
    }
    Path(args.report).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print("SUMMARY " + json.dumps({
        "delegation_verified": delegation["verified"],
        "target": target,
        "nk_outcome": nk_result["outcome"],
        "nk_response_statuses": [x.get("status") for x in nk_result["responses"]],
        "nk_ack": nk_result["peer_cumulative_ack"],
        "ik_outcome": ik_result["outcome"],
        "ik_response_statuses": [x.get("status") for x in ik_result["responses"]],
        "ik_ack": ik_result["peer_cumulative_ack"],
        "ik_noise_message2_verified": ik_result["noise_message2_verified"],
    }, sort_keys=True), flush=True)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print("FATAL: " + str(exc), file=sys.stderr, flush=True)
        raise SystemExit(2)
