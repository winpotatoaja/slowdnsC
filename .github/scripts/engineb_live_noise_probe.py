#!/usr/bin/env python3
"""Live Engine B XQ probe carrying Noise_NK message 1; no app/smux traffic."""
from __future__ import annotations
import argparse, hashlib, hmac, ipaddress, json, os, secrets, socket, struct, sys, time
from datetime import datetime, timezone
from pathlib import Path
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from engineb_live_qtype_probe import QTYPE_LIST, build_dns_query, encode_qname, safe_name, split_domain, wire_name
from engineb_carrier_vector_test import decode_response, unpack_dns, read_name

PROTOCOL = b"Noise_NK_25519_ChaChaPoly_BLAKE2s"
PROLOGUE = b"dnstt 2020-04-13"


def h(data: bytes) -> bytes:
    return hashlib.blake2s(data, digest_size=32).digest()


def hkdf2(ck: bytes, ikm: bytes) -> tuple[bytes, bytes]:
    temp = hmac.new(ck, ikm, hashlib.blake2s).digest()
    a = hmac.new(temp, b"\x01", hashlib.blake2s).digest()
    b = hmac.new(temp, a + b"\x02", hashlib.blake2s).digest()
    return a, b


def nonce(n: int) -> bytes:
    return b"\0" * 4 + struct.pack("<Q", n)


def pub(priv: X25519PrivateKey) -> bytes:
    return priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def init_state(rs: bytes) -> tuple[bytes, bytes]:
    h0 = h(PROTOCOL) if len(PROTOCOL) > 32 else PROTOCOL.ljust(32, b"\0")
    return h0, h(h(h0 + PROLOGUE) + rs)


class NoiseNKInitiator:
    def __init__(self, server_pub: bytes):
        if len(server_pub) != 32:
            raise ValueError("server public key must be 32 bytes")
        self.e = X25519PrivateKey.generate()
        self.ck, self.hh = init_state(server_pub)
        ephemeral = pub(self.e)
        self.hh = h(self.hh + ephemeral)  # e
        es = self.e.exchange(X25519PublicKey.from_public_bytes(server_pub))
        self.ck, key = hkdf2(self.ck, es)  # es
        tag = ChaCha20Poly1305(key).encrypt(nonce(0), b"", self.hh)
        self.hh = h(self.hh + tag)
        self.message1 = ephemeral + tag  # 32-byte e + empty-payload tag

    def verify_message2(self, msg: bytes) -> None:
        # NK response is e, ee, then encrypted empty payload (16-byte tag).
        if len(msg) != 48:
            raise ValueError(f"Noise NK message 2 length={len(msg)}, expected 48")
        re, tag = msg[:32], msg[32:]
        self.hh = h(self.hh + re)
        ee = self.e.exchange(X25519PublicKey.from_public_bytes(re))
        _ck, key = hkdf2(self.ck, ee)
        payload = ChaCha20Poly1305(key).decrypt(nonce(0), tag, self.hh)
        if payload:
            raise ValueError("unexpected non-empty Noise NK handshake payload")


class _SelfTestResponder:
    def __init__(self):
        self.s = X25519PrivateKey.generate()
        self.rs = pub(self.s)

    def respond(self, msg1: bytes) -> bytes:
        if len(msg1) != 48:
            raise ValueError("bad Noise NK message 1 in self-test")
        re = msg1[:32]
        ck, hh = init_state(self.rs)
        hh = h(hh + re)
        es = self.s.exchange(X25519PublicKey.from_public_bytes(re))
        ck, key = hkdf2(ck, es)
        plaintext = ChaCha20Poly1305(key).decrypt(nonce(0), msg1[32:], hh)
        if plaintext:
            raise ValueError("unexpected self-test payload")
        hh = h(hh + msg1[32:])
        e = X25519PrivateKey.generate()
        e_pub = pub(e)
        hh = h(hh + e_pub)
        ee = e.exchange(X25519PublicKey.from_public_bytes(re))
        _ck, k2 = hkdf2(ck, ee)
        return e_pub + ChaCha20Poly1305(k2).encrypt(nonce(0), b"", hh)


def extract_xq(packet: bytes) -> dict:
    if not packet:
        return {"status": "EMPTY_XQ_PAYLOAD"}
    flags = packet[0]
    if flags & 0xe0 or flags & 0x04:
        return {"status": "XQ_INVALID_OR_REJECT", "flags": flags}
    p = 1
    counter = None
    if flags & 0x10:
        if p + 2 > len(packet):
            return {"status": "XQ_TRUNCATED_COUNTER"}
        counter = int.from_bytes(packet[p:p+2], "big")
        p += 2
    if p + 2 > len(packet):
        return {"status": "XQ_TRUNCATED_ACK"}
    ack = int.from_bytes(packet[p:p+2], "big")
    p += 2
    if flags & 0x02:
        if p + 3 > len(packet):
            return {"status": "XQ_TRUNCATED_SACK_HEADER"}
        n = packet[p]
        p += 3
        if p + n > len(packet):
            return {"status": "XQ_TRUNCATED_SACK_BITMAP"}
        p += n
    if not flags & 0x01:
        return {"status": "XQ_NO_DATA", "flags": flags, "counter": counter, "ack": ack}
    if p + 2 > len(packet):
        return {"status": "XQ_TRUNCATED_DATA_SEQUENCE"}
    seq = int.from_bytes(packet[p:p+2], "big")
    p += 2
    return {"status": "XQ_DATA", "flags": flags, "counter": counter, "ack": ack,
            "data_sequence": seq, "data": packet[p:]}


def sentinel(qtype: int, answers: list) -> bool:
    prefix = {2: 0, 5: 0, 15: 2, 33: 6}.get(qtype)
    if prefix is None:
        return False
    for rr in answers:
        if rr.rrtype == qtype and rr.rrclass == 1:
            try:
                labels, end = read_name(rr.rdata, prefix)
                if end == len(rr.rdata) and b".".join(labels).lower() == b"dnstt.invalid":
                    return True
            except Exception:
                continue
    return False


def stamp_sc_client_id(random_client_id: bytes, device_tag: bytes) -> bytes:
    """Apply Engine B's stampDeviceTag() mutation to an 8-byte ClientID."""
    if len(random_client_id) != 8:
        raise ValueError("Engine B base ClientID must be exactly 8 bytes")
    if len(device_tag) != 3:
        raise ValueError("Engine B SC_DEVICE_TAG must decode to exactly 3 bytes")
    client_id = bytearray(random_client_id)
    stamp = hashlib.sha256(b"sc-slowdns-device-v1" + device_tag).digest()
    client_id[:3] = device_tag
    client_id[3:5] = stamp[:2]
    return bytes(client_id)


def new_sc_client_id(device_tag: bytes) -> bytes:
    """Reproduce Engine B scNewClientID() using an 8-byte random seed."""
    return stamp_sc_client_id(secrets.token_bytes(8), device_tag)


def probe_one(resolver: str, port: int, zone_labels: list[str], domain: str,
              server_pub: bytes, device_tag: bytes, qtype_name: str, qtype: int,
              timeout: float, capture_dir: Path) -> dict:
    client_id = new_sc_client_id(device_tag)
    dns_id = secrets.randbelow(65536)
    seed = dns_id & 0xff
    noise = NoiseNKInitiator(server_pub)
    # Initial Endpoint.Build data packet: COUNTER|DATA, counter=1, ACK=0, seq=0.
    stream = struct.pack("!H", len(noise.message1)) + noise.message1
    xq = b"\x11" + struct.pack("!HHH", 1, 0, 0) + stream
    qname, _ = encode_qname(client_id, seed, xq, zone_labels)
    query = build_dns_query(qname, qtype, dns_id)
    row = {"resolver": f"{resolver}:{port}", "qtype": qtype_name, "qtype_code": qtype,
           "noise_message1_len": len(noise.message1), "xq_request_len": len(xq),
           "qname_wire_len": len(wire_name(qname.rstrip(".").split("."))),
           "dns_id": dns_id}
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    started = time.monotonic()
    try:
        sock.connect((resolver, port))
        sock.send(query)
        wire = sock.recv(65535)
        row["elapsed_ms"] = round((time.monotonic() - started) * 1000)
        (capture_dir / f"{safe_name(resolver)}-noise-qtype-{qtype}.dns").write_bytes(wire)
        flags, qd, ns, questions, answers, _ = unpack_dns(wire)
        row.update({"response_len": len(wire), "dns_flags": f"0x{flags:04x}",
                    "rcode": flags & 0xf, "answer_count": len(answers)})
        if not flags & 0x8000:
            row["status"] = "DNS_NOT_RESPONSE"
            return row
        if struct.unpack_from("!H", wire, 0)[0] != dns_id:
            row["status"] = "DNS_ID_MISMATCH"
            return row
        if flags & 0xf:
            row["status"] = f"DNS_RCODE_{flags & 0xf}"
            return row
        if not answers:
            row["status"] = "DNS_NO_ANSWER"
            return row
        if sentinel(qtype, answers):
            row["status"] = "SERVER_SENTINEL_DNSTT_INVALID"
            return row
        try:
            decoded = decode_response(wire, domain, qtype)
        except Exception as exc:
            row["status"] = "CARRIER_DECODE_FAILED"
            row["decode_error"] = str(exc)[:200]
            return row
        row["carrier_payload_len"] = len(decoded)
        xresp = extract_xq(decoded)
        row["xq_response"] = {k: v for k, v in xresp.items() if k != "data"}
        if xresp["status"] != "XQ_DATA":
            row["status"] = xresp["status"]
            return row
        data = xresp["data"]
        row["xq_data_len"] = len(data)
        if len(data) < 2:
            row["status"] = "NO_NOISE_LENGTH_PREFIX"
            return row
        msg_len = int.from_bytes(data[:2], "big")
        row["noise_message2_declared_len"] = msg_len
        if msg_len != 48 or len(data) < msg_len + 2:
            row["status"] = "NO_COMPLETE_NOISE_NK_RESPONSE"
            row["noise_stream_available_len"] = len(data)
            return row
        try:
            noise.verify_message2(data[2:2+msg_len])
            row["status"] = "NOISE_NK_AUTHENTICATED"
            row["noise_extra_stream_bytes"] = len(data) - msg_len - 2
        except Exception as exc:
            row["status"] = "NOISE_NK_AUTH_FAILED"
            row["noise_error"] = str(exc)[:200]
    except socket.timeout:
        row["elapsed_ms"] = round((time.monotonic() - started) * 1000)
        row["status"] = "DNS_TIMEOUT"
    except OSError as exc:
        row["elapsed_ms"] = round((time.monotonic() - started) * 1000)
        row["status"] = "SOCKET_ERROR"
        row["socket_error"] = str(exc)[:200]
    except Exception as exc:
        row["status"] = "PROBE_ERROR"
        row["probe_error"] = str(exc)[:200]
    finally:
        sock.close()
    return row


def self_test() -> None:
    responder = _SelfTestResponder()
    initiator = NoiseNKInitiator(responder.rs)
    if len(initiator.message1) != 48:
        raise AssertionError("Noise NK first flight must be 48 bytes")
    initiator.verify_message2(responder.respond(initiator.message1))
    xq = b"\x11" + struct.pack("!HHH", 1, 0, 0) + struct.pack("!H", 48) + initiator.message1
    parsed = extract_xq(xq)
    if parsed["status"] != "XQ_DATA" or parsed["data_sequence"] != 0:
        raise AssertionError("first XQ data packet layout mismatch")
    if parsed["data"] != struct.pack("!H", 48) + initiator.message1:
        raise AssertionError("Noise stream length prefix mismatch")
    tag = bytes.fromhex("010203")
    base = bytes.fromhex("1122334455667788")
    expected = tag + hashlib.sha256(b"sc-slowdns-device-v1" + tag).digest()[:2] + base[5:]
    if stamp_sc_client_id(base, tag) != expected:
        raise AssertionError("Engine B SC_DEVICE_TAG ClientID stamp vector mismatch")
    try:
        stamp_sc_client_id(base, b"\x01\x02")
    except ValueError:
        pass
    else:
        raise AssertionError("Engine B SC_DEVICE_TAG must reject non-3-byte tags")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--domain", default="ns-sgt.vipreem.my.id")
    parser.add_argument("--resolvers", default="1.1.1.1,8.8.8.8")
    parser.add_argument("--port", type=int, default=53)
    parser.add_argument("--timeout", type=float, default=3.0)
    parser.add_argument("--delay", type=float, default=0.15)
    parser.add_argument("--capture-dir", default="engineb-live-noise-captures")
    parser.add_argument("--report", default="engineb-live-noise-report.json")
    args = parser.parse_args()
    keyhex = os.environ.get("SERVER_PUBKEY", "").strip()
    if len(keyhex) != 64:
        parser.error("SERVER_PUBKEY must contain exactly 64 hexadecimal characters")
    try:
        server_pub = bytes.fromhex(keyhex)
        if len(server_pub) != 32:
            raise ValueError("public key must be 32 bytes")
        X25519PrivateKey.generate().exchange(X25519PublicKey.from_public_bytes(server_pub))
        zone_labels = split_domain(args.domain)
        resolvers = [str(ipaddress.IPv4Address(x.strip())) for x in args.resolvers.split(",") if x.strip()]
        if not resolvers:
            raise ValueError("at least one resolver is required")
    except ValueError as exc:
        parser.error(str(exc))
    if not 1 <= args.port <= 65535:
        parser.error("port must be 1..65535")
    if not 0.5 <= args.timeout <= 10:
        parser.error("timeout must be 0.5..10 seconds")
    if not 0 <= args.delay <= 2:
        parser.error("delay must be 0..2 seconds")
    self_test()
    # Engine B creates one process-local 3-byte SC_DEVICE_TAG with SecureRandom.
    # The same tag is reused by each ClientID created in this simulated process.
    device_tag = secrets.token_bytes(3)
    capture_dir = Path(args.capture_dir)
    capture_dir.mkdir(parents=True, exist_ok=True)
    results = []
    for resolver in resolvers:
        for name, code in QTYPE_LIST:
            result = probe_one(resolver, args.port, zone_labels, args.domain,
                               server_pub, device_tag, name, code, args.timeout, capture_dir)
            results.append(result)
            print(f"[{resolver}] {name}({code}): {result['status']} "
                  f"{result.get('elapsed_ms', 0)}ms answers={result.get('answer_count', '-')}",
                  flush=True)
            if args.delay:
                time.sleep(args.delay)
    counts = {}
    for result in results:
        counts[result["status"]] = counts.get(result["status"], 0) + 1
    report = {
        "scope": "Live Engine B XQ probe carrying the first Noise NK flight; complete server replies are cryptographically verified against the supplied public key. No smux or application traffic.",
        "method": {
            "noise": "Noise_NK_25519_ChaChaPoly_BLAKE2s",
            "prologue": "dnstt 2020-04-13",
            "noise_message1": "32-byte ephemeral public key + 16-byte ChaChaPoly tag; 16-bit big-endian length framed",
            "xq_packet": "flags 0x11; counter 1; cumulative ACK 0; data sequence 0; length-prefixed Noise message 1",
            "envelope": "random 8-byte ClientID || low DNS-ID seed || SplitMix64-masked XQ packet",
            "qtypes": [{"name": name, "code": code} for name, code in QTYPE_LIST],
            "client_id_scope": "new ClientID for every resolver/QTYPE request; generated as 8 random bytes then stamped like Engine B scNewClientID",
            "device_tag": "one process-local random 3-byte tag, hex-compatible with SC_DEVICE_TAG; reused for this probe process; value omitted from report",
            "client_id_stamp": "ClientID[0:3] = device_tag; ClientID[3:5] = SHA256('sc-slowdns-device-v1' || device_tag)[0:2]; ClientID[5:8] remain random",
            "key_handling": "read from SERVER_PUBKEY environment; not written to logs, report, or DNS captures"
        },
        "domain": args.domain,
        "resolvers": resolvers,
        "timeout_seconds": args.timeout,
        "delay_seconds": args.delay,
        "started_at": datetime.now(timezone.utc).isoformat(),
        "query_count": len(results),
        "summary": counts,
        "results": results
    }
    Path(args.report).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    authenticated = sum(r["status"] == "NOISE_NK_AUTHENTICATED" for r in results)
    print(f"SUMMARY queries={len(results)} authenticated_noise_replies={authenticated} statuses={json.dumps(counts, sort_keys=True)}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print(f"FATAL: {exc}", file=sys.stderr)
        raise SystemExit(2)
