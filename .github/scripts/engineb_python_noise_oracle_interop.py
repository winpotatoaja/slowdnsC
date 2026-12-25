#!/usr/bin/env python3
"""Exercise the Python Engine B NK/IK first flights against flynn/noise v1.0.0."""
from __future__ import annotations

import argparse
import socket
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / ".github" / "scripts"))

from engineb_live_noise_probe import NoiseNKInitiator
from engineb_hyper_boundary_ik_probe import NoiseIKInitiator, self_test_ik


def read_exact(sock: socket.socket, size: int) -> bytes:
    chunks = bytearray()
    while len(chunks) < size:
        part = sock.recv(size - len(chunks))
        if not part:
            raise ConnectionError(
                f"reference server closed after {len(chunks)} of {size} bytes"
            )
        chunks.extend(part)
    return bytes(chunks)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--pattern", choices=("NK", "IK"), required=True)
    parser.add_argument("--server-pubkey", required=True)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, required=True)
    args = parser.parse_args()

    try:
        server_pub = bytes.fromhex(args.server_pubkey)
    except ValueError as exc:
        parser.error(f"server public key is not hexadecimal: {exc}")
    if len(server_pub) != 32:
        parser.error("server public key must decode to exactly 32 bytes")

    if args.pattern == "NK":
        noise = NoiseNKInitiator(server_pub)
        expected_message1 = 48
    else:
        self_test_ik()
        noise = NoiseIKInitiator(server_pub)
        expected_message1 = 96

    if len(noise.message1) != expected_message1:
        raise AssertionError(
            f"{args.pattern} message 1 length={len(noise.message1)}, "
            f"expected {expected_message1}"
        )

    with socket.create_connection((args.host, args.port), timeout=8.0) as sock:
        sock.settimeout(8.0)

        # Preserve the same two stream writes used by the native adapter:
        # first the uint16 length prefix, then the Noise message body.
        sock.sendall(struct.pack("!H", len(noise.message1)))
        sock.sendall(noise.message1)

        header = read_exact(sock, 2)
        message2_len = struct.unpack("!H", header)[0]
        if message2_len != 48:
            raise AssertionError(
                f"{args.pattern} response length prefix={message2_len}, expected 48"
            )
        message2 = read_exact(sock, message2_len)
        noise.verify_message2(message2)

    print(
        f"PYTHON_NOISE_{args.pattern}_FLYNN_V1_INTEROP_PASS "
        f"message1={len(noise.message1)} message2={len(message2)}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
