#!/usr/bin/env python3
"""Print targeted metadata from Android DEX files; does not decompile code."""

import argparse
import os
import struct
import sys

ENGINE_TARGETS = {
    "a": (
        "dev/epro/slowdns/Slowdns",
        "dev/epro/httpcustom/protocol/shared/slowdns/SlowDns",
    ),
    "b": (
        "com/oneftunnel/app/data/model/SlowDnsRecordType",
        "com/oneftunnel/app/data/model/SlowDnsConfig",
        "com/oneftunnel/app",
    ),
}
WORDS = {
    "AUTO", "TXT", "NULL", "ST", "FT", "RX", "VX", "TU", "HC", "BX",
    "LC", "BO", "KO", "TA", "RU", "CNAME", "SRV", "DNSKEY", "HTTPS",
    "SVCB", "SHORT_TXT", "DNSTT", "record-type", "recordType", "A", "AAAA", "CERT", "MX", "NS", "SSHFP", "TLSA", "OPENPGPKEY",
}
KEYWORDS = ("record-type", "recordType", "qname", "edns", "calibr", "slowdns", "slowDns")


def uleb(data, pos):
    value = 0
    shift = 0
    while True:
        if pos >= len(data):
            raise ValueError("truncated ULEB128 value")
        byte = data[pos]
        pos += 1
        value |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return value, pos
        shift += 7
        if shift > 35:
            raise ValueError("invalid ULEB128 value")


def parse_dex(path, targets):
    with open(path, "rb") as dex_file:
        data = dex_file.read()
    if not data.startswith(b"dex\n"):
        raise ValueError(f"not a DEX file: {path}")

    string_size, string_off = struct.unpack_from("<II", data, 0x38)
    type_size, type_off = struct.unpack_from("<II", data, 0x40)
    proto_size, proto_off = struct.unpack_from("<II", data, 0x48)
    field_size, field_off = struct.unpack_from("<II", data, 0x50)
    method_size, method_off = struct.unpack_from("<II", data, 0x58)

    strings = []
    for index in range(string_size):
        offset = struct.unpack_from("<I", data, string_off + 4 * index)[0]
        _, pos = uleb(data, offset)
        end = data.index(b"\0", pos)
        strings.append(data[pos:end].decode("utf-8", "replace"))

    types = [strings[struct.unpack_from("<I", data, type_off + 4 * i)[0]] for i in range(type_size)]
    protos = []
    for index in range(proto_size):
        shorty, return_type, parameters = struct.unpack_from("<III", data, proto_off + 12 * index)
        params = []
        if parameters:
            count = struct.unpack_from("<I", data, parameters)[0]
            params = [types[struct.unpack_from("<H", data, parameters + 4 + 2 * j)[0]] for j in range(count)]
        protos.append((types[return_type], params, strings[shorty]))

    methods = []
    for index in range(method_size):
        class_index, proto_index, name_index = struct.unpack_from("<HHI", data, method_off + 8 * index)
        methods.append((types[class_index], strings[name_index], protos[proto_index]))

    fields = []
    field_off = struct.unpack_from("<I", data, 0x54)[0]
    for index in range(field_size):
        class_index, type_index, name_index = struct.unpack_from("<HHI", data, field_off + 8 * index)
        fields.append((types[class_index], types[type_index], strings[name_index]))

    print(f"\nFILE {os.path.basename(path)} strings {string_size} types {type_size} methods {method_size} fields {field_size}")
    matches = [(i, value) for i, value in enumerate(strings)
               if value in WORDS or any(key.lower() in value.lower() for key in KEYWORDS)]
    for index, value in matches[:500]:
        print(f"STR {index} {value!r}")

    for target in targets:
        print(f"\n-- CLASS {target}")
        for class_name, method_name, (return_type, params, _shorty) in methods:
            if target.lower() in class_name.lower():
                print(f"METHOD {class_name} {method_name} ( {','.join(params)} )-> {return_type}")
        for class_name, field_type, field_name in fields:
            if target.lower() in class_name.lower():
                print(f"FIELD {class_name} {field_name} {field_type}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine", choices=sorted(ENGINE_TARGETS), required=True,
                        help="neutral APK research label: a or b")
    parser.add_argument("dex_files", nargs="+", help="one or more extracted DEX files")
    args = parser.parse_args()
    for path in args.dex_files:
        try:
            parse_dex(path, ENGINE_TARGETS[args.engine])
        except (OSError, ValueError, struct.error) as exc:
            print(f"ERROR: {path}: {exc}", file=sys.stderr)
            return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
