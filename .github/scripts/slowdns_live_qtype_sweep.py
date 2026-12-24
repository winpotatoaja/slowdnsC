#!/usr/bin/env python3
import base64, json, os, random, socket, struct, sys, time

resolver = os.environ.get("DNS_RESOLVER", "1.1.1.1")
port = int(os.environ.get("DNS_PORT", "53"))
zone = os.environ.get("DNS_DOMAIN", "ns-sgt.vipreem.my.id").strip(".")
timeout = float(os.environ.get("QUERY_TIMEOUT", "1.5"))
extra = [256,257,258,259,260,261,262,263,264,32768,32769]
qtypes = list(range(1,256)) + extra

def wire_name(name):
    out = bytearray()
    for label in name.split("."):
        raw = label.encode("ascii")
        if not raw or len(raw) > 63: raise ValueError("invalid DNS label")
        out.append(len(raw)); out.extend(raw)
    out.append(0)
    return bytes(out)

def make_query(qtype):
    # Valid DNSTT E8 empty-poll frame: 8-byte client ID, marker, 8-byte padding.
    frame = os.urandom(8) + b"\xe8" + os.urandom(8)
    label = base64.b32encode(frame).decode("ascii").rstrip("=").lower()
    qname = label + "." + zone
    ident = random.randrange(1,65536)
    header = struct.pack("!HHHHHH", ident, 0x0100, 1, 0, 0, 1)
    question = wire_name(qname) + struct.pack("!HH", qtype, 1)
    opt = b"\x00" + struct.pack("!HHIH", 41, 1232, 0, 0)
    return ident, header + question + opt, qname

def parse_response(data, ident, qtype):
    if len(data) < 12: return {"parse":"short","bytes":len(data)}
    rid, flags, qd, an, ns, ar = struct.unpack("!HHHHHH", data[:12])
    if rid != ident: return {"parse":"id_mismatch","response_id":rid}
    pos=12
    for _ in range(qd):
        steps=0
        while pos < len(data) and data[pos] != 0:
            n=data[pos]
            if n & 0xc0 == 0xc0:
                pos += 2; break
            if n > 63 or pos+1+n > len(data): return {"parse":"bad_qname"}
            pos += 1+n; steps += 1
            if steps > 128: return {"parse":"qname_loop"}
        else:
            pos += 1
        if pos+4 > len(data): return {"parse":"short_question"}
        pos += 4
    return {"rcode":flags & 15,"truncated":bool(flags & 0x0200),
            "answers":an,"authority":ns,"additional":ar,"bytes":len(data)}

results=[]
for index, qt in enumerate(qtypes,1):
    ident, packet, qname = make_query(qt)
    started=time.monotonic()
    item={"qtype":qt,"qname":qname}
    # A dedicated socket prevents delayed DNS replies from a previous QTYPE
    # being mistaken for the current transaction.
    sock=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.connect((resolver,port))
        sock.send(packet)
        data=sock.recv(65535)
        parsed=parse_response(data,ident,qt)
        item.update(parsed)
        item["status"]="RESPONSE" if parsed.get("parse") is None else "INVALID_RESPONSE"
    except socket.timeout:
        item["status"]="TIMEOUT"
    except OSError as e:
        item["status"]="SOCKET_ERROR"; item["error"]=str(e)
    finally:
        sock.close()
    item["elapsed_ms"]=round((time.monotonic()-started)*1000)
    results.append(item)
    print(f"[{index}/{len(qtypes)}] TYPE{qt}: {item['status']} {item.get('rcode','')} {item['elapsed_ms']}ms", flush=True)
summary={}
for item in results:
    key=item["status"] if item["status"]!="RESPONSE" else f"RCODE_{item.get('rcode','?')}"
    summary[key]=summary.get(key,0)+1
report={"scope":"Raw UDP DNS QTYPE sweep using valid DNSTT E8 empty-poll QNAMEs; each QTYPE uses an isolated socket and response transaction ID validation; no KCP/Noise handshake is attempted",
        "resolver":f"{resolver}:{port}","zone_suffix":zone,"timeout_seconds":timeout,
        "qtype_count":len(qtypes),"summary":summary,"results":results}
with open("live-qtype-sweep-report.json","w") as f: json.dump(report,f,indent=2)
print("SUMMARY",json.dumps(summary,sort_keys=True))
