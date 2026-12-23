#!/usr/bin/env python3
"""Live DNSTT RDATA inspection + KCP ACK probe for candidate DNS QTYPEs."""
import base64
import json
import os
import random
import socket
import struct
import time

RESOLVER=os.environ.get("DNS_RESOLVER","1.1.1.1")
PORT=int(os.environ.get("DNS_PORT","53"))
ZONE=os.environ.get("DNS_DOMAIN","ns-sgt.vipreem.my.id").strip(".").lower()
TIMEOUT=float(os.environ.get("QUERY_TIMEOUT","2.0"))
MAX_POLLS=int(os.environ.get("MAX_POLLS","2"))
REPEATS=int(os.environ.get("REPEATS","3"))
# Raw-sweep NOERROR candidates + CNAME (previously KCP-confirmed) + TLSA
# (a candidate that had timed out during the preceding raw sweep).
QTYPES=[1,2,5,10,15,16,28,33,37,44,52,61,64,65]
NAMES={1:"A",2:"NS",5:"CNAME",10:"NULL",15:"MX",16:"TXT",28:"AAAA",
       33:"SRV",37:"CERT",44:"SSHFP",52:"TLSA",61:"OPENPGPKEY",
       64:"SVCB",65:"HTTPS"}
LEGACY={2,5,10,15,16,33}
AUTOSC={1,28,37,44,52,61,64,65}

def wire_name(name):
    out=bytearray()
    for label in name.split("."):
        raw=label.encode("ascii")
        if not raw or len(raw)>63: raise ValueError("invalid DNS label")
        out.append(len(raw)); out.extend(raw)
    out.append(0)
    return bytes(out)

def decode_name(packet, offset):
    pos=offset
    resume=None
    labels=[]
    visited=set()
    for _ in range(128):
        if pos>=len(packet): raise ValueError("short DNS name")
        n=packet[pos]
        if n==0:
            end=pos+1 if resume is None else resume
            return labels,end
        if n & 0xc0 == 0xc0:
            if pos+1>=len(packet): raise ValueError("short compression pointer")
            ptr=((n&0x3f)<<8)|packet[pos+1]
            if ptr>=pos or ptr in visited: raise ValueError("bad compression pointer")
            visited.add(ptr)
            if resume is None: resume=pos+2
            pos=ptr
            continue
        if n&0xc0 or n>63 or pos+1+n>len(packet): raise ValueError("invalid DNS label")
        labels.append(packet[pos+1:pos+1+n].decode("ascii","replace"))
        pos+=1+n
    raise ValueError("DNS name loop")

def make_qname(qtype, client_id, kcp_packet=None):
    if kcp_packet is None:
        frame=client_id+b"\xe8"+os.urandom(8)
    else:
        frame=client_id+b"\xe3"+os.urandom(3)+bytes([len(kcp_packet)])+kcp_packet
    if qtype==10:
        alphabet=b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ-0123456789+"
        value=0; bits=0; out=bytearray()
        for ch in frame:
            value=(value<<8)|ch; bits+=8
            while bits>=6:
                bits-=6; out.append(alphabet[(value>>bits)&63])
        if bits: out.append(alphabet[(value<<(6-bits))&63])
        encoded=out.decode("ascii")
    else:
        encoded=base64.b32encode(frame).decode("ascii").rstrip("=").lower()
    chunks=[encoded[i:i+63] for i in range(0,len(encoded),63)]
    return ".".join(chunks+[ZONE])

def make_query(qtype, qname):
    ident=random.randrange(1,65536)
    header=struct.pack("!HHHHHH",ident,0x0100,1,0,0,1)
    question=wire_name(qname)+struct.pack("!HH",qtype,1)
    opt=b"\x00"+struct.pack("!HHIH",41,1232,0,0)
    return ident,header+question+opt

def parse_response(packet):
    if len(packet)<12: raise ValueError("short DNS response")
    ident,flags,qd,an,ns,ar=struct.unpack("!HHHHHH",packet[:12])
    if not flags&0x8000: raise ValueError("not a DNS response")
    pos=12; questions=[]
    for _ in range(qd):
        labels,pos=decode_name(packet,pos)
        if pos+4>len(packet): raise ValueError("short DNS question")
        qt,qc=struct.unpack("!HH",packet[pos:pos+4]); pos+=4
        questions.append((".".join(labels).lower(),qt,qc))
    answers=[]
    for section,count in (("answer",an),("authority",ns),("additional",ar)):
        for _ in range(count):
            owner,pos=decode_name(packet,pos)
            if pos+10>len(packet): raise ValueError("short DNS RR")
            typ,cls,ttl,rdlen=struct.unpack("!HHIH",packet[pos:pos+10]); pos+=10
            if pos+rdlen>len(packet): raise ValueError("short RDATA")
            rd=packet[pos:pos+rdlen]; rd_off=pos; pos+=rdlen
            if section=="answer":
                answers.append({"owner":".".join(owner).lower(),"type":typ,
                                "class":cls,"ttl":ttl,"rdata":rd,
                                "rdata_offset":rd_off})
    if pos!=len(packet): raise ValueError("trailing DNS response bytes")
    return {"id":ident,"flags":flags,"rcode":flags&15,"tc":bool(flags&0x0200),
            "questions":questions,"answers":answers,"wire_bytes":len(packet)}

def rr_payload(qtype, parsed, packet):
    records=[r for r in parsed["answers"] if r["type"]==qtype and r["class"]==1
             and (r["owner"]==ZONE or r["owner"].endswith("."+ZONE))]
    if not records: return None, "no_matching_answer"
    if qtype==16:
        out=bytearray()
        for rr in records:
            rd=rr["rdata"]; i=0
            while i<len(rd):
                n=rd[i]; i+=1
                if i+n>len(rd): raise ValueError("malformed TXT character-string")
                out.extend(rd[i:i+n]); i+=n
        return bytes(out), "TXT_character_strings"
    if qtype in (2,5,15,33):
        out=bytearray()
        skip={2:0,5:0,15:2,33:6}[qtype]
        for rr in records:
            if len(rr["rdata"])<=skip: raise ValueError("short name-carrier RDATA")
            labels,end=decode_name(packet,rr["rdata_offset"]+skip)
            if end>rr["rdata_offset"]+len(rr["rdata"]):
                raise ValueError("name extends beyond RDATA")
            lowered=[x.lower() for x in labels]
            suffix=ZONE.split(".")
            if len(lowered)>len(suffix) and lowered[-len(suffix):]==suffix:
                suffix_count=len(suffix)
            elif len(lowered)>=2 and lowered[-2:]==["dnstt","invalid"] and len(lowered)>2:
                # Legacy DNSTT name-carrier responses commonly use the
                # protocol's dnstt.invalid placeholder target.
                suffix_count=2
            else:
                raise ValueError("carrier target has neither configured zone nor dnstt.invalid suffix")
            encoded="".join(labels[:-suffix_count])
            out.extend(base64.b32decode(encoded.upper()+"="*((8-len(encoded)%8)%8)))
        return bytes(out), "DNS_target_name_base32"
    if qtype==10:
        return b"".join(r["rdata"] for r in records), "opaque_NULL_RDATA"
    if qtype in (1,28):
        width=4 if qtype==1 else 16
        chunk=width-1
        pieces={}
        for rr in records:
            rd=rr["rdata"]
            if len(rd)!=width: raise ValueError("wrong A/AAAA RDATA width")
            idx=rd[0]
            if idx in pieces and pieces[idx]!=rd[1:]: raise ValueError("conflicting fragment")
            pieces[idx]=rd[1:]
        if not pieces or sorted(pieces)!=list(range(max(pieces)+1)):
            raise ValueError("missing A/AAAA fragment index")
        framed=b"".join(pieces[i] for i in range(len(pieces)))
        if len(framed)<2: raise ValueError("short A/AAAA frame")
        n=int.from_bytes(framed[:2],"big")
        if n>len(framed)-2: raise ValueError("bad A/AAAA payload length")
        return framed[2:2+n], "indexed_A_AAAA_fragments"
    if qtype in (37,44,52,61):
        if len(records)!=1: raise ValueError("expected one opaque RR")
        return records[0]["rdata"], "opaque_RDATA"
    if qtype in (64,65):
        if len(records)!=1: raise ValueError("expected one SVCB/HTTPS RR")
        rd=records[0]["rdata"]
        if len(rd)<7 or rd[:2]!=b"\x00\x01" or rd[2]!=0 or rd[3:5]!=b"\xff\x00":
            raise ValueError("unexpected SVCB/HTTPS parameter layout")
        n=int.from_bytes(rd[5:7],"big")
        if n!=len(rd)-7: raise ValueError("SVCB/HTTPS value length mismatch")
        return rd[7:], "SVCB_private_parameter_65280"
    return None,"unsupported_codec"

def check_kcp(payload, qtype, conv):
    if payload is None: return {"segments":0,"acks":0,"pushes":0,"malformed":0}
    # The returned carrier payload wraps every KCP datagram in a 16-bit
    # big-endian length, including the experimental RR response codecs.
    datagrams=[]
    i=0
    while i<len(payload):
        if i+2>len(payload): return {"segments":0,"acks":0,"pushes":0,"malformed":1}
        n=int.from_bytes(payload[i:i+2],"big"); i+=2
        if n==0 or i+n>len(payload):
            return {"segments":0,"acks":0,"pushes":0,"malformed":1}
        datagrams.append(payload[i:i+n]); i+=n
    stats={"segments":0,"acks":0,"pushes":0,"malformed":0}
    for data in datagrams:
        i=0
        while i<len(data):
            if i+24>len(data): stats["malformed"]+=1; break
            segment=data[i:i+24]
            c=int.from_bytes(segment[:4],"little")
            cmd=segment[4]
            n=int.from_bytes(segment[20:24],"little")
            if i+24+n>len(data): stats["malformed"]+=1; break
            if c==conv:
                stats["segments"]+=1
                if cmd==82: stats["acks"]+=1
                elif cmd==81: stats["pushes"]+=1
            i+=24+n
    return stats

def send_one(sock,qtype,qname,packet,conv):
    ident,wire=make_query(qtype,qname)
    sock.send(wire)
    deadline=time.monotonic()+TIMEOUT
    while True:
        left=deadline-time.monotonic()
        if left<=0: return {"status":"TIMEOUT","qname":qname}
        sock.settimeout(left)
        try: response=sock.recv(65535)
        except socket.timeout: return {"status":"TIMEOUT","qname":qname}
        try: parsed=parse_response(response)
        except Exception as exc: return {"status":"INVALID_RESPONSE","error":str(exc)}
        if not parsed["questions"] or parsed["questions"][0]!=(qname.lower(),qtype,1):
            # Ignore late packets belonging to a different outstanding poll.
            continue
        try:
            payload,layout=rr_payload(qtype,parsed,response)
            stats=check_kcp(payload,qtype,conv)
            decode_error=None
        except Exception as exc:
            payload=None; layout="decode_error"; stats={"segments":0,"acks":0,"pushes":0,"malformed":1}
            decode_error=str(exc)
        rr_summary=[{"owner":r["owner"],"type":r["type"],"rdlength":len(r["rdata"]),
                     "rdata_hex":r["rdata"][:64].hex(),
                     "rdata_truncated":len(r["rdata"])>64} for r in parsed["answers"]]
        return {"status":"RESPONSE","rcode":parsed["rcode"],"tc":parsed["tc"],
                "answers":len(parsed["answers"]),"answer_records":rr_summary,
                "payload_layout":layout,"decoded_payload_bytes":len(payload or b""),
                "decode_error":decode_error,"kcp":stats,
                "wire_bytes":parsed["wire_bytes"],"qname":qname}

def kcp_push(conv):
    marker=b"DNS-QTYPE-KCP-PROBE"
    return struct.pack("<IBBHIIII",conv,81,0,512,1,0,0,len(marker))+marker

def run_trial(qtype):
    client_id=os.urandom(8)
    conv=random.randrange(1,0xffffffff)
    packet=kcp_push(conv)
    sock=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
    sock.connect((RESOLVER,PORT))
    observations=[]
    try:
        qname=make_qname(qtype,client_id,packet)
        first=send_one(sock,qtype,qname,packet,conv)
        observations.append(first)
        if first.get("kcp",{}).get("acks",0)==0 and first.get("kcp",{}).get("pushes",0)==0:
            for _ in range(MAX_POLLS):
                qname=make_qname(qtype,client_id,None)
                nxt=send_one(sock,qtype,qname,None,conv)
                observations.append(nxt)
                if nxt.get("kcp",{}).get("acks",0) or nxt.get("kcp",{}).get("pushes",0):
                    break
        totals={"responses":sum(x.get("status")=="RESPONSE" for x in observations),
                "timeouts":sum(x.get("status")=="TIMEOUT" for x in observations),
                "acks":sum(x.get("kcp",{}).get("acks",0) for x in observations),
                "pushes":sum(x.get("kcp",{}).get("pushes",0) for x in observations)}
        if totals["acks"]: status="KCP_ACK"
        elif totals["pushes"]: status="KCP_PUSH"
        elif totals["responses"]==0: status="DNS_TIMEOUT"
        elif any(x.get("rcode",0)!=0 for x in observations if x["status"]=="RESPONSE"):
            status="DNS_RCODE_ERROR"
        elif any(x.get("decode_error") for x in observations): status="RDATA_DECODE_REJECTED"
        else: status="NO_MATCHING_KCP"
        return {"qtype":qtype,"name":NAMES[qtype],"profile":"legacy" if qtype in LEGACY else "experimental_autosc",
                "conv":f"{conv:08x}","status":status,"totals":totals,"observations":observations}
    finally:
        sock.close()

results=[]
for repetition in range(1,REPEATS+1):
    for i,qt in enumerate(QTYPES,1):
        try:
            item=run_trial(qt)
        except Exception as exc:
            item={"qtype":qt,"name":NAMES[qt],"status":"PROBE_ERROR","error":str(exc)}
        item["repetition"]=repetition
        results.append(item)
        print(f"[repeat {repetition}/{REPEATS} qtype {i}/{len(QTYPES)}] {NAMES[qt]}({qt}): {item['status']}",flush=True)

summary={}
by_qtype={}
for item in results:
    summary[item["status"]]=summary.get(item["status"],0)+1
    key=str(item["qtype"])
    slot=by_qtype.setdefault(key,{"name":item["name"],"attempts":0,"ack":0,"push":0,"statuses":{}})
    slot["attempts"]+=1
    slot["ack"]+=item.get("totals",{}).get("acks",0)>0
    slot["push"]+=item.get("totals",{}).get("pushes",0)>0
    slot["statuses"][item["status"]]=slot["statuses"].get(item["status"],0)+1
report={"scope":"Repeated live DNSTT-shaped E3 KCP PUSH followed by same-session E8 polls; captures DNS RDATA and checks matching KCP conv; no Noise handshake or application payload",
        "resolver":f"{RESOLVER}:{PORT}","zone_suffix":ZONE,"timeout_seconds":TIMEOUT,
        "max_polls":MAX_POLLS,"repetitions_per_qtype":REPEATS,"qtypes":QTYPES,
        "summary":summary,"by_qtype":by_qtype,"results":results}
with open("live-rdata-kcp-report.json","w") as f: json.dump(report,f,indent=2)
print("SUMMARY",json.dumps(summary,sort_keys=True))
