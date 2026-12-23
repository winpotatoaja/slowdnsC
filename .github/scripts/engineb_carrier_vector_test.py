#!/usr/bin/env python3
"""Validate synthetic Engine B DNS carrier fixtures; not live/APK testing."""
from __future__ import annotations
import argparse, base64, binascii, json, math, struct, sys
from dataclasses import dataclass
from pathlib import Path
from typing import List, Tuple

@dataclass
class RR:
    owner: Tuple[bytes, ...]
    rrtype: int
    rrclass: int
    ttl: int
    rdata: bytes
    start: int
    end: int
    owner_end: int

def bad(s): raise ValueError(s)

def read_name(w,p):
    labels=[]; resume=None; seen=set(); total=1
    for _ in range(256):
        if p>=len(w): bad("truncated DNS name")
        n=w[p]
        if n==0: return tuple(labels), (p+1 if resume is None else resume)
        if n&0xc0==0xc0:
            if p+1>=len(w): bad("short compression pointer")
            ptr=((n&0x3f)<<8)|w[p+1]
            if ptr>=p or ptr>=len(w) or ptr in seen: bad("invalid compression pointer")
            seen.add(ptr)
            if resume is None: resume=p+2
            p=ptr; continue
        if n&0xc0 or n>63 or p+1+n>len(w): bad("invalid DNS label")
        total+=1+n
        if total>255: bad("DNS name too long")
        labels.append(w[p+1:p+1+n]); p+=1+n
    bad("DNS compression loop")

def read_rr(w,p):
    owner,p=read_name(w,p); owner_end=p
    if p+10>len(w): bad("short RR header")
    typ,cls,ttl,n=struct.unpack_from("!HHIH",w,p); p+=10
    if p+n>len(w): bad("short RR RDATA")
    return RR(owner,typ,cls,ttl,w[p:p+n],p-10,p+n,owner_end)

def unpack_dns(w):
    if len(w)<12: bad("short DNS header")
    _,flags,qd,an,ns,ar=struct.unpack_from("!HHHHHH",w,0)
    p=12; questions=[]; answers=[]
    for _ in range(qd):
        q,p=read_name(w,p)
        if p+4>len(w): bad("short question")
        qt,qc=struct.unpack_from("!HH",w,p); questions.append((q,qt,qc,p-2)); p+=4
    answer_start=p
    for _ in range(an):
        r=read_rr(w,p); answers.append(r); p=r.end
    for _ in range(ns+ar): p=read_rr(w,p).end
    if p!=len(w): bad("trailing DNS bytes")
    return flags,qd,ns,questions,answers,answer_start

def base32_decode(b):
    if not b or b"=" in b: bad("empty/padded Base32")
    try: return base64.b32decode(b.upper()+b"="*((8-len(b)%8)%8))
    except (binascii.Error,ValueError): bad("invalid Base32")

def name_data(d,prefix):
    if prefix>len(d): bad("bad name prefix")
    labels,p=read_name(d,prefix)
    if p!=len(d): bad("trailing name bytes")
    return base32_decode(b"".join(labels))

def decode_txt(d):
    p=0; out=[]
    while p<len(d):
        n=d[p]; p+=1
        if p+n>len(d): bad("truncated TXT string")
        out.append(d[p:p+n]); p+=n
    return b"".join(out)

def decode_svcb(d):
    if len(d)<7: bad("short SVCB")
    target,p=read_name(d,2)
    if target: bad("nonroot SVCB target")
    if p+4>len(d): bad("missing SvcParam")
    key,n=struct.unpack_from("!HH",d,p); p+=4
    if key!=0xff00: bad("wrong SvcParam key")
    if p+n!=len(d): bad("SvcParam length mismatch")
    return d[p:p+n]

def decode_addresses(qtype,records):
    size=4 if qtype==1 else 16; chunk=size-1; parts={}
    for r in records:
        if len(r.rdata)!=size: bad("bad A/AAAA RDATA size")
        i,b=r.rdata[0],r.rdata[1:]
        if i in parts and parts[i]!=b: bad("conflicting fragment")
        parts[i]=b
    if not parts or set(parts)!=set(range(max(parts)+1)): bad("missing fragment")
    raw=b"".join(parts[i] for i in range(max(parts)+1))
    if len(raw)<2: bad("missing total length")
    n=int.from_bytes(raw[:2],"big")
    if math.ceil((n+2)/chunk)!=len(parts) or n>len(raw)-2: bad("bad fragment length")
    return raw[2:2+n]

def decode_carrier(qtype,records):
    if not records: bad("no matching answer RR")
    if qtype in (1,28): return decode_addresses(qtype,records)
    if len(records)!=1: bad("expected one carrier RR")
    d=records[0].rdata
    if qtype in (2,5): return name_data(d,0)
    if qtype==15: return name_data(d,2)
    if qtype==33: return name_data(d,6)
    if qtype in (64,65): return decode_svcb(d)
    if qtype==16: return decode_txt(d)
    if qtype in (10,37,44,52,61): return d
    bad("unsupported QTYPE")

def decode_response(w,zone,qt):
    flags,qd,ns,questions,answers,_=unpack_dns(w)
    if not flags&0x8000: bad("QR clear")
    if flags&0x7800: bad("unsupported opcode")
    if flags&0x0200: bad("truncated")
    if flags&0xf: bad("nonzero RCODE")
    if qd!=1 or len(questions)!=1: bad("question count")
    if ns: bad("unexpected authority records")
    q,typ,cls,_=questions[0]
    if typ!=qt or cls!=1: bad("question QTYPE/QCLASS mismatch")
    suffix=tuple(x.lower() for x in zone.rstrip(".").encode().split(b"."))
    lower=tuple(x.lower() for x in q)
    if len(lower)<=len(suffix) or lower[-len(suffix):]!=suffix: bad("suffix mismatch")
    valid=[r for r in answers if r.owner==q and r.rrtype==qt and r.rrclass==1]
    return decode_carrier(qt,valid)

def question_type_offset(w): return read_name(w,12)[1]

def pack_name(s):
    out=bytearray()
    for label in s.rstrip(".").split("."):
        b=label.encode("ascii"); out.append(len(b)); out.extend(b)
    out.append(0); return bytes(out)

def build_packet(qname,qt,rdatas):
    question=pack_name(qname)+struct.pack("!HH",qt,1); body=bytearray()
    for d in rdatas:
        body+=pack_name(qname)+struct.pack("!HHIH",qt,1,0,len(d))+d
    return struct.pack("!HHHHHH",0x1234,0x8180,1,len(rdatas),0,0)+question+body

def expect_reject(label,data,zone,qt):
    try: decode_response(data,zone,qt)
    except (ValueError,IndexError,struct.error): return
    raise AssertionError("unexpectedly accepted: "+label)

def negative_tests(f):
    v={x["qtype_name"]:x for x in f["vectors"]}; zone="ns-sgt.vipreem.my.id"; done=[]
    def test(label,data,qt): expect_reject(label,data,zone,qt); done.append(label)
    base=bytearray.fromhex(v["TXT"]["dns_response_hex"])
    x=bytearray(base); x[2]&=0x7f; test("QR clear",bytes(x),16)
    x=bytearray(base); x[2:4]=(int.from_bytes(x[2:4],"big")|0x200).to_bytes(2,"big"); test("TC set",bytes(x),16)
    x=bytearray(base); x[2:4]=((int.from_bytes(x[2:4],"big")&0xfff0)|3).to_bytes(2,"big"); test("nonzero RCODE",bytes(x),16)
    x=bytearray(base); x[4:6]=b"\0\0"; test("QDCOUNT != 1",bytes(x),16)
    x=bytearray(base); p=question_type_offset(x); x[p:p+2]=struct.pack("!H",1); test("question QTYPE mismatch",bytes(x),16)
    x=bytearray(base); p=x.find(b"\x07vipreem"); x[p+1]=ord("x"); test("suffix mismatch",bytes(x),16)
    _,_,_,_,ans,owner_at=unpack_dns(bytes(base))
    x=bytearray(base); x[owner_at:owner_at+2]=b"\xc0\x0f"; test("owner mismatch",bytes(x),16)
    r=ans[0]; x=bytearray(base); x[r.owner_end+2:r.owner_end+4]=b"\0\x03"; test("class mismatch",bytes(x),16)
    x=bytearray(base); x[r.owner_end:r.owner_end+2]=b"\0\x01"; test("RR type mismatch",bytes(x),16)
    x=bytearray.fromhex(v["NS"]["dns_response_hex"]); *_,ans,_=unpack_dns(bytes(x)); r=ans[0]; p=r.end-len(r.rdata); x[p+2]=ord("!"); test("invalid Base32",bytes(x),2)
    x=bytearray.fromhex(v["HTTPS"]["dns_response_hex"]); *_,ans,_=unpack_dns(bytes(x)); r=ans[0]; p=r.end-len(r.rdata)
    y=bytearray(x); y[p+2]=1; test("nonroot SVCB target",bytes(y),65)
    y=bytearray(x); y[p+3:p+5]=b"\xff\x01"; test("wrong SvcParam key",bytes(y),65)
    y=bytearray(x); y[p+5:p+7]=b"\0\x05"; test("wrong SvcParam length",bytes(y),65)
    x=bytearray.fromhex(v["A"]["dns_response_hex"]); *_,ans,_=unpack_dns(bytes(x)); first,second=ans
    y=bytearray(x[:first.end]); y[6:8]=b"\0\x01"; test("missing A fragment",bytes(y),1)
    conflict=build_packet("q0.ns-sgt.vipreem.my.id",1,[first.rdata,second.rdata,bytes([first.rdata[0],first.rdata[1]^1])+first.rdata[2:]])
    test("conflicting fragment",conflict,1)
    return done

def main():
    p=argparse.ArgumentParser(); p.add_argument("--vectors",required=True); p.add_argument("--report",default="engineb-carrier-vector-report.json"); a=p.parse_args()
    f=json.loads(Path(a.vectors).read_text(encoding="utf-8"))
    expected={1,28,37,5,65,15,2,10,61,33,44,64,52,16}; vectors=f.get("vectors",[])
    if len(vectors)!=14 or {x.get("qtype") for x in vectors}!=expected: raise AssertionError("expected exactly 14 QTYPEs")
    results=[]
    for x in vectors:
        wire=bytes.fromhex(x["dns_response_hex"]); want=bytes.fromhex(x["expected_payload_hex"])
        got=decode_response(wire,"ns-sgt.vipreem.my.id",x["qtype"])
        if got!=want: raise AssertionError(x["qtype_name"]+" payload mismatch")
        results.append({"qtype":x["qtype"],"name":x["qtype_name"],"status":"PASS","payload_hex":got.hex(),"response_bytes":len(wire)})
        print("PASS",x["qtype_name"],x["qtype"],got.hex())
    neg=negative_tests(f)
    report={"scope":"Synthetic carrier vectors; not live upstream or APK runtime validation",
      "positive_vector_count":len(results),"positive_pass_count":len(results),
      "negative_case_count":len(neg),"negative_pass_count":len(neg),"results":results,
      "negative_results":[{"case":x,"status":"PASS_REJECTED"} for x in neg],
      "source_fixture_status":f.get("status")}
    Path(a.report).write_text(json.dumps(report,indent=2)+"\n",encoding="utf-8")
    print("SUMMARY positive=%d/%d negative=%d/%d"%(len(results),len(results),len(neg),len(neg)))
    return 0

if __name__=="__main__":
    try: raise SystemExit(main())
    except Exception as e: print("FAIL:",e,file=sys.stderr); raise SystemExit(1)
