#!/usr/bin/env python3
"""Compare flat vs separately pumped Engine B Noise stream Writes over persistent UDP paths."""
import argparse, ipaddress, json, os, secrets, select, socket, struct, time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
import engineb_live_noise_probe as base
from engineb_live_qtype_probe import QTYPE_LIST, build_dns_query, encode_qname, safe_name, split_domain, wire_name
from engineb_carrier_vector_test import decode_response, unpack_dns

class Pool:
    def __init__(self, resolver, count):
        self.resolver, self.socks, self.cursor = resolver, [], 0
        for _ in range(count):
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect((resolver, 53)); self.socks.append(s)
    def ports(self): return [s.getsockname()[1] for s in self.socks]
    def exchange(self, batch, timeout):
        pending=[]
        for item in batch:
            i=self.cursor % len(self.socks); self.cursor+=1; s=self.socks[i]
            started=time.monotonic(); s.send(item["query"])
            pending.append({"id":item["id"],"sock":s,"path":i,"port":s.getsockname()[1],
                            "start":started,"deadline":started+timeout,"wire":None,"error":None})
        left=list(pending)
        while left:
            now=time.monotonic()
            for p in [v for v in left if v["deadline"] <= now]:
                p["error"]="DNS_TIMEOUT"; left.remove(p)
            if not left: break
            r,_,_=select.select(list({p["sock"] for p in left}),[],[],max(0,min(p["deadline"] for p in left)-time.monotonic()))
            for s in r:
                try: wire=s.recv(65535)
                except OSError: continue
                if len(wire)<2: continue
                did=struct.unpack_from("!H",wire)[0]
                match=next((p for p in left if p["sock"] is s and p["id"]==did),None)
                if match is not None: match["wire"]=wire; left.remove(match)
        return [(p["wire"],p["path"],p["port"],round((time.monotonic()-p["start"])*1000),p["error"]) for p in pending]
    def close(self):
        for s in self.socks: s.close()

def qid(state):
    v=state[0]; state[0]=(v+1)&65535; return v

def decode(wire, qtype, domain, row, session, capdir):
    if wire is None: row["status"]="DNS_TIMEOUT"; return
    (capdir/f"{safe_name(row['resolver'])}-{row['mode']}-{row['qtype']}-{row['id']}.dns").write_bytes(wire)
    try:
        flags,_,_,_,answers,_=unpack_dns(wire)
        row.update(rcode=flags&15, answers=len(answers), response_len=len(wire))
        if not flags&0x8000: row["status"]="DNS_NOT_RESPONSE"; return
        if flags&15: row["status"]=f"DNS_RCODE_{flags&15}"; return
        if not answers: row["status"]="DNS_NO_ANSWER"; return
        if base.sentinel(qtype,answers): row["status"]="SERVER_SENTINEL_DNSTT_INVALID"; return
        payload=decode_response(wire,domain,qtype); row["carrier_payload_len"]=len(payload)
        if not payload: row["status"]="EMPTY_XQ_PAYLOAD"; return
        x=base.extract_xq(payload); row["xq"]={k:v for k,v in x.items() if k!="data"}
        ack=x.get("ack")
        if isinstance(ack,int): session["peer_ack"]=max(session["peer_ack"],ack); row["peer_ack"]=ack
        if x.get("status")!="XQ_DATA": row["status"]=x.get("status","XQ_OTHER"); return
        seq,data=x.get("data_sequence"),x.get("data",b"")
        if seq==session["rx_next"]:
            session["rx"].extend(data); session["rx_next"]+=1
            while session["rx_next"] in session["pending"]:
                session["rx"].extend(session["pending"].pop(session["rx_next"])); session["rx_next"]+=1
        elif isinstance(seq,int) and seq>session["rx_next"]: session["pending"].setdefault(seq,data)
        row["client_ack"]=session["rx_next"]
        b=session["rx"]
        if len(b)<2: row["status"]="XQ_DATA_INCOMPLETE_PREFIX"; return
        n=int.from_bytes(b[:2],"big"); row["noise_message2_len"]=n
        if n!=48 or len(b)<n+2: row["status"]="XQ_DATA_INCOMPLETE_NOISE"; return
        try: session["noise"].verify_message2(bytes(b[2:50])); session["auth"]=True; row["status"]="NOISE_NK_AUTHENTICATED"
        except Exception as e: row["status"]="NOISE_NK_AUTH_FAILED"; row["noise_error"]=str(e)[:160]
    except Exception as e: row["status"]="CARRIER_DECODE_FAILED"; row["error"]=str(e)[:160]

def main():
    p=argparse.ArgumentParser(); p.add_argument("--domain",default="ns-sgt.vipreem.my.id")
    p.add_argument("--resolvers",default="1.1.1.1,8.8.8.8"); p.add_argument("--attempts",type=int,default=3)
    p.add_argument("--timeout",type=float,default=1.5); p.add_argument("--delay",type=float,default=.2)
    p.add_argument("--paths",type=int,default=8); a=p.parse_args()
    key=os.environ.get("SERVER_PUBKEY","").strip(); pub=bytes.fromhex(key)
    if len(key)!=64 or len(pub)!=32: p.error("SERVER_PUBKEY must be a 32-byte hex public key")
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey,X25519PublicKey
    X25519PrivateKey.generate().exchange(X25519PublicKey.from_public_bytes(pub))
    zone=split_domain(a.domain); resolvers=[str(ipaddress.IPv4Address(x.strip())) for x in a.resolvers.split(",") if x.strip()]
    if not resolvers or a.paths<len(resolvers) or not 1<=a.paths<=16 or not 1<=a.attempts<=8 or not .5<=a.timeout<=8 or not 0<=a.delay<=2: p.error("invalid resolver/path/attempt/timeout settings")
    base.self_test(); cap=Path("engineb-write-captures"); cap.mkdir(exist_ok=True); tag=secrets.token_bytes(3); dnsids=[secrets.randbelow(65536)]
    q,r=divmod(a.paths,len(resolvers)); pools={}; results=[]
    try:
        for i,res in enumerate(resolvers): pools[res]=Pool(res,q+(i<r))
        paths={res:len(pool.socks) for res,pool in pools.items()}; ports={res:pool.ports() for res,pool in pools.items()}
        for res in resolvers:
            pool=pools[res]
            for mode in ("flat","split-writes"):
                for name,qt in QTYPE_LIST:
                    noise=base.NoiseNKInitiator(pub); prefix=struct.pack("!H",len(noise.message1))
                    segs=[prefix,noise.message1] if mode=="split-writes" else [prefix+noise.message1]
                    sess={"noise":noise,"peer_ack":0,"rx_next":0,"rx":bytearray(),"pending":{},"auth":False}
                    cid=base.new_sc_client_id(tag); counter=1; attempts=[]; qcount=0
                    for attempt in range(1,a.attempts+1):
                        batch=[]
                        todo=list(range(sess["peer_ack"],len(segs))) if sess["peer_ack"]<len(segs) else [None]
                        for seq in todo:
                            did=qid(dnsids); ctr=counter; counter=counter%65535+1
                            if seq is None: xq=b"\x10"+struct.pack("!HH",ctr,sess["rx_next"])
                            else: xq=b"\x11"+struct.pack("!HHH",ctr,sess["rx_next"],seq)+segs[seq]
                            qname,_=encode_qname(cid,did&255,xq,zone); query=build_dns_query(qname,qt,did)
                            batch.append({"id":did,"query":query,"row":{"resolver":res,"mode":mode,"qtype":name,"attempt":attempt,"id":did,"counter":ctr,"sequence":seq,"data_len":len(segs[seq]) if seq is not None else 0}})
                        replies=pool.exchange(batch,a.timeout); rows=[]
                        for item,(wire,path,port,rtt,error) in zip(batch,replies):
                            row=item["row"]; row.update(path=path,source_port=port,rtt_ms=rtt)
                            decode(wire,qt,a.domain,row,sess,cap); rows.append(row); qcount+=1
                        counts=dict(Counter(v["status"] for v in rows)); attempts.append({"attempt":attempt,"peer_ack":sess["peer_ack"],"queries":rows,"counts":counts})
                        print(f"{res} {mode} {name} attempt={attempt} ack={sess['peer_ack']}/{len(segs)} auth={sess['auth']} {counts}",flush=True)
                        if sess["auth"]: break
                        if attempt<a.attempts: time.sleep(a.delay*min(2**(attempt-1),4))
                    counts=Counter(); [counts.update(x["counts"]) for x in attempts]
                    results.append({"resolver":res,"mode":mode,"qtype":name,"code":qt,"data_segments":len(segs),"stream_write_lengths":[2,48] if mode=="split-writes" else [50],"queries":qcount,"peer_ack":sess["peer_ack"],"authenticated":sess["auth"],"counts":dict(counts),"attempts":attempts})
        summary={}
        for mode in ("flat","split-writes"):
            rows=[x for x in results if x["mode"]==mode]; counts=Counter()
            for x in rows: counts.update(x["counts"])
            summary[mode]={"sessions":len(rows),"queries":sum(x["queries"] for x in rows),"sessions_with_ack":sum(x["peer_ack"]>0 for x in rows),"authenticated":sum(x["authenticated"] for x in rows),"statuses":dict(counts)}
        report={"domain":a.domain,"resolvers":resolvers,"started_at":datetime.now(timezone.utc).isoformat(),"socket_paths":a.paths,"paths_by_resolver":paths,"source_ports":ports,"summary":summary,"sessions":results,"limitations":["Noise NK only; does not reconstruct conditional IK keypair","one XQ session per QTYPE; persistent UDP pool shared across sessions","pool has synchronous select-based receive, not Engine B's concurrent receive loops or RTT scheduler","split-writes models prefix/body as separate DATA sequences emitted back-to-back; static Write/pump call evidence does not guarantee every scheduler state emits exactly two packets"]}
        Path("engineb-write-report.json").write_text(json.dumps(report,indent=2)+"\n")
        print("SUMMARY "+json.dumps(summary,sort_keys=True),flush=True)
    finally:
        for pool in pools.values(): pool.close()

if __name__=="__main__":
    try: main()
    except Exception as e: print("FATAL:",e,flush=True); raise SystemExit(2)
