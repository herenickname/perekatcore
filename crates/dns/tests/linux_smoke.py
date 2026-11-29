#!/usr/bin/env python3
"""Real trusted LAN -> daemon DNS -> encrypted TUN -> deterministic resolver; private netns only."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import select
import socket
import struct
import sys
import time

HERE=Path(__file__).resolve().parent
if not (HERE/"linux_pair.py").is_file():
    sys.path.insert(0,str(HERE.parents[2]/"tests"))
import linux_pair as lab

LAN="rsv-dns-lan"
LISTEN=("10.88.63.1",49531)
UP=(lab.INNER["server"],49530)
TRUSTED="10.88.63.2"
DENIED="10.88.63.3"


def q(id,name,limit=None):
    b=struct.pack("!6H",id,0x0100,1,0,0,int(limit is not None))
    for label in [name,"test"]:
        s=label.encode();b+=bytes([len(s)])+s
    b+=b"\0"+struct.pack("!HH",16,1)
    if limit is not None:b+=b"\0"+struct.pack("!HHIH",41,limit,0,0)
    return b


def parse_query(msg):
    if len(msg)<22:raise ValueError("short private query")
    p=12;parts=[]
    while msg[p]:
        n=msg[p];p+=1;parts.append(msg[p:p+n].decode());p+=n
    p+=5
    if parts[1:]!=["test"] or parts[0] not in {"small","large","medium","denied"}:
        raise ValueError("outside fixture DNS names")
    return parts[0],p


def reply(request,tc,size):
    name,end=parse_query(request)
    b=bytearray(request[:end]);b[2:4]=struct.pack("!H",0x8380 if tc else 0x8180)
    b[6:12]=struct.pack("!HHH",0 if tc else 1,0,0)
    if not tc:
        value=bytearray()
        while size:
            n=min(180,size);value.append(n);value.extend(bytes([65+len(name)])*n);size-=n
        b+=b"\xc0\x0c"+struct.pack("!HHIH",16,1,30,len(value))+value
    return bytes(b)


def readn(s,n):
    data=bytearray()
    while len(data)<n:
        more=s.recv(n-len(data))
        if not more:raise EOFError("private DNS stream ended early")
        data+=more
    return bytes(data)


def recv_frame(s):
    return readn(s,struct.unpack("!H",readn(s,2))[0])


def send_frame(s,b):
    s.sendall(struct.pack("!H",len(b))+b)


def resolver(out):
    rows=[]
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as udp, socket.socket() as tcp:
        udp.bind(UP);tcp.bind(UP);tcp.listen(4)
        lab.save(out/"dns-resolver-ready.json",{"upstream":UP})
        while len(rows)<6:
            rr,_,_=select.select([udp,tcp],[],[],5)
            if not rr:raise TimeoutError("resolver saw fewer than six expected requests")
            for s in rr:
                if s is udp:
                    b,address=s.recvfrom(65535);name,_=parse_query(b);tc=name in ("large","medium")
                    response=reply(b,tc,8);s.sendto(response,address);proto="udp"
                else:
                    conn,address=s.accept()
                    with conn:
                        conn.settimeout(2);b=recv_frame(conn);name,_=parse_query(b);tc=False
                        response=reply(b,tc,{"large":9000,"medium":760}[name]);send_frame(conn,response);proto="tcp"
                if address[0]!=lab.INNER["client"]:raise ValueError("upstream not reached from authenticated inner address")
                rows.append({"proto":proto,"name":name,"peer":address,"truncated":tc,"reply_bytes":len(response)})
    lab.save(out/"dns-upstream.json",rows)


def requester(out):
    def udp_exchange(b,source=TRUSTED):
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
            s.bind((source,0));s.connect(LISTEN);s.settimeout(0.3 if source==DENIED else 2.5)
            s.send(b);return s.recv(65535)
    receipts={}
    for name,sz,edns,id in [("small",8,None,0x7641),("large",9000,None,0x7642),("medium",760,1232,0x7643)]:
        b=q(id,name,edns);resp=udp_exchange(b)
        if resp[:2]!=b[:2]:raise ValueError("client transaction ID mismatch")
        if name=="large":
            if len(resp)>512 or not resp[2]&2 or resp[6:8]!=b"\0\0":raise ValueError("missing valid truncated UDP response")
            receipts["truncated_udp_bytes"]=len(resp)
            with socket.socket() as c:
                c.bind((TRUSTED,0));c.settimeout(3);c.connect(LISTEN);send_frame(c,b);resp=recv_frame(c)
        if resp!=reply(b,False,sz):raise ValueError("DNS response content differs for "+name)
        receipts[name]={"bytes":len(resp),"sha256":hashlib.sha256(resp).hexdigest(),"id":id}
    try:udp_exchange(q(0x7644,"denied"),DENIED)
    except TimeoutError:pass
    else:raise ValueError("unauthorized LAN client got an answer")
    receipts["denied_udp_no_reply"]=True
    lab.save(out/"dns-client.json",receipts)


def scenario(args,spawn,wait,procs):
    out=args.out
    route=json.loads(lab.ip("client","-j","route","get",UP[0],"from",lab.INNER["client"]).stdout)[0]
    if route["dev"]!=lab.DEV["client"]:raise ValueError("upstream route bypassed TUN")
    def byte_counts():
        found={}
        for role in lab.ROLES:
            link=json.loads(lab.ip(role,"-j","-s","link","show","dev",lab.DEV[role]).stdout)[0]
            stats=link.get("stats64") or link["stats"]
            found[role]={k:stats[k]["bytes"] for k in ("tx","rx")}
        return found
    before=byte_counts()
    spawn("test-upstream","server",sys.executable,__file__,"resolver",out)
    wait(lambda:(out/"dns-resolver-ready.json").is_file(),2,"private upstream")
    client=lab.invoke(["ip","netns","exec",LAN,sys.executable,__file__,"requester",out],timeout=12)
    if client.returncode:raise RuntimeError(client.stderr)
    wait(lambda:procs["test-upstream"].poll()==0,2,"upstream checks")
    rows=lab.read(out/"dns-upstream.json")
    expected=[("udp","small"),("udp","large"),("tcp","large"),("tcp","large"),("udp","medium"),("tcp","medium")]
    if [(r["proto"],r["name"]) for r in rows]!=expected:raise ValueError("incorrect upstream order / ACL leak")
    after=byte_counts()
    delta={r:{k:after[r][k]-before[r][k] for k in before[r]} for r in before}
    if any(v<=0 for role in delta.values() for v in role.values()):raise ValueError("missing bilateral inner traffic")
    return {"dns_upstream_route":route,"tun_byte_delta":delta,"dns":lab.read(out/"dns-client.json"),"upstream_queries":rows}


def guest(args):
    owned=False
    original=lab.save
    def configure(p,v):
        nonlocal owned
        if p.name=="client-config.json":
            lab.invoke(["ip","netns","add",LAN]);owned=True
            lab.invoke(["ip","link","add","dnslan0","netns",lab.NS["client"],"type","veth","peer","name","lan0","netns",LAN])
            lab.ip("client","addr","add",LISTEN[0]+"/29","dev","dnslan0");lab.ip("client","link","set","dnslan0","up")
            for ip in [TRUSTED,DENIED]:lab.invoke(["ip","-n",LAN,"addr","add",ip+"/29","dev","lan0"])
            lab.invoke(["ip","-n",LAN,"link","set","lo","up"]);lab.invoke(["ip","-n",LAN,"link","set","lan0","up"])
            v["dns"]={"listen":f"{LISTEN[0]}:{LISTEN[1]}","upstream":f"{UP[0]}:{UP[1]}",
                      "trusted_clients":[TRUSTED+"/32"],"source_ip":lab.INNER["client"],"interface":lab.DEV["client"],
                      "max_in_flight":4,"timeout_ms":1500,"max_udp_payload":1232}
        original(p,v)
    lab.save=configure
    try:code=lab.guest(args,scenario)
    finally:
        lab.save=original
        if owned:
            cleanup=lab.invoke(["ip","netns","del",LAN],check=False)
            if cleanup.returncode:raise RuntimeError(cleanup.stderr)
    res=lab.read(args.out/"result.json");res["dns_lan_namespace_removed"]=owned and LAN not in [l.split()[0] for l in lab.invoke(["ip","netns","list"]).stdout.splitlines()]
    res["pass"]=res["pass"] and res["dns_lan_namespace_removed"];lab.save(args.out/"result.json",res)
    return code or int(not res["pass"])


if __name__=="__main__":
    if len(sys.argv)>=2 and sys.argv[1] in ("resolver","requester"):
        if not os.environ.get("RS_PARENT_NET"):raise SystemExit("private fixture only")
        (resolver if sys.argv[1]=="resolver" else requester)(Path(sys.argv[2]));sys.exit(0)
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--binary",required=True,type=Path)
    p.add_argument("--out",required=True,type=Path);p.add_argument("--sha256");p.add_argument("--guest",action="store_true");a=p.parse_args()
    sys.exit(guest(a) if a.guest else lab.host(a,Path(__file__).resolve()))
