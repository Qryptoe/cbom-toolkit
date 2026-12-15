"""Verify trusted local native fixture output, not an external TLS capture.

The SSL message callback exposes actual received handshake messages without
record framing. A separate parser corroborates the native group API. Never
publish the raw messages. No deployment, network, or approval.
"""
import hashlib
import json
from pathlib import Path
import subprocess
import sys

HRR=bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")
EXPECTED={"classical_control":(29,32,"x25519"),"hybrid_only":(4588,1120,"X25519MLKEM768")}
REJECTIONS={"classical_client_hybrid_server":"no_suitable_key_share",
            "hybrid_client_classical_server":"no_suitable_key_share","hybrid_wrong_hostname":"hostname_mismatch"}

def sha(data):
    return hashlib.sha256(data).hexdigest()

def parse_hello(raw):
    if len(raw)<42 or len(raw)>4096 or raw[0]!=2 or int.from_bytes(raw[1:4],"big")!=len(raw)-4:
        raise ValueError("Invalid handshake message")
    pos=4
    def take(n):
        nonlocal pos
        if n<0 or pos+n>len(raw):
            raise ValueError("Truncated field")
        v=raw[pos:pos+n]
        pos+=n
        return v
    def num(n):
        return int.from_bytes(take(n),"big")
    if take(2)!=b"\x03\x03":
        raise ValueError("Invalid legacy version")
    retry=take(32)==HRR
    sid=num(1)
    if sid>32:
        raise ValueError("Invalid session ID")
    take(sid)
    take(2)
    if num(1)!=0 or num(2)!=len(raw)-pos:
        raise ValueError("Invalid extension length or compression")
    extensions={}
    while pos<len(raw):
        kind=num(2)
        value=take(num(2))
        if kind in extensions:
            raise ValueError("Duplicate extension")
        extensions[kind]=value
    if extensions.get(43)!=b"\x03\x04":
        raise ValueError("TLS 1.3 not selected")
    share=extensions.get(51,b"")
    if retry:
        if len(share)!=2:
            raise ValueError("Invalid retry key share")
        return True,int.from_bytes(share,"big"),None
    if len(share)<5 or int.from_bytes(share[2:4],"big")!=len(share)-4:
        raise ValueError("Invalid final key share")
    return False,int.from_bytes(share[:2],"big"),len(share)-4

def corroborate(messages,expected):
    if not isinstance(messages,list) or not 1<=len(messages)<=2:
        raise ValueError("Invalid capture count")
    if any(not isinstance(m,str) or len(m)>8192 or len(m)%2 for m in messages):
        raise ValueError("Invalid capture size")
    raw=[bytes.fromhex(m) for m in messages]
    parsed=[parse_hello(m) for m in raw]
    if parsed[-1]!=(False,*expected[:2]) or (len(parsed)==2 and parsed[0]!=(True,expected[0],None)):
        raise ValueError("Final group or retry mismatch")
    return {"group_code":expected[0],"server_share_bytes":expected[1],"retry_seen":len(parsed)==2,
            "server_hello_sha256":[sha(m) for m in raw],"native_api_and_message_agree":True}

def qualify(binary,expected_sha,trials=3):
    binary=Path(binary).resolve(strict=True)
    if sha(binary.read_bytes())!=expected_sha or type(trials) is not int or not 1<=trials<=10:
        raise ValueError("Unexpected binary digest or trial count")
    runs=[]
    for trial in range(trials):
        out=subprocess.run([str(binary)],capture_output=True,check=True,timeout=10)
        if len(out.stdout)>65536 or out.stderr:
            raise ValueError("Unexpected fixture output")
        header,*rows=[json.loads(line) for line in out.stdout.splitlines()]
        if header["format"]!="qm50-native-hybrid-tls/0.2" or header["headers"]!=header["runtime"]:
            raise ValueError("Runtime mismatch")
        if header["execution_authorized"] is not False or header["operational_security_verified"] is not False:
            raise ValueError("Invalid scope")
        if len(rows)!=5 or {r["case"] for r in rows}!=set(EXPECTED)|set(REJECTIONS):
            raise ValueError("Incomplete fixture results")
        for r in rows:
            case=r["case"]
            if case in EXPECTED:
                expected=EXPECTED[case]
                if (r["status"]!="synthetic_tls_passed" or r["tls_version"]!="TLSv1.3" or
                    r["group"].lower()!=expected[2].lower() or r["peer_verified"] is not True or
                    r["application_data_exchanged"] is not True):
                    raise ValueError("Unexpected positive outcome")
                r["message_evidence"]=corroborate(r.pop("server_hello_messages"),expected)
            elif (r["status"]!="handshake_rejected" or r["reason"]!=REJECTIONS[case] or
                  r["application_data_exchanged"] is not False or "server_hello_messages" in r):
                raise ValueError("Unexpected rejection outcome")
        runs.append({"trial":trial+1,"header":header,"results":rows})
    return {"format":"qm50-native-hybrid-message-qualification/0.1","binary_sha256":expected_sha,
            "runs":runs,"execution_authorized":False,"operational_security_verified":False,
            "limitations":["Same implementation on both peers; callback messages, not independent packet capture.",
                           "Local existing static archives, not verified publisher provenance or reproducible upstream build.",
                           "No real migration, rollback, or production assurance."]}

if __name__=="__main__":
    if len(sys.argv)!=3:
        raise SystemExit("Usage: qualify_native.py TRUSTED_LOCAL_BINARY EXPECTED_SHA256")
    print(json.dumps(qualify(sys.argv[1],sys.argv[2]),indent=2))
