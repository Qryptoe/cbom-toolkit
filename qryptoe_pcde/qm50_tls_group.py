"""Narrow bounded TLS 1.3 ServerHello key-share observer.

RFC 9846 ServerHello / key_share, RFC 10024 X25519MLKEM768, IANA TLS
Supported Groups. Parse only the plaintext server handshake in a local
synthetic experiment. Never infer successful negotiation from bytes alone.
"""
import hashlib

MAX_TRANSCRIPT=256*1024
HRR=bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")
# Exact narrow allowlist; unknown groups stay unknown.
GROUPS={23:("secp256r1","classical",65),24:("secp384r1","classical",97),
        25:("secp521r1","classical",133),29:("x25519","classical",32),
        30:("x448","classical",56),4588:("X25519MLKEM768","hybrid_pqc_traditional",1120)}

class ParseError(ValueError):
    pass

class Cursor:
    def __init__(self,data):
        self.data=data
        self.pos=0
    def take(self,n):
        if n<0 or self.pos+n>len(self.data):
            raise ParseError("truncated field")
        v=self.data[self.pos:self.pos+n]
        self.pos+=n
        return v
    def number(self,n):
        return int.from_bytes(self.take(n),"big")
    def remaining(self):
        return len(self.data)-self.pos


def server_hello(body):
    c=Cursor(body)
    if c.take(2)!=b"\x03\x03":
        raise ParseError("invalid legacy version")
    random=c.take(32)
    retry=random==HRR
    sid=c.number(1)
    if sid>32:
        raise ParseError("invalid session id")
    c.take(sid)
    c.take(2)
    if c.number(1)!=0:
        raise ParseError("invalid compression")
    extensions=Cursor(c.take(c.number(2)))
    if c.remaining():
        raise ParseError("extra ServerHello bytes")
    seen={}
    while extensions.remaining():
        kind=extensions.number(2)
        value=extensions.take(extensions.number(2))
        if kind in seen:
            raise ParseError("duplicate extension")
        seen[kind]=value
    if seen.get(43)!=b"\x03\x04":
        raise ParseError("TLS 1.3 selection absent")
    if 51 not in seen:
        return retry,None,None
    share=Cursor(seen[51])
    group=share.number(2)
    if retry:
        if share.remaining():
            raise ParseError("invalid retry share")
        return True,group,None
    size=share.number(2)
    if size==0 or size!=share.remaining():
        raise ParseError("invalid final key share")
    if group in GROUPS and size!=GROUPS[group][2]:
        raise ParseError("unexpected known group share length")
    return False,group,size


def observe(transcript):
    """Return a wire observation, never authenticated proof or runtime approval."""
    if type(transcript) is not bytes or len(transcript)>MAX_TRANSCRIPT:
        raise ParseError("invalid transcript bound")
    records=Cursor(transcript)
    pending=bytearray()
    retry_seen=False
    requested=None
    final=None
    while records.remaining():
        kind=records.number(1)
        version=records.take(2)
        length=records.number(2)
        if length>18432:
            raise ParseError("record exceeds bound")
        body=records.take(length)
        if kind==20: # compatibility ChangeCipherSpec
            if body!=b"\x01" or pending:
                raise ParseError("invalid compatibility record")
            continue
        if kind==23: # encrypted handshake/application traffic
            if pending:
                raise ParseError("truncated plaintext handshake")
            break
        if kind!=22 or version!=b"\x03\x03":
            raise ParseError("unexpected plaintext record")
        pending.extend(body)
        while len(pending)>=4:
            size=int.from_bytes(pending[1:4],"big")
            if size>MAX_TRANSCRIPT-4:
                raise ParseError("handshake exceeds bound")
            if len(pending)<size+4:
                break
            if pending[0]!=2 or final is not None:
                raise ParseError("unexpected handshake message")
            retry,group,share_size=server_hello(bytes(pending[4:4+size]))
            del pending[:size+4]
            if retry:
                if retry_seen:
                    raise ParseError("repeated retry")
                retry_seen=True
                requested=group
            else:
                if requested is not None and requested!=group:
                    raise ParseError("retry/final group mismatch")
                final=(group,share_size)
    if pending:
        raise ParseError("incomplete handshake message")
    base={"transcript_sha256":hashlib.sha256(transcript).hexdigest(),
          "retry_seen":retry_seen,"operational_security_verified":False}
    if final is None:
        return {**base,"status":"no_final_server_hello","group_code":None,"group":None,"family":"unknown"}
    group,size=final
    name,family,_=GROUPS.get(group,(None,"unknown",None))
    return {**base,"status":"key_share_observed" if group is not None else "key_share_absent",
            "group_code":group,"group":name,"family":family,"server_share_bytes":size}
