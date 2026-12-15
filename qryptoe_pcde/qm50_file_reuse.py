"""QEDA-02: experimental, per-scan content reuse on trusted stable local trees.

The key includes basename, routes and exact bytes. Only the current PCDE
parsers' path-independent payloads are reusable; never effective configuration
or operational use. No persistent cache, remote access or tenant sharing.
"""
from copy import deepcopy
from pathlib import Path
import hashlib
from . import engine

MAX_MEMO_RAW_BYTES=8*1024*1024
MAX_MEMO_ENTRIES=4096
MAX_MEMO_ROWS=20000


class ContentReuseSession:
    def __init__(self):
        self.memo={}
        self.raw_bytes=0
        self.memo_rows=0
        self.hits=0
        self.misses=0
        self.bypasses=0
        self.read_failures=0
        self.fingerprints=0

    def evaluate(self,paths,workers,parse,routes):
        if workers!=1:
            raise ValueError("QEDA-02 is a serial research experiment")
        total=0
        for path,rel in paths:
            targets=routes(rel)
            raw,reason,size=engine.read_bytes(path)
            total+=size
            if total>engine.MAX_TOTAL_BYTES:
                raise ValueError("Actual bytes exceed corpus limit")
            if reason:
                self.read_failures+=1
                yield rel,{k:[] for k in targets},{k:[reason] for k in targets},size
                continue
            self.fingerprints+=1
            key=(Path(rel).name,targets,hashlib.sha256(raw).digest(),raw)
            if key in self.memo:
                self.hits+=1
                records,gaps=deepcopy(self.memo[key])
                for rows in records.values():
                    for row in rows:
                        row["path"]=rel
                yield rel,records,gaps,size
                continue
            self.misses+=1
            result=parse((rel,raw,size))
            _,records,gaps,_=result
            rows_count=sum(len(v) for v in records.values())+sum(len(v) for v in gaps.values())
            if (len(self.memo)<MAX_MEMO_ENTRIES and
                self.raw_bytes+size<=MAX_MEMO_RAW_BYTES and
                self.memo_rows+rows_count<=MAX_MEMO_ROWS):
                self.memo[key]=deepcopy((records,gaps))
                self.raw_bytes+=size
                self.memo_rows+=rows_count
            else:
                self.bypasses+=1
            yield result

    def finish(self):
        return {"hits":self.hits,"misses":self.misses,"bypassed_admissions":self.bypasses,
                "read_failures":self.read_failures,"fingerprints_computed":self.fingerprints,
                "memo_entries":len(self.memo),"memo_raw_bytes":self.raw_bytes,
                "memo_rows":self.memo_rows,"persistent":False}
