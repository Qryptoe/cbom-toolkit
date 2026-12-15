"""QEDA experiment: exact content reuse for synthetic source-token observations.

In-process, fresh per invocation, no network, no persistent cache, no endpoint
access. Identical bytes do not establish identical configuration or usage.
"""
import hashlib
import re
from qryptoe_pcde import detectors

MAX_INSTALLATIONS=10000
MAX_FILE_BYTES=65536
MAX_TOTAL_BYTES=64*1024*1024
MAX_OBSERVATIONS=100000
ID=re.compile(r"[A-Za-z0-9_.-]{1,80}")

def analyze_installations(installations,*,reuse=False):
    if type(reuse) is not bool or not isinstance(installations,list) or len(installations)>MAX_INSTALLATIONS:
        raise ValueError("Invalid synthetic input")
    seen=set()
    total=0
    for row in installations:
        if not isinstance(row,dict) or set(row)!={"endpoint_id","artifact_id","raw"}:
            raise ValueError("Invalid installation record")
        endpoint,artifact,raw=row["endpoint_id"],row["artifact_id"],row["raw"]
        if any(not isinstance(x,str) or ID.fullmatch(x) is None for x in (endpoint,artifact)):
            raise ValueError("Invalid synthetic identifier")
        if (endpoint,artifact) in seen:
            raise ValueError("Duplicate installation identity")
        seen.add((endpoint,artifact))
        if type(raw) is not bytes or len(raw)>MAX_FILE_BYTES:
            raise ValueError("Invalid or oversize content")
        total+=len(raw)
        if total>MAX_TOTAL_BYTES:
            raise ValueError("Total content exceeds experiment bound")
    # Key includes exact bytes: a hash collision cannot cause incorrect reuse.
    # Scope is this invocation only; no stale rules or cross-tenant cache.
    memo={}
    observations=[]
    gaps=[]
    inventory=[]
    calls=hits=0
    for row in installations:
        raw=row["raw"]
        digest=hashlib.sha256(raw).hexdigest()
        identity={"endpoint_id":row["endpoint_id"],"artifact_id":row["artifact_id"]}
        inventory.append({**identity,"content_sha256":digest,"bytes":len(raw)})
        key=(digest,raw)
        if reuse and key in memo:
            hits+=1
            findings,reason=memo[key]
        else:
            calls+=1
            try:
                decoded=raw.decode("utf-8")
            except UnicodeError:
                findings,reason=(),"invalid_utf8"
            else:
                findings,reason=tuple(detectors.detect(decoded)),None
            if reuse:
                memo[key]=(findings,reason)
        if len(observations)+len(gaps)+len(findings)+int(reason is not None)>MAX_OBSERVATIONS:
            raise ValueError("Observation limit exceeded")
        if reason:
            gaps.append({**identity,"reason":reason})
        for line,column,detector,label in findings:
            observations.append({**identity,"line":line,"column":column,"detector":detector,
                                 "label":label,"status":"source_reference_not_verified"})
    return {"format":"qeda-synthetic-content-reuse/0.1","inventory":inventory,
            "observations":observations,"coverage_gaps":gaps,
            "metrics":{"installations":len(installations),"bytes_examined":total,
                       "fingerprints_computed":len(installations),"content_analysis_calls":calls,
                       "reuse_hits":hits,"ruleset":detectors.RULESET_VERSION},
            "operational_use":"not_verified","execution_authorized":False}
