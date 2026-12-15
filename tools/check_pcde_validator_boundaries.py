"""Differential boundary research, never used for authoritative export."""
import argparse
import copy
import json
import tempfile
from pathlib import Path
from tools.benchmark_pcde_validators import compile_validators, baseline, candidate, official, offline_control

def base(version):
    return {"bomFormat":"CycloneDX","specVersion":version,"version":1,
            "components":[{"type":"library","name":"synthetic","bom-ref":"lib",
                           "evidence":{"occurrences":[{"location":"src/a.py","line":1}]}}]}

def mutations(version):
    doc=base(version)
    # Explicit expected results where straightforward; boundary probes remain unlabeled.
    yield "positive",doc,True
    for field,values in (
        ("version",[(0,False),(-1,False),(1.0,None),(True,False),(2**53-1,None),(2**53,None),(2**63-1,None),(2**64,None),("1",False)]),
        ("serialNumber",[("urn:uuid:123e4567-e89b-12d3-a456-426614174000",True),
                         ("urn:uuid:123E4567-E89B-12D3-A456-426614174000",None),
                         ("urn:uuid:123e4567-e89b-12d3-a456-426614174000\n",None),
                         ("urn:uuid:invalid",False)]),
    ):
        for i,(value,expected) in enumerate(values):
            d=copy.deepcopy(doc);d[field]=value
            yield f"{field}-{i}",d,expected
    for i,(value,expected) in enumerate([(0,True),(-1,False),(1.0,None),(True,False),(2**53,None),(2**64,None),("1",False),(None,False)]):
        d=copy.deepcopy(doc);d["components"][0]["evidence"]["occurrences"][0]["line"]=value
        yield f"line-{i}",d,expected
    for i,(value,expected) in enumerate([("2026-12-15T12:00:00Z",True),("2026-12-15T12:00:00+05:30",True),
            ("2026-02-30T12:00:00Z",False),("2026-12-15",False),("2026-12-15T12:00:00",False),
            ("2026-12-15t12:00:00z",None),("2024-02-29T00:00:00Z",True),("2016-12-31T23:59:60Z",None)]):
        d=copy.deepcopy(doc);d["metadata"]={"timestamp":value}
        yield f"timestamp-{i}",d,expected
    for i,(value,expected) in enumerate([("a"*64,True),("A"*64,True),("g"*64,False),("a"*63,False),("a"*64+"\n",None)]):
        d=copy.deepcopy(doc);d["components"][0]["hashes"]=[{"alg":"SHA-256","content":value}]
        yield f"hash-{i}",d,expected
    for i,name in enumerate(["", "café", "雪", "a\u0000b", "a\nb"]):
        d=copy.deepcopy(doc);d["components"][0]["name"]=name
        yield f"name-{i}",d,None
    d=copy.deepcopy(doc);d["components"].append(copy.deepcopy(d["components"][0]))
    yield "duplicate-component",d,False
    d=copy.deepcopy(doc);d["components"][0]["evidence"]["occurrences"].append({"location":"src/a.py","line":1})
    yield "duplicate-occurrence",d,None
    d=copy.deepcopy(doc);d["components"][0]["unexpected"]=True
    yield "unexpected-field",d,False
    d=copy.deepcopy(doc);d["components"][0]["type"]="invented"
    yield "enum-invalid",d,False
    d=copy.deepcopy(doc);d["components"][0]["name"]=None
    yield "null-name",d,False

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--cli",type=Path,required=True)
    args=p.parse_args()
    offline_control()
    compiled=compile_validators()
    results=[]
    with tempfile.TemporaryDirectory() as tmp:
        for version in ("1.6","1.7"):
            for label,doc,expected in mutations(version):
                decisions={}
                # Distinguish crashes from legitimate schema rejection.
                for key,fn in (("reference",lambda:baseline(doc)),
                               ("candidate",lambda:candidate(doc,compiled)),
                               ("official_cli",lambda:official(doc,args.cli,Path(tmp),len(results)))):
                    try:
                        decisions[key]=fn()
                    except Exception as exc:
                        decisions[key]="error:"+type(exc).__name__
                unanimous=all(type(x) is bool for x in decisions.values()) and len(set(decisions.values()))==1
                expected_ok=expected is None or all(x is expected for x in decisions.values())
                results.append({"case":version+"/"+label,"expected":expected,**decisions,
                                "agreement":unanimous,"expected_ok":expected_ok})
    disagreements=[x for x in results if not x["agreement"] or not x["expected_ok"]]
    result={"format":"qryptoe-validator-boundaries/0.1","total":len(results),
            "agreement_count":sum(x["agreement"] for x in results),
            "labeled_count":sum(x["expected"] is not None for x in results),
            "adoption_gate":"blocked" if disagreements else "further_review_required",
            "disagreements":disagreements,"cases":results,
            "limitations":"Finite synthetic differential probe; unlabeled cases measure agreement, not correctness. CLI nonzero exit is recorded as rejection by its existing helper. A successful research execution is not adoption approval."}
    print(json.dumps(result,indent=2))
    # A disagreement is valuable evidence; this is a research gate, not a production release check.
    return 0
if __name__=="__main__":
    raise SystemExit(main())
