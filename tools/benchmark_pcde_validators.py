"""Research-only comparison; existing validator remains authoritative."""
import argparse
import copy
import hashlib
import importlib.metadata
import json
import statistics
import subprocess
import tempfile
from pathlib import Path
from time import perf_counter_ns
import jsonschema_rs
from qryptoe_cbom.schema import BUNDLE, validate_bom
from qryptoe_pcde.export import discover
from tools.check_interoperability import cases
from tools.profile_pcde_pipeline import build

def reject_external(uri):
    raise ValueError("Unregistered schema retrieval denied")

def compile_validators():
    manifest=json.loads((BUNDLE/"manifest.json").read_text(encoding="utf-8"))
    schemas={}
    resources=[]
    for name,expected in manifest["git_blob_sha1"].items():
        raw=(BUNDLE/name).read_bytes()
        actual=hashlib.sha1(b"blob "+str(len(raw)).encode("ascii")+b"\0"+raw).hexdigest()
        if actual!=expected:
            raise ValueError("Schema bundle mismatch")
        schema=json.loads(raw)
        schemas[name]=schema
        resources.append((schema["$id"],schema))
    registry=jsonschema_rs.Registry(resources, draft=jsonschema_rs.Draft7, retriever=reject_external)
    return {version:jsonschema_rs.Draft7Validator(schemas[f"bom-{version}.schema.json"],
             registry=registry,offline=True,validate_formats=True)
            for version in ("1.6","1.7")}

def offline_control():
    for uri in ("https://example.invalid/unregistered.json","file:///unregistered.json"):
        try:
            validator=jsonschema_rs.Draft7Validator({"$ref":uri},offline=True)
            validator.is_valid({})
        except (ValueError, jsonschema_rs.ValidationError):
            continue
        raise AssertionError("Unregistered reference did not fail")

def baseline(doc):
    try:
        validate_bom(doc)
    except ValueError:
        return False
    return True

def candidate(doc,compiled):
    if not isinstance(doc,dict) or doc.get("bomFormat")!="CycloneDX" or doc.get("specVersion") not in compiled:
        return False
    return compiled[doc["specVersion"]].is_valid(doc)

def changes(doc):
    # Independent negative controls, not automatic labels inferred from a validator.
    for name,mutate in (
        ("missing-name",lambda d:d["components"][0].pop("name")),
        ("invalid-component-type",lambda d:d["components"][0].update(type="not-a-type")),
        ("negative-occurrence-line",lambda d:d["components"][0]["evidence"]["occurrences"][0].update(line=-1)),
        ("noninteger-occurrence-line",lambda d:d["components"][0]["evidence"]["occurrences"][0].update(line="1")),
        ("unexpected-component-property",lambda d:d["components"][0].update(notAComponentField=True)),
        ("invalid-serial-urn",lambda d:d.update(serialNumber="urn:uuid:not-a-uuid")),
        ("invalid-composition-aggregate",lambda d:d["compositions"][0].update(aggregate="invented")),
        ("duplicate-components",lambda d:d["components"].append(copy.deepcopy(d["components"][0]))),
    ):
        mutated=copy.deepcopy(doc)
        mutate(mutated)
        yield name,mutated,False

def official(doc,cli,directory,index):
    path=directory/f"case-{index}.json"
    path.write_text(json.dumps(doc,allow_nan=False),encoding="utf-8")
    p=subprocess.run([str(cli.resolve()),"validate","--input-file",str(path),
                      "--input-format","json","--input-version","v"+doc["specVersion"].replace(".","_"),
                      "--fail-on-errors"],capture_output=True,text=True,timeout=60)
    return p.returncode==0

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--cli",type=Path,required=True)
    args=p.parse_args()
    offline_control()
    started=perf_counter_ns()
    compiled=compile_validators()
    compile_ns=perf_counter_ns()-started
    comparisons=[]
    trials=[]
    with tempfile.TemporaryDirectory() as tmp:
        directory=Path(tmp)
        root=directory/"corpus"
        root.mkdir()
        build(root,5)
        sparse,_=discover(root,1)
        for name,doc,expected in list(cases())+[("generated-sparse",sparse,True)]+list(changes(sparse)):
            a,b=baseline(doc),candidate(doc,compiled)
            c=official(doc,args.cli,directory,len(comparisons))
            comparisons.append({"case":name,"expected":expected,"reference":a,"candidate":b,
                                "official_cli":c,"passed":a==b==c==expected})
        for density,reps in (("sparse",5),("dense",100)):
            for path in root.glob("project-*/source.py"):
                path.write_text("RSA TLS\n"*reps)
            doc,_=discover(root,1)
            for trial in range(7):
                row={"density":density,"trial":trial+1}
                for mode in (("reference","candidate") if trial%2==0 else ("candidate","reference")):
                    t=perf_counter_ns()
                    valid=baseline(doc) if mode=="reference" else candidate(doc,compiled)
                    row[mode+"_ns"]=perf_counter_ns()-t
                    if not valid:
                        raise AssertionError("Positive timing control rejected")
                trials.append(row)
    summary={d:{m:statistics.median(t[m+"_ns"] for t in trials if t["density"]==d)
                for m in ("reference","candidate")} for d in ("sparse","dense")}
    passed=all(row["passed"] for row in comparisons)
    result={"passed":passed,"candidate_eligible_for_further_review":passed,
            "version":importlib.metadata.version("jsonschema-rs"),"schema_release":"1.7.2",
            "compile_ns":compile_ns,"offline_reference_controls":"passed",
            "comparisons":comparisons,"timings":trials,"median_ns":summary,
            "limitations":"Research only. Same pinned schemas, format checking enabled, no external retrieval. Warm compiled validation only; finite synthetic cases cannot establish general semantic equivalence. No export integration. Official CLI timing excluded. Candidate must not replace the existing validator based solely on these results."}
    print(json.dumps(result,indent=2))
    return 0 if passed else 1

if __name__=="__main__":
    raise SystemExit(main())
