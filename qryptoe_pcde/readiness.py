"""Evidence-driven review requests, not approved migration work or risk scores."""
import argparse
import hashlib
import json
import sys
from pathlib import Path
from .private_io import open_private_output
from qryptoe_cbom import inspect_bom
from qryptoe_cbom.schema import validate_bom
from qryptoe_cbom.input import read_document
from .export import canonical
from .engine import MAX_FINDINGS

QUESTIONS={
 "token":("confirm_operational_use","Determine whether the source reference represents operational cryptography."),
 "public_object":("confirm_object_role","Establish ownership, deployment, trust and operational role of the parsed public object."),
 "library":("confirm_library_installation","Verify installed package identity, version and cryptographic use."),
 "configuration":("confirm_effective_configuration","Establish effective settings, defaults, includes, scope and actual negotiation."),
}
def digest(value):
    return hashlib.sha256(canonical(value).encode("ascii")).hexdigest()

def build_review(bom, evidence):
    """Bind to generated BOM content; sidecar is trusted local input, not authenticated."""
    validate_bom(bom)
    inspected=inspect_bom(bom)
    if not isinstance(evidence,dict) or evidence.get("format")!="qryptoe-pcde-evidence/0.1":
        raise ValueError("Unexpected evidence format")
    if evidence.get("cbom_canonical_json_sha256")!=digest(bom):
        raise ValueError("Evidence refers to different CBOM")
    indexed=evidence.get("by_bom_ref")
    unexported=evidence.get("unexported_observations")
    gaps=evidence.get("coverage_gaps")
    if not isinstance(indexed,dict) or not isinstance(unexported,list) or not isinstance(gaps,dict):
        raise ValueError("Invalid evidence structure")
    components={c["bom-ref"]:c for c in bom.get("components",[]) if "bom-ref" in c}
    if set(indexed)!=set(components):
        raise ValueError("Evidence/component references disagree")
    crypto_refs={a["bom_ref"] for a in inspected["assets"]}
    items={}
    count=0
    def add(channel,row,ref=None):
        nonlocal count
        if channel not in QUESTIONS or not isinstance(row,dict) or not isinstance(row.get("path"),str):
            raise ValueError("Invalid evidence observation")
        count+=1
        if count>MAX_FINDINGS*2:
            raise ValueError("Review evidence limit exceeded")
        kind,question=QUESTIONS[channel]
        # Group by exact channel/path/reference. No cross-file or runtime inference.
        key=(kind,row["path"],ref)
        if key not in items:
            items[key]={"id":"review-"+digest(list(key)),
                        "kind":kind,"question":question,"path":row["path"],
                        "component_ref":ref,"crypto_asset_refs":[ref] if ref in crypto_refs else [],
                        "observation_count":0,"observation_digests":set(),
                        "status":"review_required","owner":None,
                        "operational_use":"not_verified"}
        item=items[key]
        h=digest([channel,row])
        if h not in item["observation_digests"]:
            item["observation_digests"].add(h)
            item["observation_count"]+=1
    for ref,rows in sorted(indexed.items()):
        if not isinstance(rows,list) or not rows:
            raise ValueError("Missing component evidence")
        for entry in rows:
            if not isinstance(entry,dict):
                raise ValueError("Invalid evidence entry")
            add(entry.get("channel"),entry.get("observation"),ref)
    for entry in unexported:
        if not isinstance(entry,dict):
            raise ValueError("Invalid unexported entry")
        add(entry.get("channel"),entry.get("observation"))
    for channel,rows in sorted(gaps.items()):
        if channel not in QUESTIONS or not isinstance(rows,list):
            raise ValueError("Unexpected coverage channel")
        for row in rows:
            if not isinstance(row,dict) or not isinstance(row.get("path"),str) or not isinstance(row.get("reason"),str):
                raise ValueError("Invalid coverage gap")
            # Normal format routing exclusions are not missing discovery work.
            if row["reason"]=="file_type_excluded":
                continue
            count+=1
            if count>MAX_FINDINGS*2:
                raise ValueError("Review evidence limit exceeded")
            key=("review_coverage",channel,row["path"],row["reason"])
            if key not in items:
                items[key]={"id":"review-"+digest(list(key)),"kind":"review_coverage",
                            "question":"Determine whether this excluded or unresolved scope needs additional discovery.",
                            "channel":channel,"path":row["path"],"coverage_reason":row["reason"],
                            "component_ref":None,"crypto_asset_refs":[],"observation_count":0,
                            "observation_digests":set(),"status":"review_required","owner":None,
                            "operational_use":"not_verified"}
            item=items[key]
            h=digest([channel,row])
            if h not in item["observation_digests"]:
                item["observation_digests"].add(h)
                item["observation_count"]+=1
    # Always request human confirmation of inventory scope and dependency completeness.
    for kind,question in (
        ("confirm_inventory_scope","Establish authorized asset scope, owners and missing discovery coverage."),
        ("confirm_dependency_graph","Obtain evidence-backed dependency relationships and verify graph completeness."),
    ):
        key=(kind,None,None)
        items[key]={"id":"review-"+digest(list(key)),"kind":kind,"question":question,
                    "path":None,"component_ref":None,"crypto_asset_refs":[],
                    "observation_count":0,"observation_digests":set(),
                    "status":"review_required","owner":None,"operational_use":"not_verified"}
    rows=sorted(items.values(),key=lambda row:row["id"])
    for row in rows:
        row["observation_digests"]=sorted(row["observation_digests"])
    return {"format":"qryptoe-pcde-readiness-review/0.1",
            "cbom_canonical_json_sha256":digest(bom),
            "evidence_content_sha256":digest(evidence),
            "review_count":len(rows),"reviews":rows,
            "planning_status":"human_approved_plan_and_duration_assumptions_required",
            "approved_tasks":[],"forecast":None,
            "limitations":["Review requests are not migration tasks or risk rankings.",
                           "Digest binds content, not authenticity, truth or completeness of evidence.",
                           "No prerequisite, operational usage, duration, deadline or migration recommendation inferred.",
                           "Component grouping does not establish operational identity.",
                           "Coverage exclusions require human scope review; ordinary file-type routing excluded from review queue."]}

def main():
    p=argparse.ArgumentParser(description="Create a private evidence-readiness review queue")
    p.add_argument("bom",type=Path)
    p.add_argument("evidence",type=Path)
    p.add_argument("--output",type=Path,required=True)
    a=p.parse_args()
    try:
        result=build_review(read_document(a.bom),read_document(a.evidence))
        if a.output.resolve() in (a.bom.resolve(),a.evidence.resolve()) or a.output.is_symlink():
            raise ValueError("Output must be distinct and not a symlink")
        with open_private_output(a.output) as f:
            json.dump(result,f,indent=2,sort_keys=True,allow_nan=False)
            f.write("\n")
    except (ValueError,OSError,TypeError,KeyError,RecursionError) as exc:
        print("Review error: "+type(exc).__name__,file=sys.stderr)
        return 2
    print(json.dumps({"review_count":result["review_count"],"planning_status":result["planning_status"]}))
    return 0
if __name__=="__main__":
    raise SystemExit(main())
