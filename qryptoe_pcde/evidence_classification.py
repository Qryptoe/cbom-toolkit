"""Evidence-aware inventory review for locally generated, bound PCDE artifacts.

Document identifiers, reported provenance, operational-use status, and review
routing are separate dimensions. This is not an operational risk classifier.
"""
import argparse
from collections import Counter
import json
from pathlib import Path
import sys

from qryptoe_cbom import inspect_bom
from qryptoe_cbom.input import read_document
from .export import canonical, ref, occurrence
from .private_io import write_private_json
from .readiness import build_review, digest
from .registry_identity import candidate, naming_fields, REGISTRY_BLOB, PROFILE
from .registry_semantic_probe import identity_fields

FORMAT="qryptoe-pcde-evidence-classification/0.1"
CLASSICAL={"RSASSA-PSS","ECDSA","ECDH","EdDSA"}
PQC={"ML-KEM","ML-DSA","SLH-DSA"}
SYMMETRIC_HASH={"AES","3DES","SHA-2","MD5"}


def require(condition,message):
    if not condition:
        raise ValueError(message)


def token_identity(component,entries,version):
    """Recompute lexical candidates from sidecar, not caller-asserted properties."""
    rows=[entry["observation"] for entry in entries]
    for row in rows:
        require(isinstance(row.get("detector"),str) and isinstance(row.get("label"),str),
                "Invalid token identity")
        require(row.get("status")=="source_reference_not_verified","Unsupported token status")
        require(type(row.get("line")) is int and row["line"]>0
                and type(row.get("column")) is int and row["column"]>0,
                "Invalid token location")
    pairs={(row["detector"],row["label"]) for row in rows}
    require(len(pairs)==1,"Conflicting token identities")
    detector,label=next(iter(pairs))
    require(component["bom-ref"]==ref("token",[detector,label]),"Token reference mismatch")
    require(detector!="certificate","Certificate token cannot identify parsed certificate")
    expected_locations={canonical(occurrence(row)) for row in rows}
    actual_locations=component.get("evidence",{}).get("occurrences",[])
    require({canonical(x) for x in actual_locations}==expected_locations,
            "Token occurrence mismatch")
    record=candidate(detector,label)
    crypto=component.get("cryptoProperties",{})
    expected_type="protocol" if detector=="protocol" else "algorithm"
    issues=[]
    if component.get("type")!="cryptographic-asset" or crypto.get("assetType")!=expected_type:
        issues.append("asset_type_disagrees_with_token")
    expected_name,expected_props=naming_fields(detector,label)
    if component.get("name") not in (label+" (source reference)",expected_name):
        issues.append("component_name_disagrees_with_candidate")
    # Detect inconsistent custom assertions, but never trust them as evidence.
    prefix="qryptoe:pcde:registry_"
    reported=[p for p in component.get("properties",[]) if p["name"].startswith(prefix)]
    if reported and (len({p["name"] for p in reported})!=len(reported)
                     or {canonical(p) for p in reported}!={canonical(p) for p in expected_props}):
        issues.append("registry_candidate_metadata_conflict")
    native=crypto.get("algorithmProperties",{})
    expected=identity_fields(detector,label,version)
    for field,value in native.items():
        if field in expected and value==expected[field]:
            continue
        if field in expected:
            issues.append("native_identity_conflict:"+field)
        else:
            issues.append("native_field_not_supported_by_token:"+field)
    if "oid" in crypto:
        issues.append("oid_not_supported_by_token")
    # A lexical match never verifies deployment, even if native fields agree.
    family=record["family"]
    if issues:
        route="identity_conflict_review"
    elif expected_type=="protocol":
        route="protocol_configuration_review"
    elif family in CLASSICAL or (detector,label)==("rsa","RSA"):
        route="classical_reference_review"
    elif family in PQC:
        route="pqc_reference_review"
    elif family in SYMMETRIC_HASH:
        route="symmetric_or_hash_reference_review"
    else:
        route="unresolved_identifier_review"
    return record,sorted(set(issues)),route


def classify_evidence(bom,evidence):
    """Require a bound PCDE sidecar; trust in local source remains external."""
    review=build_review(bom,evidence)
    inspected=inspect_bom(bom)
    components=bom.get("components",[])
    require(not bom.get("metadata",{}).get("component"),"Only flat PCDE exports supported")
    require(all(c.get("bom-ref") and not c.get("components") for c in components),
            "Only flat referenced PCDE components supported")
    by_ref={c["bom-ref"]:c for c in components}
    require(len(by_ref)==len(components),"Duplicate component reference")
    assets={a["bom_ref"]:a for a in inspected["assets"]}
    rows=[]
    for key,component in sorted(by_ref.items()):
        entries=evidence["by_bom_ref"][key]
        channels=sorted({entry["channel"] for entry in entries})
        asset=assets.get(key)
        legacy=asset["exposure"]["classification"] if asset else None
        identity=None
        issues=[]
        if channels==["token"]:
            identity,issues,route=token_identity(component,entries,bom["specVersion"])
            provenance="reported_lexical_source_reference"
        elif "token" in channels:
            provenance="mixed_reported_evidence"
            route="mixed_evidence_review"
            issues=["token_and_other_channels_not_reconciled"]
        elif channels==["public_object"]:
            provenance="reported_public_object_parse"
            route="public_object_role_review"
        elif channels==["library"]:
            provenance="reported_library_declaration"
            route="installed_library_review"
        elif channels==["configuration"]:
            provenance="reported_configuration_reference"
            route="effective_configuration_review"
        else:
            provenance="mixed_reported_evidence"
            route="mixed_evidence_review"
        rows.append({"bom_ref":key,"component_name":component["name"],
                     "asset_type":asset["asset_type"] if asset else None,
                     "registry_identity":identity,
                     "evidence_provenance":{"kind":provenance,"channels":channels,
                         "observation_count":len(entries),"authenticity":"not_authenticated",
                         "observation_sha256":sorted({digest(entry) for entry in entries})},
                     "operational_usage":"not_verified",
                     "legacy_document_classification":legacy,
                     "review_route":route,"identity_issues":issues,
                     "migration_exposure":"not_established",
                     "migration_required":None})
    return {"format":FORMAT,"registry_profile":PROFILE,"registry_blob_sha1":REGISTRY_BLOB,
            "cbom_sha256":digest(bom),"evidence_sha256":digest(evidence),
            "readiness_review_sha256":digest(review),
            "component_count":len(rows),"review_route_counts":dict(sorted(Counter(r["review_route"] for r in rows).items())),
            "components":rows,
            "unexported_observation_count":len(evidence["unexported_observations"]),
            "coverage_gap_counts":{k:len(v) for k,v in sorted(evidence["coverage_gaps"].items())},
            "legacy_exposure_counts":inspected["exposure_counts"],
            "planning_status":"explicit_human_plan_required","approved_tasks":[],"forecast":None,
            "limitations":["Bound local document contents, not authenticated source evidence.",
                           "Review routes are not risk rankings or confirmed migration exposure.",
                           "No deployment, operational usage, security category or migration obligation inferred.",
                           "Only a finite token crosswalk and flat PCDE sidecars are supported."]}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("bom",type=Path)
    p.add_argument("evidence",type=Path)
    p.add_argument("--output",required=True,type=Path)
    a=p.parse_args()
    try:
        require(a.output.resolve() not in (a.bom.resolve(),a.evidence.resolve()),"Output must be distinct")
        result=classify_evidence(read_document(a.bom),read_document(a.evidence))
        write_private_json(a.output,result)
    except (ValueError,OSError,TypeError,KeyError,RecursionError,ImportError) as exc:
        print("Evidence classification error: "+type(exc).__name__,file=sys.stderr)
        return 2
    print(json.dumps({"component_count":result["component_count"],"review_route_counts":result["review_route_counts"]},sort_keys=True))
    return 0


if __name__=="__main__":
    raise SystemExit(main())
