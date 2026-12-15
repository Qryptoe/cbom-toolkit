"""Finite protocol-construction identity view; not a deployment graph."""
import argparse
from collections import Counter
import json
from pathlib import Path
import sys

from qryptoe_cbom.input import read_document
from .identifier_reconciliation import reconcile_identifiers
from .evidence_classification import require
from .private_io import write_private_json
from .readiness import digest
from .registry_identity import candidate, REGISTRY_BLOB
from .engine import MAX_FINDINGS

MLKEM="mlkem768x25519-sha256"
NTRU="sntrup761x25519-sha512"
ALIASES={MLKEM:MLKEM,NTRU:NTRU,NTRU+"@openssh.com":NTRU}
SOURCES={MLKEM:"https://www.rfc-editor.org/rfc/rfc10042.html#section-2.3.3",
         NTRU:"https://www.rfc-editor.org/rfc/rfc9941.html"}


def constituent(role, detector, label):
    row=candidate(detector,label)
    return {"role":role,"name":row["variant"],"registry_family":row["family"],
            "parameter_set_identifier":row["parameter_set_identifier"],
            "registry_mapping":"finite_pinned_match",
            "evidence_kind":"protocol_definition_not_independent_observation"}


def definition(name):
    """Return a fresh finite definition; unknown methods are never guessed."""
    require(name in SOURCES,"Unsupported hybrid method")
    members=[constituent("traditional_key_agreement","curve25519","X25519")]
    if name==MLKEM:
        members += [constituent("post_quantum_kem","ml_kem","ML-KEM-768"),
                    constituent("protocol_hash","hash","SHA-256")]
    else:
        members += [{"role":"post_quantum_kem","name":"sntrup761","registry_family":None,
                     "parameter_set_identifier":None,"registry_mapping":"not_in_pinned_registry",
                     "evidence_kind":"protocol_definition_not_independent_observation"},
                    {"role":"protocol_hash","name":"SHA-512","registry_family":"SHA-2",
                     "parameter_set_identifier":None,"registry_mapping":"pinned_registry_variant",
                     "evidence_kind":"protocol_definition_not_independent_observation"}]
    return {"protocol":"ssh","method":name,"definition_source":SOURCES[name],
            "construction_kind":"post_quantum_traditional_hybrid_key_exchange",
            "constituents":members,"construction_security":"not_assessed"}


def hybrid_identity(bom,evidence):
    # Revalidate the bound input and existing reconciliation before deriving a view.
    prior=reconcile_identifiers(bom,evidence)
    by_method={}
    unresolved={}
    count=0
    for entry in evidence["unexported_observations"]:
        if entry["channel"]!="configuration":
            continue
        row=entry["observation"]
        if (row.get("detector")!="openssh_server_config" or row.get("protocol")!="ssh"
                or row.get("directive")!="KexAlgorithms"):
            continue
        require(row.get("status")=="configuration_declaration_not_effective_verified"
                and row.get("operational_use")=="not_verified","Invalid configuration status")
        values=row["recognized_values"]
        require(isinstance(values,list) and 0<len(values)<=128
                and all(isinstance(v,str) for v in values),"Invalid configuration values")
        for value in sorted(set(values)):
            count+=1
            require(count<=MAX_FINDINGS*4,"Hybrid observation limit exceeded")
            canonical=ALIASES.get(value)
            if canonical is None:
                # Preserve unsupported values, never split a name by substrings.
                if "mlkem" not in value.lower() and "sntrup" not in value.lower():
                    continue
                reason="unsupported_hybrid_name"
            elif row.get("operation")=="remove_from_defaults":
                reason="removal_not_positive_reference"
            elif row.get("operation") not in ("replace_list","append_to_defaults","prepend_to_defaults"):
                reason="unsupported_operation"
            else:
                reason=None
            observation_hash=digest({"channel":"configuration","observation":row})
            key=digest([observation_hash,value])
            member={"observation_sha256":observation_hash,"path":row["path"],
                    "line":row.get("line"),"scope":row.get("scope"),
                    "operation":row.get("operation"),"raw_method":value,
                    "canonical_method":canonical}
            if reason:
                unresolved[key]={**member,"reason":reason}
            else:
                by_method.setdefault(canonical,{})[key]=member
    groups=[]
    for name,members in sorted(by_method.items()):
        rows=[members[k] for k in sorted(members)]
        groups.append({**definition(name),"construction_id":"ssh-hybrid-"+digest(name),
                       "observations":rows,"declaration_count":len({r["observation_sha256"] for r in rows}),
                       "distinct_reported_paths":len({r["path"] for r in rows}),
                       "operational_usage":"not_verified","effective_configuration":"not_verified",
                       "negotiation":"not_verified","deployment_count":None,
                       "migration_completed":None,"migration_required":None})
    pending=[unresolved[k] for k in sorted(unresolved)]
    return {"format":"qryptoe-pcde-hybrid-identity/0.1",
            "registry_blob_sha1":REGISTRY_BLOB,"cbom_sha256":digest(bom),
            "evidence_sha256":digest(evidence),"identifier_reconciliation_sha256":digest(prior),
            "construction_count":len(groups),"constructions":groups,"unresolved":pending,
            "unresolved_reason_counts":dict(sorted(Counter(x["reason"] for x in pending).items())),
            "new_independent_asset_count":0,"dependency_edges_inferred":0,
            "approved_tasks":[],"forecast":None,
            "limitations":["Finite protocol definitions, not registry conformance for full constructions.",
                           "Constituents are definition metadata, not separately detected or deployed assets.",
                           "Alias and duplicate handling preserves declarations; does not evaluate effective settings.",
                           "No negotiation, implementation assurance, operational use or completed migration established.",
                           "Trusted local evidence is not authenticated."]}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("bom",type=Path)
    p.add_argument("evidence",type=Path)
    p.add_argument("--output",required=True,type=Path)
    a=p.parse_args()
    try:
        require(a.output.resolve() not in (a.bom.resolve(),a.evidence.resolve()),"Output must be distinct")
        result=hybrid_identity(read_document(a.bom),read_document(a.evidence))
        write_private_json(a.output,result)
    except (ValueError,OSError,TypeError,KeyError,RecursionError,ImportError) as exc:
        print("Hybrid identity error: "+type(exc).__name__,file=sys.stderr)
        return 2
    print(json.dumps({"construction_count":result["construction_count"],
                      "unresolved_reason_counts":result["unresolved_reason_counts"]}))
    return 0


if __name__=="__main__":
    raise SystemExit(main())
