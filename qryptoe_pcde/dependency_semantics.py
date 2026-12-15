"""Separate document graph semantics from protocol definitions and migration work.

Trusted local PCDE exports only. No runtime verification, graph completion,
transitive dependency inference or implicit migration prerequisites.
"""
import argparse
from collections import Counter
import json
from pathlib import Path
import sys

from qryptoe_cbom.input import read_document
from .evidence_classification import require
from .hybrid_identity import hybrid_identity
from .private_io import write_private_json
from .readiness import digest
from .engine import MAX_FINDINGS

FIELDS=("dependsOn","provides")


def field_state(entry,field):
    if entry is None:
        return "entry_not_reported"
    if field not in entry:
        return "field_not_reported"
    return "targets_reported" if entry[field] else "explicit_empty"


def dependency_semantics(bom,evidence):
    # R3/R4/R5 already validate schema, local evidence binding and flat refs.
    hybrids=hybrid_identity(bom,evidence)
    require(not bom.get("services"),"Services outside flat PCDE relationship scope")
    nodes={c["bom-ref"]:c for c in bom["components"]}
    entries={e["ref"]:e for e in bom.get("dependencies",[])}
    require(len(entries)==len(bom.get("dependencies",[])),"Duplicate dependency entry")
    require(len(nodes)+len(entries)<=MAX_FINDINGS*2,"Relationship node limit exceeded")
    states=[]
    edges=[]
    missing=set()
    counts={field:Counter() for field in FIELDS}
    for source in sorted(set(nodes)|set(entries)):
        entry=entries.get(source)
        if source not in nodes:
            missing.add(source)
        row={"ref":source,"ref_status":"resolved" if source in nodes else "unresolved",
             "operational_dependencies":"not_verified"}
        for field in FIELDS:
            state=field_state(entry,field)
            row[field+"_state"]=state
            counts[field][state]+=1
            targets=[] if entry is None else entry.get(field,[])
            row[field+"_targets"]=sorted(targets)
            for target in sorted(targets):
                require(len(edges)<MAX_FINDINGS*4,"Relationship edge limit exceeded")
                if target not in nodes:
                    missing.add(target)
                edges.append({"source":source,"target":target,"relation":field,
                              "provenance":"reported_cbom_dependency_entry",
                              "reference_resolution":"resolved" if source in nodes and target in nodes else "unresolved",
                              "operational_usage":"not_verified","migration_prerequisite":"not_established"})
        states.append(row)

    # Typed certificate references are not dependsOn or provides.
    associations=[]
    for source,component in sorted(nodes.items()):
        crypto=component.get("cryptoProperties",{})
        if crypto.get("assetType")!="certificate":
            continue
        for relation in crypto.get("certificateProperties",{}).get("relatedCryptographicAssets",[]):
            target=relation["ref"]
            require(len(associations)<MAX_FINDINGS*4,"Association limit exceeded")
            if target not in nodes:
                missing.add(target)
            associations.append({"source":source,"target":target,"relation":relation["type"],
                                 "provenance":"reported_certificate_related_asset",
                                 "reference_resolution":"resolved" if target in nodes else "unresolved",
                                 "operational_usage":"not_verified","migration_prerequisite":"not_established"})
    associations.sort(key=lambda row:(row["source"],row["target"],row["relation"]))
    definitions=[]
    for construction in hybrids["constructions"]:
        for member in construction["constituents"]:
            definitions.append({"construction_id":construction["construction_id"],
                                "method":construction["method"],"role":member["role"],
                                "identifier":member["name"],"registry_family":member["registry_family"],
                                "provenance":"protocol_definition_not_independent_observation",
                                "definition_source":construction["definition_source"],
                                "deployed_component_ref":None,
                                "migration_prerequisite":"not_established"})
    return {"format":"qryptoe-pcde-dependency-semantics/0.1",
            "cbom_sha256":digest(bom),"evidence_sha256":digest(evidence),
            "hybrid_identity_sha256":digest(hybrids),
            "document_dependency_collection":"not_reported" if "dependencies" not in bom
                else "explicit_empty" if not bom["dependencies"] else "entries_reported",
            "graph_completeness":"not_established",
            "node_states":states,"field_state_counts":{k:dict(sorted(v.items())) for k,v in counts.items()},
            "reported_edges":edges,"reported_edge_counts":dict(sorted(Counter(e["relation"] for e in edges).items())),
            "reported_certificate_associations":associations,
            "protocol_definition_relationships":definitions,"unresolved_refs":sorted(missing),
            "operational_dependency_edges_verified":0,"migration_prerequisites_inferred":0,
            "approved_tasks":[],"forecast":None,
            "limitations":["Only flat PCDE component references and bound local sidecar supported.",
                           "Absent entry, omitted field and explicit empty array are distinct document states.",
                           "Reported dependsOn and provides are distinct; neither establishes runtime use.",
                           "Certificate associations and protocol definition roles are not dependency edges.",
                           "No transitive paths, graph completeness, operational assurance or migration prerequisites inferred.",
                           "Digest binding is not authenticated provenance."]}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("bom",type=Path)
    p.add_argument("evidence",type=Path)
    p.add_argument("--output",required=True,type=Path)
    a=p.parse_args()
    try:
        require(a.output.resolve() not in (a.bom.resolve(),a.evidence.resolve()),"Output must be distinct")
        result=dependency_semantics(read_document(a.bom),read_document(a.evidence))
        write_private_json(a.output,result)
    except (ValueError,OSError,TypeError,KeyError,RecursionError,ImportError) as exc:
        print("Dependency semantics error: "+type(exc).__name__,file=sys.stderr)
        return 2
    print(json.dumps({"reported_edge_counts":result["reported_edge_counts"],
                      "unresolved_refs":len(result["unresolved_refs"])}))
    return 0


if __name__=="__main__":
    raise SystemExit(main())
