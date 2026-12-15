"""Bound cross-channel identifier groups, not deployed-asset correlation."""
import argparse
from collections import Counter
import json
from pathlib import Path
import re
import sys

from qryptoe_cbom.input import read_document
from .evidence_classification import classify_evidence, require
from .export import ref, canonical, occurrence
from .private_io import write_private_json
from .readiness import digest
from .registry_identity import candidate, REGISTRY_BLOB
from .engine import MAX_FINDINGS

# Finite mappings; no inference from generic EC/RSA or certificate signature OID.
PUBLIC_KEYS={"Ed25519":("curve25519","Ed25519"),"X25519":("curve25519","X25519")}
SSH_NAMES={
    ("HostKeyAlgorithms","ssh-ed25519"):("Ed25519","configured_host_key_algorithm"),
    ("KexAlgorithms","curve25519-sha256"):("X25519","configured_kex_algorithm_member"),
    ("KexAlgorithms","curve25519-sha256@libssh.org"):("X25519","configured_kex_algorithm_member"),
}
HEX64=re.compile(r"[0-9a-f]{64}")


def reconcile_identifiers(bom,evidence):
    view=classify_evidence(bom,evidence)
    components={c["bom-ref"]:c for c in bom["components"]}
    groups={}
    unresolved={}
    count=0

    def record(row,channel,refs,relation,identity=None,reason=None,value=None):
        nonlocal count
        count+=1
        require(count<=MAX_FINDINGS*4,"Identity reconciliation limit exceeded")
        # A certificate observation can be attached to both certificate and key.
        # Deduplicate the observation, preserving every referencing component.
        h=digest({"channel":channel,"observation":row,"relation":relation,"configuration_value":value})
        member={"observation_sha256":digest({"channel":channel,"observation":row}),
                "channel":channel,"path":row["path"],"line":row.get("line"),
                "relation":relation,"configuration_value":value,
                "component_refs":sorted(set(refs))}
        if reason is not None:
            target=unresolved
            member["reason"]=reason
        else:
            key=(identity["family"],identity["variant"],identity["parameter_set_identifier"])
            target=groups.setdefault(key,{})
        if h in target:
            previous=target[h]
            previous["component_refs"]=sorted(set(previous["component_refs"]+member["component_refs"]))
        else:
            target[h]=member

    for classified in view["components"]:
        key=classified["bom_ref"]
        component=components[key]
        for entry in evidence["by_bom_ref"][key]:
            channel,row=entry["channel"],entry["observation"]
            if channel=="token":
                identity=classified["registry_identity"]
                if identity and identity["status"]=="named_variant" and not classified["identity_issues"]:
                    record(row,channel,[key],"lexical_algorithm_reference",identity=identity)
                else:
                    reason=("identity_conflict_or_mixed_evidence" if classified["identity_issues"]
                            else "no_exact_registry_variant")
                    record(row,channel,[key],"lexical_reference",reason=reason)
            elif channel=="public_object":
                require(row.get("status")=="parsed_public_object_not_operationally_verified",
                        "Unsupported public object status")
                fingerprint=row.get("spki_sha256")
                cert=row.get("certificate_sha256")
                refs=set()
                if isinstance(fingerprint,str) and HEX64.fullmatch(fingerprint):
                    refs.add(ref("spki",fingerprint))
                if row.get("asset_type")=="certificate" and isinstance(cert,str) and HEX64.fullmatch(cert):
                    refs.add(ref("certificate",cert))
                require(key in refs,"Public object reference mismatch")
                require(canonical(occurrence(row)) in
                        {canonical(x) for x in component.get("evidence",{}).get("occurrences",[])},
                        "Public object occurrence mismatch")
                family=row.get("public_key_family")
                if (family in PUBLIC_KEYS and fingerprint and row.get("parameter_set")==family):
                    identity=candidate(*PUBLIC_KEYS[family])
                    record(row,channel,[key],"reported_subject_public_key_identity",identity=identity)
                else:
                    record(row,channel,[key],"reported_public_object",reason="no_exact_supported_public_key_variant")
            else:
                # Library identity cannot establish an algorithm. Configuration
                # normally appears in the unexported observation collection.
                record(row,channel,[key],"reported_non_algorithm_evidence",
                       reason="no_supported_exact_algorithm_relationship")

    for entry in evidence["unexported_observations"]:
        channel,row=entry["channel"],entry["observation"]
        if channel!="configuration":
            record(row,channel,[],"unexported_reference",reason="no_supported_exact_algorithm_relationship")
            continue
        require(row.get("status")=="configuration_declaration_not_effective_verified"
                and row.get("operational_use")=="not_verified","Unsupported configuration status")
        values=row.get("recognized_values")
        require(isinstance(values,list) and 0<len(values)<=128 and all(isinstance(v,str) for v in values),
                "Invalid configuration values")
        for value in sorted(set(values)):
            mapping=SSH_NAMES.get((row.get("directive"),value))
            if row.get("operation")=="remove_from_defaults":
                record(row,channel,[],"configuration_removal",reason="removal_not_positive_reference",value=value)
            elif (mapping and row.get("detector")=="openssh_server_config" and row.get("protocol")=="ssh"
                  and row.get("operation") in ("replace_list","append_to_defaults","prepend_to_defaults")):
                label,relation=mapping
                record(row,channel,[],relation,identity=candidate(*PUBLIC_KEYS[label]),value=value)
            else:
                record(row,channel,[],"configuration_declaration",
                       reason="unsupported_or_composite_configuration_identity",value=value)

    results=[]
    for key,members in sorted(groups.items(),key=lambda item:canonical(item[0])):
        rows=[members[h] for h in sorted(members)]
        channels=sorted({r["channel"] for r in rows})
        results.append({"family":key[0],"variant":key[1],"parameter_set_identifier":key[2],
                        "group_id":"registry-identity-"+digest(list(key)),
                        "members":rows,"member_count":len(rows),"channels":channels,
                        "cross_channel_identifier_agreement":len(channels)>1,
                        "distinct_reported_paths":len({r["path"] for r in rows}),
                        "independent_verification":"not_established",
                        "same_deployed_asset":"not_established","operational_usage":"not_verified",
                        "migration_required":None})
    pending=[unresolved[h] for h in sorted(unresolved)]
    return {"format":"qryptoe-pcde-identifier-reconciliation/0.1",
            "registry_blob_sha1":REGISTRY_BLOB,"cbom_sha256":digest(bom),
            "evidence_sha256":digest(evidence),"classification_sha256":digest(view),
            "group_count":len(results),"groups":results,
            "cross_channel_group_count":sum(g["cross_channel_identifier_agreement"] for g in results),
            "unresolved":pending,"unresolved_reason_counts":dict(sorted(Counter(r["reason"] for r in pending).items())),
            "dependency_edges_inferred":0,"approved_tasks":[],"forecast":None,
            "limitations":["Identifier agreement only, not deployed-asset identity.",
                           "Duplicate observations may share a common source; independence is not established.",
                           "Reported subject public key is distinct from certificate signature algorithm.",
                           "Static configuration is not effective configuration or negotiation.",
                           "Finite mappings and unauthenticated bound local evidence only."]}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("bom",type=Path)
    p.add_argument("evidence",type=Path)
    p.add_argument("--output",required=True,type=Path)
    a=p.parse_args()
    try:
        require(a.output.resolve() not in (a.bom.resolve(),a.evidence.resolve()),"Output must be distinct")
        result=reconcile_identifiers(read_document(a.bom),read_document(a.evidence))
        write_private_json(a.output,result)
    except (ValueError,OSError,TypeError,KeyError,RecursionError,ImportError) as exc:
        print("Identifier reconciliation error: "+type(exc).__name__,file=sys.stderr)
        return 2
    print(json.dumps({"group_count":result["group_count"],"cross_channel_group_count":result["cross_channel_group_count"]}))
    return 0


if __name__=="__main__":
    raise SystemExit(main())
