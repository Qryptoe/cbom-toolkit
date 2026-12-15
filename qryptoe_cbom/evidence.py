"""Opt-in provenance and unverified exact-name candidates; no classification changes."""
from copy import deepcopy
from .exposure import OIDS, PQC, CLASSICAL, EXPECTED_PRIMITIVE

# Exact display-name candidates only; not an identifier registry or an alias resolver.
_NAMES = {name.casefold(): (name, None) for name in (
    "RSA", "ECDSA", "ECDH", "DSA", "DH", "X25519", "X448", "EdDSA",
    "AES", "ChaCha20", "HMAC", "SHA-256", "SHA-384", "SHA-512", "SHA3",
    "ML-KEM", "ML-DSA", "SLH-DSA")}
_NAMES.update({"ed25519": ("EdDSA", None), "diffie-hellman": ("DH", None)})
for family, parameters in PQC.items():
    for parameter in parameters:
        _NAMES[f"{family}-{parameter}".casefold()] = (family, parameter)
# No legacy Kyber/Dilithium equivalence, substring matching or guessed key sizes.

def name_candidate(asset):
    """Candidate identity based solely on an exact display name; never promotes exposure."""
    if asset["asset_type"] != "algorithm":
        return {"status": "not_applicable", "operational_usage": "not_verified"}
    match = _NAMES.get(asset["name"].casefold())
    if match is None:
        return {"status": "no_exact_name_match", "operational_usage": "not_verified"}
    family, parameter = match
    conflicts = []
    reported_family = asset["algorithm_family"]
    reported_parameter = asset["parameter_set"]
    oid = asset["oid"]
    level = asset["reported_quantum_security_level"]
    if reported_family is not None and reported_family != family:
        conflicts.append("name_reported_family_disagreement")
    if parameter is not None and reported_parameter is not None and reported_parameter != parameter:
        conflicts.append("name_reported_parameter_disagreement")
    identity = OIDS.get(oid) if isinstance(oid, str) else None
    if identity and (identity[0] != family or
                     (parameter is not None and identity[1] is not None and identity[1] != parameter)):
        conflicts.append("name_oid_disagreement")
    primitive = EXPECTED_PRIMITIVE.get(family)
    if primitive and asset["primitive"] is not None and primitive != asset["primitive"]:
        conflicts.append("name_primitive_disagreement")
    if asset["primitive"] == "combiner":
        conflicts.append("name_combiner_disagreement")
    if family in CLASSICAL and level is not None and level > 0:
        conflicts.append("name_positive_level_disagreement")
    category = PQC.get(family, {}).get(parameter)
    if category is not None and level is not None and category != level:
        conflicts.append("name_level_disagreement")
    return {"status": "candidate_conflict" if conflicts else "unverified_name_candidate",
            "candidate_family": family, "candidate_parameter_set": parameter,
            "basis": "exact_case_insensitive_display_name", "disagreements": conflicts,
            "operational_usage": "not_verified"}

def producer_evidence(component, pointer, include_values=False):
    """Counts by default; raw values only on explicit opt-in. No verification implied."""
    evidence = component.get("evidence", {})
    props = component.get("properties", [])
    evidence_object = isinstance(evidence, dict)
    occurrences = evidence.get("occurrences", []) if evidence_object else None
    result = {"source_pointer": pointer,
              "status": "producer_reported_not_verified",
              "operational_usage": "not_verified",
              "evidence_field_present": "evidence" in component,
              "properties_field_present": "properties" in component,
              "occurrence_count": len(occurrences) if isinstance(occurrences, list) else None,
              "property_count": len(props) if isinstance(props, list) else None,
              "values_included": include_values}
    if include_values:
        # Preserve input data as-is, including unknown fields; never execute or interpret it.
        result["reported_values"] = {key: deepcopy(component[key]) for key in
                                     ("evidence", "properties", "cryptoProperties") if key in component}
    return result

def document_evidence(bom, include_values=False):
    metadata = bom.get("metadata", {})
    result = {"status": "producer_reported_not_verified",
              "values_included": include_values,
              "metadata_fields_present": [k for k in ("timestamp", "tools", "component") if k in metadata],
              "serial_number_present": "serialNumber" in bom,
              "limitations": "No authentication, provenance signature verification or operational-use confirmation."}
    if include_values:
        result["reported_values"] = {
            "document": {k: deepcopy(bom[k]) for k in ("serialNumber", "version") if k in bom},
            "metadata": {k: deepcopy(metadata[k]) for k in ("timestamp", "tools") if k in metadata}}
    return result
