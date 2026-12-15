"""Conservative algorithm identification and evidence-gap reporting."""
from collections import Counter

CLASSICAL = {"RSA", "RSASSA-PKCS1", "RSASSA-PSS", "RSAES-OAEP", "RSAES-PKCS1",
             "ECDSA", "ECDH", "EdDSA", "DSA", "DH", "X25519", "X448"}
SYMMETRIC = {"AES", "ChaCha20", "HMAC", "SHA-256", "SHA-384", "SHA-512", "SHA3"}
PQC = {"ML-KEM": {"512": 1, "768": 3, "1024": 5},
       "ML-DSA": {"44": 2, "65": 3, "87": 5}}
EXPECTED_PRIMITIVE = {"ML-KEM": "kem", "ML-DSA": "signature", "RSASSA-PKCS1": "signature",
                      "RSASSA-PSS": "signature", "RSAES-OAEP": "pke", "RSAES-PKCS1": "pke",
                      "ECDSA": "signature", "ECDH": "key-agree"}
# Only exact standardized identifiers. An OID identifies an algorithm, not its implementation.
OIDS = {
    "2.16.840.1.101.3.4.4.1": ("ML-KEM", "512"),
    "2.16.840.1.101.3.4.4.2": ("ML-KEM", "768"),
    "2.16.840.1.101.3.4.4.3": ("ML-KEM", "1024"),
    "2.16.840.1.101.3.4.3.17": ("ML-DSA", "44"),
    "2.16.840.1.101.3.4.3.18": ("ML-DSA", "65"),
    "2.16.840.1.101.3.4.3.19": ("ML-DSA", "87"),
    "1.2.840.113549.1.1.1": ("RSA", None),
    "1.2.840.113549.1.1.10": ("RSASSA-PSS", None),
}
TRANSITION = "https://csrc.nist.gov/pubs/ir/8547/final"
STANDARDS = {"ML-KEM": "https://csrc.nist.gov/pubs/fips/203/final",
             "ML-DSA": "https://csrc.nist.gov/pubs/fips/204/final",
             "SLH-DSA": "https://csrc.nist.gov/pubs/fips/205/final"}

def classify(asset):
    family = asset["algorithm_family"]
    params = asset["parameter_set"]
    primitive = asset["primitive"]
    level = asset["reported_quantum_security_level"]
    oid = asset["oid"]
    issues = []
    sources = []
    if asset["asset_type"] != "algorithm":
        return {"classification": "non_algorithm_review", "identified_family": None,
                "identified_parameter_set": None, "issues": ["asset requires separate contextual assessment"],
                "sources": [], "assurance": "inventory_only"}
    identity = OIDS.get(oid) if isinstance(oid, str) else None
    if identity:
        of, op = identity
        if family is not None and family != of:
            issues.append("family_oid_conflict")
        else:
            family = of
        if op is not None:
            if params is not None and params != op:
                issues.append("parameter_oid_conflict")
            else:
                params = op
    if not isinstance(family, str):
        family = None
    if not isinstance(params, str):
        params = None
    expected = EXPECTED_PRIMITIVE.get(family)
    if expected and primitive is not None and primitive != expected:
        issues.append("primitive_family_conflict")
    if primitive == "combiner":
        category = "combiner_review"
        if family in CLASSICAL or family in PQC or family in STANDARDS:
            issues.append("combiner_family_conflict")
    elif family in CLASSICAL:
        category = "classical_public_key_exposure"
        sources.append(TRANSITION)
        if level is not None and level > 0:
            issues.append("classical_positive_level_conflict")
    elif family in PQC:
        sources.append(STANDARDS[family])
        expected_level = PQC[family].get(params)
        if expected_level is None:
            category = "pqc_parameter_review"
            issues.append("missing_or_unrecognized_parameter_set")
        else:
            category = "standardized_pqc_identifier"
            if level is not None and level != expected_level:
                issues.append("reported_level_parameter_conflict")
    elif family == "SLH-DSA":
        category = "pqc_parameter_review"
        sources.append(STANDARDS[family])
        issues.append("parameter_mapping_not_implemented")
    elif family in SYMMETRIC:
        category = "symmetric_or_hash_review"
        sources.append(TRANSITION)
        issues.append("strength_and_usage_require_review")
    else:
        category = "unclassified"
        issues.append("recognized_identifier_missing")
    if level is None:
        issues.append("security_level_not_reported")
    if level == 6:
        issues.append("schema_value_6_not_a_nist_category_1_to_5")
    if any("conflict" in issue for issue in issues):
        category = "conflicting_evidence"
    return {"classification": category, "identified_family": family,
            "identified_parameter_set": params, "issues": issues,
            "sources": sorted(set(sources)), "assurance": "inventory_only"}

def add_exposure(bom, assets):
    for asset in assets:
        asset["exposure"] = classify(asset)
    index = {a["bom_ref"]: a for a in assets if isinstance(a["bom_ref"], str)}
    deps = {d["ref"]: d for d in bom.get("dependencies", [])}
    for asset in assets:
        exposure = asset["exposure"]
        if exposure["classification"] != "combiner_review":
            continue
        refs = deps.get(asset["bom_ref"], {}).get("dependsOn", []) if isinstance(asset["bom_ref"], str) else []
        parts = [{"ref": ref, "classification": index[ref]["exposure"]["classification"]
                  if ref in index else "unresolved_or_noncrypto"} for ref in sorted(refs)]
        categories = {part["classification"] for part in parts}
        exposure["reported_members"] = parts
        if {"classical_public_key_exposure", "standardized_pqc_identifier"} <= categories:
            exposure["classification"] = "reported_mixed_combiner_review"
        exposure["issues"].append("combiner_security_and_negotiation_not_verified")
    return dict(sorted(Counter(a["exposure"]["classification"] for a in assets).items()))
