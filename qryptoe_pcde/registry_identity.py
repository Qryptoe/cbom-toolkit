"""Finite, pinned registry naming candidates for lexical source references.

No generic registry grammar, semantic promotion, OID or category inference.
"""
PROFILE = "cyclonedx-registry-candidate/0.1"
REGISTRY_RELEASE = "1.7.2"
REGISTRY_BLOB = "5e0d204800b1c48e68238b33a887733b6a140705"
# detector, raw label -> family, variant, primitive, parameter, status
ROWS = {
    ("rsa", "RSA"): (None, None, None, None, "ambiguous_family"),
    ("rsa", "RSA-PSS"): ("RSASSA-PSS", "RSA-PSS", "signature", None, "named_variant"),
    ("elliptic_curve", "ECDSA"): ("ECDSA", "ECDSA", "signature", None, "named_variant"),
    ("elliptic_curve", "ECDH"): ("ECDH", "ECDH", "key-agree", None, "named_variant"),
    ("curve25519", "Ed25519"): ("EdDSA", "Ed25519", "signature", None, "named_variant"),
    ("curve25519", "X25519"): ("ECDH", "x25519", "key-agree", None, "named_variant"),
    ("block_cipher", "AES"): ("AES", None, None, None, "family_only"),
    ("block_cipher", "3DES"): ("3DES", "3DES", "block-cipher", None, "named_variant"),
    ("hash", "SHA-256"): ("SHA-2", "SHA-256", "hash", None, "named_variant"),
    ("hash", "MD5"): ("MD5", "MD5", "hash", None, "named_variant"),
    ("ml_kem", "ML-KEM"): ("ML-KEM", None, "kem", None, "family_only"),
    ("ml_kem", "ML-KEM-768"): ("ML-KEM", "ML-KEM-768", "kem", "768", "named_variant"),
    ("ml_dsa", "ML-DSA"): ("ML-DSA", None, "signature", None, "family_only"),
    ("ml_dsa", "ML-DSA-65"): ("ML-DSA", "ML-DSA-65", "signature", "65", "named_variant"),
    ("hash_signature", "SLH-DSA"): ("SLH-DSA", None, "signature", None, "family_only"),
    ("protocol", "TLS"): (None, None, None, None, "non_algorithm"),
    ("protocol", "SSH"): (None, None, None, None, "non_algorithm"),
    ("certificate", "X.509"): (None, None, None, None, "non_algorithm"),
}


def candidate(detector, label):
    """Return a fresh mapping, exact pair matching only; unknown fails closed."""
    family, variant, primitive, parameter, status = ROWS.get(
        (detector, label), (None, None, None, None, "unmapped"))
    return {"profile": PROFILE, "registry_release": REGISTRY_RELEASE,
            "registry_blob_sha1": REGISTRY_BLOB, "source_label": label,
            "source_detector": detector, "family": family, "variant": variant,
            "primitive": primitive, "parameter_set_identifier": parameter,
            "status": status, "operational_usage": "not_verified"}


def naming_fields(detector, label):
    record = candidate(detector, label)
    if record["status"] == "non_algorithm":
        return label + " (source reference)", []
    # Candidate metadata in custom properties, not authoritative algorithm fields.
    fields = {"registry_profile": PROFILE, "registry_blob_sha1": REGISTRY_BLOB,
              "registry_mapping_status": record["status"], "registry_source_label": label}
    for key in ("family", "variant", "primitive", "parameter_set_identifier"):
        if record[key] is not None:
            fields["registry_candidate_" + key] = record[key]
    name = record["variant"] or record["family"] or label + " (source reference)"
    return name, [{"name": "qryptoe:pcde:"+key, "value": value} for key,value in fields.items()]
