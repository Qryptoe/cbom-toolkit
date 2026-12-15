"""Conservative evidence reconciliation and CycloneDX 1.7 export."""
import argparse
import hashlib
import json
import sys
from time import perf_counter_ns
from pathlib import Path
from .private_io import write_private_json_pair
from qryptoe_cbom.schema import validate_bom
from qryptoe_cbom import inspect_bom
from .engine import scan, MAX_FINDINGS
from .structured import scan_structured
from .dependencies import scan_dependencies
from .registry_identity import naming_fields, PROFILE, REGISTRY_BLOB

def canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(",", ":"), allow_nan=False)

def ref(kind, identity):
    return "pcde:" + kind + ":" + hashlib.sha256(canonical(identity).encode("ascii")).hexdigest()

def prop(name, value):
    return {"name": "qryptoe:pcde:" + name, "value": str(value)}

def occurrence(row):
    result = {"location": row["path"]}
    if row.get("line") is not None:
        result["line"] = row["line"]
    return result

def reconcile(tokens, objects, libraries, timings=None, *, optimize_tokens=True, configuration_report=None, registry_names=False):
    """Accept internal scanner reports from the same authorized stable root."""
    start = perf_counter_ns()
    channels = {"token": tokens, "public_object": objects, "library": libraries}
    expected = {"token": "qryptoe-pcde-observations/0.1",
                "public_object": "qryptoe-pcde-public-object-observations/0.1",
                "library": "qryptoe-pcde-library-observations/0.1"}
    if configuration_report is not None:
        channels['configuration'] = configuration_report
        expected['configuration'] = 'qryptoe-pcde-configuration-observations/0.1'
    if any(report.get("format") != expected[channel] for channel, report in channels.items()):
        raise ValueError("Unexpected discovery format")
    components, evidence, unexported = {}, {}, []
    def add(kind, identity, component, channel, row):
        key = ref(kind, identity)
        component = {"bom-ref": key, **component}
        if key in components and components[key] != component:
            raise ValueError("Conflicting metadata for same object identity")
        components[key] = component
        # Preserve exact observations while removing byte-identical duplicates.
        evidence.setdefault(key, {})[canonical([channel, row])] = {"channel": channel, "observation": row}
        return key

    token_refs = {}
    for row in tokens["observations"]:
        label = row["label"]
        if row["detector"] == "certificate":
            # A certificate-name token is not a certificate object.
            unexported.append({"channel": "token", "observation": row, "reason": "certificate_reference_only"})
            continue
        identity = (row["detector"], label)
        if optimize_tokens and identity in token_refs:
            key = token_refs[identity]
            evidence[key][canonical(["token", row])] = {"channel": "token", "observation": row}
            continue
        if row["detector"] == "protocol":
            crypto = {"assetType": "protocol", "protocolProperties": {"type": label.lower()}}
        else:
            # Do not synthesize family/OID/parameter/security-category evidence from a token.
            crypto = {"assetType": "algorithm"}
        name = label + " (source reference)"
        properties = [prop("evidence_status", "source_reference_not_verified")]
        if registry_names and row["detector"] != "protocol":
            name, candidates = naming_fields(row["detector"], label)
            properties.extend(candidates)
        key = add("token", [row["detector"], label],
                  {"type": "cryptographic-asset", "name": name,
                   "cryptoProperties": crypto, "properties": properties},
                  "token", row)
        if optimize_tokens:
            token_refs[identity] = key

    for row in objects["observations"]:
        cert = row["asset_type"] == "certificate"
        key_ref = None
        if row.get("spki_sha256"):
            key_props = {"type": "public-key", "id": row["spki_sha256"],
                         "format": "SubjectPublicKeyInfo"}
            if row.get("key_size_bits") is not None:
                key_props["size"] = row["key_size_bits"]
            props = [prop("evidence_status", "parsed_public_object_not_operationally_verified"),
                     prop("spki_sha256", row["spki_sha256"]),
                     prop("public_key_family", row["public_key_family"])]
            if row.get("parameter_set") is not None:
                props.append(prop("parameter_set", row["parameter_set"]))
            key_ref = add("spki", row["spki_sha256"],
                          {"type": "cryptographic-asset", "name": "Public key " + row["spki_sha256"][:12],
                           "cryptoProperties": {"assetType": "related-crypto-material",
                                                "relatedCryptoMaterialProperties": key_props},
                           "properties": props}, "public_object", row)
        if cert:
            # Full DER SHA-256 is not the schema's signature-excluding certificate fingerprint.
            cp = {"notValidBefore": row["not_before"], "notValidAfter": row["not_after"],
                  "certificateFormat": "X.509"}
            if key_ref is not None:
                cp["relatedCryptographicAssets"] = [{"type": "publicKey", "ref": key_ref}]
            add("certificate", row["certificate_sha256"],
                {"type": "cryptographic-asset", "name": "X.509 certificate " + row["certificate_sha256"][:12],
                 "cryptoProperties": {"assetType": "certificate", "certificateProperties": cp},
                 "properties": [prop("evidence_status", "parsed_public_object_not_operationally_verified"),
                                prop("certificate_der_sha256", row["certificate_sha256"]),
                                prop("signature_algorithm_oid", row["signature_algorithm_oid"]),
                                prop("subject_public_key_algorithm_oid", row["subject_public_key_algorithm_oid"]),
                                prop("trust_validation", "not_performed")]},
                "public_object", row)
        elif key_ref is None:
            raise ValueError("Public key missing fingerprint")

    for row in libraries["observations"]:
        # Each manifest/lock occurrence is a separate candidate, not a resolved package instance.
        identity = [row["detector"], row["path"], row["source_pointer"], row["package"]]
        component = {"type": "library", "name": row["package"],
                     "properties": [prop("evidence_status", row["status"]),
                                    prop("source_format", row["source_format"]),
                                    prop("scope", row["scope"]),
                                    prop("installation", "not_verified")]}
        if row.get("exact_version_reported") is not None:
            component["version"] = row["exact_version_reported"]
            component["properties"].append(prop("version_status", "reported_not_installed_verified"))
        add("library", identity, component, "library", row)

    if configuration_report is not None:
        for row in configuration_report['observations']:
            unexported.append({'channel':'configuration','observation':row,
                               'reason':'configuration_declaration_not_mapped_to_asset'})
    if len(components) > MAX_FINDINGS:
        raise ValueError("Component limit exceeded")
    for key, component in components.items():
        locations = {canonical(occurrence(item["observation"])): occurrence(item["observation"])
                     for item in evidence[key].values()}
        component["evidence"] = {"occurrences": [locations[k] for k in sorted(locations)]}
    bom = {"bomFormat": "CycloneDX", "specVersion": "1.7", "version": 1,
           "metadata": {"tools": {"components": [{"type": "application", "name": "Qryptoe PCDE research"}]},
                        "properties": [prop("scope", "limited_local_observations"),
                                       prop("operational_usage", "not_verified"),
                                       prop("dependency_graph", "not_established")]},
           "components": [components[k] for k in sorted(components)],
           "compositions": [{"aggregate": "incomplete"}]}
    if registry_names:
        bom['metadata']['properties'].extend([prop('registry_profile', PROFILE),
                                              prop('registry_blob_sha1', REGISTRY_BLOB)])
    # No dependsOn/provides entries without actual dependency evidence.
    mapped = perf_counter_ns()
    validation = validate_bom(bom)
    validated = perf_counter_ns()
    inspected = inspect_bom(bom)
    inspected_at = perf_counter_ns()
    sidecar = {"format": "qryptoe-pcde-evidence/0.1",
               "cbom_canonical_json_sha256": hashlib.sha256(canonical(bom).encode("ascii")).hexdigest(),
               "by_bom_ref": {k: [evidence[k][x] for x in sorted(evidence[k])] for k in sorted(evidence)},
               "unexported_observations": sorted(unexported, key=canonical),
               "coverage_gaps": {channel: report.get("coverage_gaps", report.get("skipped", []))
                                 for channel, report in channels.items()},
               "channel_observation_counts": {k: len(v["observations"]) for k, v in channels.items()},
               "component_count": len(components), "cryptographic_asset_count": inspected["asset_count"],
               "dependency_edge_count": inspected["dependency_analysis"]["dependency_edge_count"],
               "validation": validation,
               "limitations": "Local observations only; not an authenticated inventory or evidence of operational use."}
    if timings is not None:
        timings.update({"reconciliation_ns": mapped-start,
                        "schema_validation_ns": validated-mapped,
                        "consumer_analysis_ns": inspected_at-validated,
                        "sidecar_assembly_ns": perf_counter_ns()-inspected_at})
    return bom, sidecar

def discover(root, workers=2, mode="shared", cache_path=None, *, profile=False, validator_shadow=False, include_configuration=False, registry_names=False):
    start = perf_counter_ns()
    if include_configuration and mode != 'shared':
        raise ValueError('Configuration integration requires shared mode')
    if cache_path is not None and mode != "shared":
        raise ValueError("Cache requires shared mode")
    if mode == "shared":
        from .shared import discover_shared
        reports, metrics = discover_shared(root, workers, cache_path, include_configuration=include_configuration)
    elif mode == "independent":
        reports = (scan(root, "parallel" if workers > 1 else "serial", workers),
                   scan_structured(root), scan_dependencies(root))
        metrics = {"mode": mode, "inventory_passes": 3,
                   "read_attempts": sum(r["read_attempts"] for r in reports),
                   "bytes_read": sum(r["bytes_read"] for r in reports),
                   "workers_requested": workers}
    else:
        raise ValueError("Unknown discovery mode")
    discovered = perf_counter_ns()
    timings = {} if profile else None
    bom, evidence = reconcile(*reports[:3], timings=timings,
                              configuration_report=reports[3] if include_configuration else None,
                              registry_names=registry_names)
    evidence["discovery_metrics"] = metrics
    if validator_shadow:
        from .validator_shadow import check_shadow
        evidence["validator_shadow"] = check_shadow(bom)
    if timings is not None:
        timings["discovery_ns"] = discovered-start
        timings["total_ns"] = perf_counter_ns()-start
        evidence["pipeline_profile"] = timings
    return bom, evidence

def main():
    p = argparse.ArgumentParser(description="Experimental PCDE CycloneDX evidence export")
    p.add_argument("directory")
    p.add_argument("--output", required=True, type=Path)
    p.add_argument("--evidence-output", required=True, type=Path)
    p.add_argument("--workers", type=int, default=2)
    p.add_argument("--mode", choices=["shared", "independent"], default="shared")
    p.add_argument('--cache', type=Path, help='Trusted private incremental cache outside input root')
    p.add_argument('--profile', action='store_true', help='Include pipeline stage timings in evidence sidecar')
    p.add_argument('--validator-shadow', action='store_true', help='Research only: additionally require Rust validator agreement')
    p.add_argument('--include-configuration', action='store_true', help='Include experimental TLS/SSH configuration evidence in sidecar')
    p.add_argument('--registry-names', action='store_true', help='Opt-in pinned registry naming candidates; no operational-use inference')
    a = p.parse_args()
    try:
        root = Path(a.directory).resolve(strict=True)
        targets = [a.output.resolve(), a.evidence_output.resolve()]
        if targets[0] == targets[1] or any(x == root or root in x.parents for x in targets):
            raise ValueError("Use distinct output paths outside scan root")
        if a.cache is not None and a.cache.resolve() in targets:
            raise ValueError('Cache and output paths must be distinct')
        if any(x.exists() or x.is_symlink() for x in (a.output, a.evidence_output)):
            raise ValueError('Output already exists')
        bom, evidence = discover(a.directory, a.workers, a.mode, a.cache, profile=a.profile, validator_shadow=a.validator_shadow, include_configuration=a.include_configuration, registry_names=a.registry_names)
        # Exclusive creation: never overwrite existing output files.
        if any(x.exists() or x.is_symlink() for x in (a.output, a.evidence_output)):
            raise ValueError("Output already exists")
        write_private_json_pair(a.output, bom, a.evidence_output, evidence)
    except (ImportError, OSError, ValueError, RuntimeError, TypeError, RecursionError) as exc:
        print("Export error: " + type(exc).__name__, file=sys.stderr)
        return 2
    print(json.dumps({"components": evidence["component_count"],
                      "crypto_assets": evidence["cryptographic_asset_count"],
                      "dependency_edges": evidence["dependency_edge_count"],
                      "validation": evidence["validation"]["status"]}))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
