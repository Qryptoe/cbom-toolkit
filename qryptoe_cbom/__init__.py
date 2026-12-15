"""Local structural inspection of CycloneDX CBOM documents."""
from collections import Counter
from .graph import dependency_report
from .exposure import add_exposure
from .evidence import producer_evidence, document_evidence, name_candidate

def inspect_bom(bom, *, evidence_summary=False, include_evidence=False, name_candidates=False):
    if not isinstance(bom, dict) or bom.get("bomFormat") != "CycloneDX":
        raise ValueError("Expected a CycloneDX JSON object")
    if bom.get("specVersion") not in ("1.6", "1.7"):
        raise ValueError("Supported specification versions: 1.6 and 1.7")
    assets = []
    def visit(component, pointer):
        if not isinstance(component, dict):
            raise ValueError("Component must be an object")
        if component.get("type") == "cryptographic-asset":
            name = component.get("name")
            props = component.get("cryptoProperties")
            if not isinstance(name, str) or not name or not isinstance(props, dict):
                raise ValueError("Cryptographic asset requires name and cryptoProperties")
            kind = props.get("assetType")
            if kind not in ("algorithm", "certificate", "protocol", "related-crypto-material"):
                raise ValueError("Missing or unsupported cryptographic asset type")
            alg = props.get("algorithmProperties", {})
            if not isinstance(alg, dict):
                raise ValueError("algorithmProperties must be an object")
            level = alg.get("nistQuantumSecurityLevel")
            if level is not None and (type(level) is not int or level not in range(7)):
                raise ValueError("Invalid recorded NIST quantum security level")
            assets.append({
                "name": name, "bom_ref": component.get("bom-ref"),
                "asset_type": kind, "algorithm_family": alg.get("algorithmFamily"),
                "parameter_set": alg.get("parameterSetIdentifier"),
                "primitive": alg.get("primitive"),
                "oid": props.get("oid"),
                "reported_quantum_security_level": level,
                "review_status": "level_not_reported" if level is None else
                    "reported_level_zero" if level == 0 else "reported_positive_level",
            })
            if evidence_summary or include_evidence:
                assets[-1]["producer_evidence"] = producer_evidence(component, pointer, include_evidence)
        visit_list(component.get("components", []), pointer + "/components")
    def visit_list(components, pointer):
        if not isinstance(components, list):
            raise ValueError("components must be an array")
        for index, component in enumerate(components):
            visit(component, pointer + "/" + str(index))
    metadata = bom.get("metadata", {})
    if not isinstance(metadata, dict):
        raise ValueError("metadata must be an object")
    if "component" in metadata:
        visit(metadata["component"], "/metadata/component")
    visit_list(bom.get("components", []), "/components")
    # Validate graph structure before resolving combiner members.
    dependency_report(bom, assets)
    exposure_counts = add_exposure(bom, assets)
    if name_candidates:
        for asset in assets:
            asset["name_candidate"] = name_candidate(asset)
    result = {"spec_version": bom["specVersion"], "asset_count": len(assets),
            "review_counts": dict(sorted(Counter(a["review_status"] for a in assets).items())),
            "assets": assets,
            "exposure_counts": exposure_counts,
            "dependency_analysis": dependency_report(bom, assets),
            "limitations": "Reported values are not independently verified; absence is not proof of safety."}

    if evidence_summary or include_evidence:
        result["producer_evidence"] = document_evidence(bom, include_evidence)
    return result
