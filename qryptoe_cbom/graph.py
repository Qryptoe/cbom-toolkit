"""Dependency evidence analysis; no inference of runtime use or compliance."""
from collections import defaultdict, deque

def dependency_report(bom, assets):
    nodes = {}
    anonymous = 0
    def collect(items, nested):
        nonlocal anonymous
        if not isinstance(items, list):
            raise ValueError(f"{nested} must be an array")
        for item in items:
            if not isinstance(item, dict):
                raise ValueError("Graph entity must be an object")
            ref = item.get("bom-ref")
            if ref is None:
                anonymous += 1
            elif not isinstance(ref, str) or not ref:
                raise ValueError("Invalid bom-ref")
            elif ref in nodes:
                raise ValueError(f"Duplicate bom-ref: {ref}")
            else:
                nodes[ref] = {"name": item.get("name"), "kind": "service" if nested == "services" else item.get("type")}
            collect(item.get(nested, []), nested)
    metadata = bom.get("metadata", {})
    if "component" in metadata:
        collect([metadata["component"]], "components")
    collect(bom.get("components", []), "components")
    collect(bom.get("services", []), "services")
    entries = bom.get("dependencies", [])
    if not isinstance(entries, list):
        raise ValueError("dependencies must be an array")
    depends, provides, declared = set(), set(), set()
    depends_on_states = {}
    for entry in entries:
        if not isinstance(entry, dict) or not isinstance(entry.get("ref"), str) or not entry["ref"]:
            raise ValueError("Invalid dependency entry")
        source = entry["ref"]
        if source in declared:
            raise ValueError(f"Duplicate dependency entry: {source}")
        declared.add(source)
        for field, edges in (("dependsOn", depends), ("provides", provides)):
            refs = entry.get(field, [])
            if not isinstance(refs, list) or any(not isinstance(r, str) or not r for r in refs):
                raise ValueError(f"Invalid {field} references")
            if len(refs) != len(set(refs)):
                raise ValueError(f"Duplicate {field} reference")
            edges.update((source, target) for target in refs)
            if field == "dependsOn":
                depends_on_states[source] = (
                    "entry_reported_dependsOn_omitted" if field not in entry else
                    "reported_nonempty" if refs else "explicit_empty_dependsOn"
                )
    reverse = defaultdict(set)
    providers = defaultdict(set)
    unresolved = set()
    for source in declared:
        if source not in nodes:
            unresolved.add(source)
    for edges, index in ((depends, reverse), (provides, providers)):
        for source, target in edges:
            for ref in (source, target):
                if ref not in nodes:
                    unresolved.add(ref)
            # Do not infer paths through entities whose identity is unresolved.
            if source in nodes and target in nodes:
                index[target].add(source)
    def upstream(ref):
        seen = {ref}
        queue = deque([(ref, 0)])
        found = []
        while queue:
            current, distance = queue.popleft()
            for other in sorted(reverse[current]):
                if other not in seen:
                    seen.add(other)
                    found.append({"ref": other, "name": nodes[other]["name"], "distance": distance + 1})
                    queue.append((other, distance + 1))
        return sorted(found, key=lambda entry: (entry["distance"], entry["ref"]))
    review = []
    for asset in assets:
        if asset["review_status"] == "reported_positive_level" and asset.get("exposure", {}).get("classification", "standardized_pqc_identifier") == "standardized_pqc_identifier" and not asset.get("exposure", {}).get("issues"):
            continue
        ref = asset["bom_ref"]
        review.append({
            "asset_ref": ref, "asset_name": asset["name"], "reason": asset["review_status"],
            "exposure_classification": asset.get("exposure", {}).get("classification"),
            "graph_status": "no_bom_ref" if ref is None else
                "entry_reported" if ref in declared else "entry_not_reported",
            "reported_dependents": upstream(ref) if ref in nodes else [],
            "reported_providers": sorted(providers[ref]) if ref in nodes else [],
        })
    return {
        "dependency_edge_count": len(depends), "provides_edge_count": len(provides),
        "entities_with_bom_ref": len(nodes), "entities_without_bom_ref": anonymous,
        "unresolved_refs": sorted(unresolved),
        "entities_without_dependency_entry": sorted(set(nodes) - declared),
        "depends_on_field_states": [
            {"ref": ref, "state": depends_on_states.get(ref, "entry_not_reported")}
            for ref in sorted(set(nodes) | declared)
        ],
        "review_candidates": review,
        "limitations": [
            "Only metadata component, nested/top-level components and services are indexed.",
            "Unresolved references may include external BOM links or unsupported entity types.",
            "Missing graph entries are opaque, not evidence of zero dependencies.",
            "depends_on_field_states describes the input document only; even explicit empty arrays do not establish real-world dependency absence.",
            "dependsOn paths are reported dependencies, not confirmed runtime usage.",
            "provides indicates implementation, not actual use; never traversed as dependsOn.",
            "Positive reported security levels do not establish readiness or compliance.",
        ],
    }
