"""Compare actual third-party CBOMs with the frozen Qryptoe consumer."""
import argparse
import json
import subprocess
from collections import Counter
from pathlib import Path
from qryptoe_cbom import inspect_bom
from qryptoe_cbom.input import read_document
from qryptoe_cbom.schema import validate_bom

def analyze(path, cli):
    doc = read_document(path)
    components = doc.get("components", [])
    local = {"accepted": False}
    try:
        validate_bom(doc)
        local["accepted"] = True
    except ValueError as e:
        local["error"] = str(e)
    independent = subprocess.run(
        [str(cli), "validate", "--input-file", str(path), "--input-format", "json", "--input-version", "v1_6"],
        capture_output=True, text=True, timeout=30)
    row = {"case": path.name, "spec_version": doc.get("specVersion"),
           "local_schema": local, "official_cli_exit": independent.returncode,
           "producer_asset_count": len(components),
           "root_has_bom_ref": bool(doc.get("metadata", {}).get("component", {}).get("bom-ref")),
           "dependency_field_present": "dependencies" in doc,
           "occurrence_count": sum(len(c.get("evidence", {}).get("occurrences", [])) for c in components),
           "assets_with_oid": sum(bool(c.get("cryptoProperties", {}).get("oid")) for c in components),
           "assets_with_parameter_set": sum(bool(c.get("cryptoProperties", {}).get("algorithmProperties", {}).get("parameterSetIdentifier")) for c in components)}
    if not local["accepted"] or independent.returncode != 0:
        row["official_cli_diagnostic"] = (independent.stdout + independent.stderr)[-2000:]
        return row, False
    report = inspect_bom(doc)
    graph = report["dependency_analysis"]
    row.update({"consumer_asset_count": report["asset_count"],
                "classification_counts": report["exposure_counts"],
                "reported_level_counts": report["review_counts"],
                "dependency_edges": graph["dependency_edge_count"],
                "provides_edges": graph["provides_edge_count"],
                "missing_graph_entries": len(graph["entities_without_dependency_entry"]),
                "review_candidates": len(graph["review_candidates"]),
                "review_graph_status": dict(sorted(Counter(x["graph_status"] for x in graph["review_candidates"]).items())),
                "classifications": [{"ref": x["bom_ref"], "name": x["name"],
                    "reported_level": x["reported_quantum_security_level"],
                    "classification": x["exposure"]["classification"]} for x in report["assets"]]})
    ok = (row["producer_asset_count"] > 0 and row["consumer_asset_count"] == row["producer_asset_count"]
          and not row["dependency_field_present"] and row["dependency_edges"] == 0
          and row["provides_edges"] == 0 and row["missing_graph_entries"] == row["producer_asset_count"]
          and all(x["graph_status"] == "entry_not_reported" for x in graph["review_candidates"]))
    row["expected_evidence_gap_preserved"] = ok
    return row, ok

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--input", type=Path, required=True)
    p.add_argument("--cli", type=Path, required=True)
    p.add_argument("--output", type=Path, required=True)
    args = p.parse_args()
    cases = []
    passed = True
    for name in ("sample.json", "all-algorithms.json"):
        row, ok = analyze(args.input / name, args.cli)
        cases.append(row)
        passed &= ok
    result = {"producer_commit": "112685ec8e8a77c84329c05eb7cef223d3cb452c",
              "consumer_commit": "213365d00f1b6821fc84fa15d75ee28b71df6ff1", "cli_version": "v0.33.1",
              "cases": cases, "passed": passed,
              "limitations": "Public synthetic data only. Source references are not runtime use. No migration duration, completeness, or assurance inferred. No vendor partnership implied."}
    output = json.dumps(result, indent=2, sort_keys=True)
    args.output.write_text(output + "\n", encoding="utf-8")
    print(output)
    return 0 if passed else 1

if __name__ == "__main__":
    raise SystemExit(main())
