"""Compare frozen output with research evidence layer for actual producer documents."""
import argparse
import json
import os
import subprocess
import sys
from collections import Counter
from pathlib import Path
from qryptoe_cbom import inspect_bom
from qryptoe_cbom.input import read_document

def coverage_partition(assets):
    """Partition by strict result first; candidate leads never count as strict matches."""
    counts = {"strict_classification_not_unclassified": 0,
              "unclassified_candidate_only": 0,
              "unclassified_candidate_conflict": 0,
              "unclassified_no_candidate": 0}
    for asset in assets:
        if asset["exposure"]["classification"] != "unclassified":
            counts["strict_classification_not_unclassified"] += 1
        elif asset["name_candidate"]["status"] == "unverified_name_candidate":
            counts["unclassified_candidate_only"] += 1
        elif asset["name_candidate"]["status"] == "candidate_conflict":
            counts["unclassified_candidate_conflict"] += 1
        else:
            counts["unclassified_no_candidate"] += 1
    return counts

def compare(path, baseline):
    doc = read_document(path)
    run = subprocess.run([sys.executable, "-m", "qryptoe_cbom", str(path), "--validate"],
                         cwd=baseline, env={k: v for k, v in os.environ.items() if k != 'PYTHONPATH'}, capture_output=True, text=True, timeout=30, check=True)
    old = json.loads(run.stdout)
    current = inspect_bom(doc, evidence_summary=True, name_candidates=True)
    raw = inspect_bom(doc, include_evidence=True)
    statuses = Counter(a["name_candidate"]["status"] for a in current["assets"])
    coverage = coverage_partition(current["assets"])
    original = {c["bom-ref"]: c for c in doc["components"]}
    raw_ok = all(a["producer_evidence"]["reported_values"] == {
        k: original[a["bom_ref"]][k] for k in ("evidence", "properties", "cryptoProperties")
        if k in original[a["bom_ref"]]} for a in raw["assets"])
    strict_equal = (old["exposure_counts"] == current["exposure_counts"] and
                    old["dependency_analysis"] == current["dependency_analysis"] and
                    [a["exposure"] for a in old["assets"]] == [a["exposure"] for a in current["assets"]])
    count = sum(a["producer_evidence"]["occurrence_count"] for a in current["assets"])
    expected = sum(len(c.get("evidence", {}).get("occurrences", [])) for c in doc["components"])
    ok = raw_ok and strict_equal and count == expected and len(current["assets"]) == len(original)
    return {"case": path.name, "asset_count": len(current["assets"]),
            "occurrences_preserved": count, "expected_occurrences": expected,
            "raw_values_preserved": raw_ok, "strict_exposure_and_graph_unchanged": strict_equal,
            "name_candidate_statuses": dict(sorted(statuses.items())),
            "disjoint_coverage": coverage, "passed": ok and sum(coverage.values()) == len(current["assets"])}

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--input", type=Path, required=True)
    p.add_argument("--baseline", type=Path, required=True)
    p.add_argument("--output", type=Path, required=True)
    args = p.parse_args()
    rows = [compare(p, args.baseline) for p in sorted(args.input.glob("*.json"))]
    passed = len(rows) == 2 and all(r["passed"] for r in rows)
    result = {"cases": rows, "passed": passed, "limitations": "Synthetic evidence only; candidates are not confirmed identities or use."}
    args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2))
    return 0 if passed else 1

if __name__ == "__main__":
    raise SystemExit(main())
