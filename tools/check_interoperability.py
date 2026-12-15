"""Compare local validation and pinned CycloneDX CLI on synthetic fixtures."""
import argparse
import copy
import json
from pathlib import Path
import subprocess
import tempfile
from qryptoe_cbom.schema import validate_bom

ROOT = Path(__file__).resolve().parents[1]

def cases():
    for name in ("synthetic-cbom", "synthetic-dependencies"):
        original = json.loads((ROOT / "examples" / (name + ".json")).read_text())
        for version in ("1.6", "1.7"):
            doc = copy.deepcopy(original)
            doc["specVersion"] = version
            if version == "1.6":
                for component in doc["components"]:
                    component.get("cryptoProperties", {}).get("algorithmProperties", {}).pop("algorithmFamily", None)
            yield name + "-" + version, doc, True
            invalid = copy.deepcopy(doc)
            del invalid["components"][0]["name"]
            yield name + "-" + version + "-invalid", invalid, False
    doc = json.loads((ROOT / "examples/synthetic-cbom.json").read_text())
    doc["specVersion"] = "1.6"
    yield "1.6-reject-1.7-family", doc, False
    doc = json.loads((ROOT / "examples/synthetic-cbom.json").read_text())
    doc["components"][0]["cryptoProperties"]["algorithmProperties"]["algorithmFamily"] = "not-a-real-family"
    yield "1.7-reject-unknown-family", doc, False

    for name in ("omitted", "explicit-empty"):
        doc = json.loads((ROOT / "examples/dependency-evidence" / (name + ".json")).read_text())
        yield "dependency-evidence-" + name, doc, True

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--cli", type=Path, required=True)
    args = parser.parse_args()
    results = []
    with tempfile.TemporaryDirectory() as directory:
        for name, doc, expected in cases():
            file = Path(directory) / (name + ".json")
            file.write_text(json.dumps(doc), encoding="utf-8")
            try:
                validate_bom(doc)
                local = True
            except ValueError:
                local = False
            run = subprocess.run([str(args.cli.resolve()), "validate", "--input-file", str(file),
                                  "--input-format", "json", "--input-version",
                                  "v" + doc["specVersion"].replace(".", "_"), "--fail-on-errors"],
                                 capture_output=True, text=True, timeout=60)
            upstream = run.returncode == 0
            entry = {"case": name, "expected_accept": expected, "local_accept": local,
                     "cli_accept": upstream, "cli_exit": run.returncode}
            if local != expected or upstream != expected:
                entry["cli_output"] = (run.stdout + run.stderr)[-4000:]
            results.append(entry)
    print(json.dumps(results, indent=2))
    # Positive controls are mandatory; an all-failing CLI cannot pass this check.
    return int(any(r["local_accept"] != r["expected_accept"] or
                   r["cli_accept"] != r["expected_accept"] for r in results))

if __name__ == "__main__":
    raise SystemExit(main())
