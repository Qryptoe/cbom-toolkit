"""Compare local schema and official CLI on six hand-authored draft probes only."""
import argparse
import hashlib
import json
import os
import subprocess
from pathlib import Path
from qryptoe_cbom.schema import validate_bom

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "interop/fixtures/v0.1"
CLI_SHA256 = "bfc8b2538da86fe239bc53658bbb63c1c8c510a293c1e6891aa5bea5d3c58746"


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--cli", type=Path, required=True)
    p.add_argument("--output", type=Path, required=True)
    a = p.parse_args()
    cli = a.cli.resolve(strict=True)
    actual_hash = hashlib.sha256(cli.read_bytes()).hexdigest()
    if actual_hash != CLI_SHA256:
        raise ValueError("Official CLI digest mismatch")
    probes = sorted(FIXTURES.glob("CORE-*/*/schema-probe-*.json"))
    expected = {f"{case}/schema-probe-{v}.json" for case in
                ("CORE-02/pqc-parameter-sets", "CORE-03/family-only", "CORE-07/missing-vs-empty")
                for v in ("1.6", "1.7")}
    if {x.relative_to(FIXTURES).as_posix() for x in probes} != expected:
        raise ValueError("Unexpected probe roster")
    rows = []
    for path in probes:
        raw = path.read_bytes()
        doc = json.loads(raw)
        version = doc["specVersion"]
        local_error = None
        try:
            validate_bom(doc)
        except ValueError as exc:
            local_error = str(exc)
        args = ["validate", "--input-file", str(path), "--input-format", "json",
                "--input-version", "v" + version.replace(".", "_"), "--fail-on-errors"]
        result = subprocess.run([str(cli), *args], capture_output=True, text=True, timeout=60)
        rows.append({"case":path.relative_to(FIXTURES).as_posix(),
                     "sha256":hashlib.sha256(raw).hexdigest(), "spec_version":version,
                     "local_schema_pass":local_error is None, "local_error":local_error,
                     "official_cli_pass":result.returncode == 0, "cli_exit":result.returncode,
                     "cli_args":args, "stdout":result.stdout[-4000:], "stderr":result.stderr[-4000:]})
    passed = all(r["local_schema_pass"] and r["official_cli_pass"] for r in rows)
    report = {"source_commit":os.environ.get("GITHUB_SHA"),"run_id":os.environ.get("GITHUB_RUN_ID"),
              "cli_version":"0.33.1","cli_sha256":actual_hash,"probe_count":len(rows),
              "passed":passed,"results":rows,"scope":"draft structural probes only",
              "registry_conformance":"not_established_by_validation","scanner_execution":"not_run",
              "joint_approval":"pending"}
    content = json.dumps(report,indent=2)
    a.output.write_text(content+"\n",encoding="utf-8")
    print(content)
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
