"""Offline structural and finite semantic probes against the official CLI."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
from qryptoe_pcde.registry_semantic_probe import probe_bom
from qryptoe_cbom.schema import validate_bom
from qryptoe_cbom import inspect_bom

CLI_HASH="bfc8b2538da86fe239bc53658bbb63c1c8c510a293c1e6891aa5bea5d3c58746"


def main():
    p=argparse.ArgumentParser()
    p.add_argument("--cli",required=True,type=Path)
    a=p.parse_args()
    cli=a.cli.resolve(strict=True)
    if hashlib.sha256(cli.read_bytes()).hexdigest()!=CLI_HASH:
        raise ValueError("CLI digest mismatch")
    results=[]
    with tempfile.TemporaryDirectory() as tmp:
        for version in ("1.6","1.7"):
            doc=probe_bom(version)
            validate_bom(doc)
            path=Path(tmp)/("native-"+version+".json")
            path.write_text(json.dumps(doc,indent=2),encoding="utf-8")
            run=subprocess.run([str(cli),"validate","--input-file",str(path),"--input-format","json",
                                "--input-version","v"+version.replace(".","_"),"--fail-on-errors"],
                               capture_output=True,text=True,timeout=60)
            results.append({"version":version,"components":len(doc["components"]),
                            "sha256":hashlib.sha256(path.read_bytes()).hexdigest(),
                            "local_schema_pass":True,"official_cli_exit":run.returncode,
                            "diagnostic":(run.stdout+run.stderr)[-3000:],
                            "consumer_classifications":inspect_bom(doc)["exposure_counts"]})
    print(json.dumps({"results":results,"scope":"synthetic native identity projection only",
                      "operational_usage":"not_verified","production_export":"unchanged",
                      "registry_conformance":"finite_candidate_crosswalk_only"},indent=2))
    return int(any(r["official_cli_exit"]!=0 for r in results))


if __name__=="__main__":
    raise SystemExit(main())
