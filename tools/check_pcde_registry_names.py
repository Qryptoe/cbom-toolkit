"""Validate actual opt-in exports with schema and pinned official CLI."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
from qryptoe_pcde.detectors import GROUPS
from qryptoe_pcde.export import discover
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
    with tempfile.TemporaryDirectory() as tmp:
        root=Path(tmp)/"source"
        root.mkdir()
        (root/"sample.txt").write_text("\n".join(x for labels in GROUPS.values() for x in labels),encoding="utf-8")
        old,oe=discover(root,1)
        new,ne=discover(root,1,registry_names=True)
        if oe["by_bom_ref"]!=ne["by_bom_ref"] or inspect_bom(old)["exposure_counts"]!=inspect_bom(new)["exposure_counts"]:
            raise ValueError("Evidence or strict exposure changed")
        results=[]
        for name,bom in (("legacy",old),("registry_candidate",new)):
            validate_bom(bom)
            path=Path(tmp)/(name+".json")
            path.write_text(json.dumps(bom,indent=2),encoding="utf-8")
            run=subprocess.run([str(cli),"validate","--input-file",str(path),"--input-format","json",
                                "--input-version","v1_7","--fail-on-errors"],capture_output=True,text=True,timeout=60)
            results.append({"profile":name,"sha256":hashlib.sha256(path.read_bytes()).hexdigest(),
                            "local_schema_pass":True,"official_cli_exit":run.returncode,
                            "diagnostic":(run.stdout+run.stderr)[-3000:]})
        print(json.dumps({"results":results,"raw_evidence_equal":True,"strict_exposure_equal":True,
                          "registry_conformance":"finite_candidate_crosswalk_only","operational_usage":"not_verified"},indent=2))
        return int(any(r["official_cli_exit"]!=0 for r in results))


if __name__=="__main__":
    raise SystemExit(main())
