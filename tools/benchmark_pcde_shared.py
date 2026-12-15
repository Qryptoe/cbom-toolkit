"""Compare shared and independent discovery using identical mixed synthetic objects."""
import json
import statistics
import tempfile
import time
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives import serialization
from qryptoe_pcde.export import discover

def main():
    trials=[]
    with tempfile.TemporaryDirectory() as tmp:
        root=Path(tmp)
        public=ed25519.Ed25519PrivateKey.generate().public_key().public_bytes(
            serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo)
        for i in range(60):
            d=root/f"project-{i:03}"
            d.mkdir()
            (d/"source.py").write_text("RSA TLS\n"*20)
            (d/"package.json").write_text(json.dumps({"dependencies":{"jose":"6.1.0"},"note":"AES"}))
            (d/"pyproject.toml").write_text('[project]\ndependencies=["cryptography==51.0.1"]\n')
            (d/"key.pub").write_bytes(public)
        for trial in range(3):
            results={}
            modes=["independent","shared"]
            if trial%2:
                modes.reverse()
            for mode in modes:
                start=time.perf_counter()
                bom,e=discover(root,1,mode)
                results[mode]=(bom,e,time.perf_counter()-start)
            a,ae,at=results["independent"]
            b,be,bt=results["shared"]
            gaps_equal=all(sorted(ae["coverage_gaps"][k],key=lambda x:(x["path"],x["reason"]))==
                           sorted(be["coverage_gaps"][k],key=lambda x:(x["path"],x["reason"])) for k in ae["coverage_gaps"])
            same=(a==b and ae["by_bom_ref"]==be["by_bom_ref"] and
                  ae["unexported_observations"]==be["unexported_observations"] and gaps_equal)
            am,bm=ae["discovery_metrics"],be["discovery_metrics"]
            trials.append({"trial":trial+1,"independent_seconds":at,"shared_seconds":bt,
                           "independent":am,"shared":bm,"same_output":same,
                           "components":be["component_count"],"observations":be["channel_observation_counts"],
                           "passed":same and am["read_attempts"]==360 and bm["read_attempts"]==240})
    result={"trials":trials,"passed":all(t["passed"] for t in trials),
            "median_seconds":{m:statistics.median(t[m+"_seconds"] for t in trials) for m in ("independent","shared")},
            "limitations":"Synthetic corpus; serial execution in both modes; includes reconciliation and schema validation. No cache or runtime-use claims."}
    print(json.dumps(result,indent=2))
    return 0 if result["passed"] else 1
if __name__=="__main__":
    raise SystemExit(main())
