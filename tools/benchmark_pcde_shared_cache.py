"""Mixed-corpus cache equivalence and timing, including reconciliation."""
import json
import statistics
import tempfile
import time
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives import serialization
from qryptoe_pcde.export import discover

def timed(fn):
    t=time.perf_counter()
    return fn(),time.perf_counter()-t

def main():
    rows=[]
    with tempfile.TemporaryDirectory() as tmp:
        root=Path(tmp)/"input"
        root.mkdir()
        public=ed25519.Ed25519PrivateKey.generate().public_key().public_bytes(
            serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo)
        for i in range(60):
            d=root/f"project-{i:03}"
            d.mkdir()
            (d/"source.py").write_text("RSA TLS\n"*100)
            (d/"package.json").write_text('{"dependencies":{"jose":"6.1.0"}}')
            (d/"pyproject.toml").write_text('[project]\ndependencies=["cryptography==51.0.1"]\n')
            (d/"key.pub").write_bytes(public)
        for trial in range(3):
            cache=Path(tmp)/f"cache-{trial}.json"
            for phase,expected in (("cold",240),("warm",0),("delta",3)):
                if phase=="delta":
                    d=root/"project-000"
                    (d/"source.py").write_text("AES TLS\n"*(101+trial))
                    (d/"package.json").write_text(json.dumps({"dependencies":{"jose":f"6.1.{trial+1}"}}))
                    (d/"key.pub").write_bytes(ed25519.Ed25519PrivateKey.generate().public_key().public_bytes(
                        serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo))
                (bom,e),elapsed=timed(lambda:discover(root,2,cache_path=cache))
                (fresh,f),fresh_time=timed(lambda:discover(root,2))
                m=e["discovery_metrics"]
                same=bom==fresh and all(e[k]==f[k] for k in ("by_bom_ref","coverage_gaps","channel_observation_counts","unexported_observations"))
                passed=(same and m["read_attempts"]==240 and m["cache"]["misses"]==expected
                        and m["cache"]["hits"]==240-expected and m["cache"]["pool_started"]==(phase=="cold"))
                rows.append({"trial":trial+1,"phase":phase,"seconds":elapsed,"fresh_seconds":fresh_time,
                             "metrics":m,"same_output":same,"passed":passed})
    result={"trials":rows,"passed":all(r["passed"] for r in rows),
            "median_seconds":{phase:{key:statistics.median(r[key] for r in rows if r["phase"]==phase)
                                     for key in ("seconds","fresh_seconds")} for phase in ("cold","warm","delta")},
            "limitations":"Synthetic local mixed corpus; reconciliation included; every file read and hashed."}
    print(json.dumps(result,indent=2))
    return 0 if result["passed"] else 1
if __name__=="__main__":
    raise SystemExit(main())
