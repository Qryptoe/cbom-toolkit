"""Controlled stage-level timing; never skip validation for performance."""
import json
import statistics
import tempfile
import platform
import os
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives import serialization
from qryptoe_pcde.export import discover
from qryptoe_cbom.schema import validate_bom

STAGES=("discovery_ns","reconciliation_ns","schema_validation_ns",
        "consumer_analysis_ns","sidecar_assembly_ns","total_ns")

def build(root,repetitions):
    public=ed25519.Ed25519PrivateKey.generate().public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    for i in range(60):
        p=root/f"project-{i:03}"
        p.mkdir()
        (p/"source.py").write_text("RSA TLS\n"*repetitions)
        (p/"package.json").write_text('{"dependencies":{"jose":"6.1.0"}}')
        (p/"pyproject.toml").write_text('[project]\ndependencies=["cryptography==51.0.1"]\n')
        (p/"key.pub").write_bytes(public)

def run():
    trials=[]
    # Warm schema loading before timing; no claim about fresh-process latency.
    validate_bom({"bomFormat":"CycloneDX","specVersion":"1.7","version":1})
    for density,reps in (("sparse",5),("dense",100)):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)/"input"
            root.mkdir()
            build(root,reps)
            for trial in range(3):
                cache=Path(tmp)/f"cache-{trial}.json"
                reference=None
                for phase,cp in (("fresh",None),("cold",cache),("warm",cache)):
                    bom,e=discover(root,2,cache_path=cp,profile=True)
                    identity=(bom,e["by_bom_ref"],e["coverage_gaps"],e["unexported_observations"])
                    if reference is None:
                        reference=identity
                    timing=e["pipeline_profile"]
                    cache_ok=cp is None or e["discovery_metrics"]["cache"]["hits"]==(240 if phase=="warm" else 0)
                    passed=(identity==reference and cache_ok
                            and e["validation"]["status"]=="passed"
                            and e["discovery_metrics"]["read_attempts"]==240
                            and timing["total_ns"]>=sum(timing[k] for k in STAGES[:-1]))
                    trials.append({"density":density,"phase":phase,"trial":trial+1,
                                   "observations":e["channel_observation_counts"],
                                   "component_count":e["component_count"],
                                   "timings_ns":timing,"passed":passed})
    summary={}
    for density in ("sparse","dense"):
        summary[density]={}
        for phase in ("fresh","cold","warm"):
            group=[t for t in trials if t["density"]==density and t["phase"]==phase]
            median={k:statistics.median(t["timings_ns"][k] for t in group) for k in STAGES}
            summary[density][phase]={"median_ns":median,
                "dominant_measured_stage":max(STAGES[:-1],key=lambda k:median[k]),
                "median_stage_share_pct":{k:round(100*median[k]/median["total_ns"],2) for k in STAGES[:-1]}}
    return {"trials":trials,"summary":summary,"passed":all(t["passed"] for t in trials),
            "environment":{"python":platform.python_version(),"platform":platform.platform(),
                           "logical_cpus":os.cpu_count(),"workers":2},
            "limitations":"In-process synthetic timing; warmed schema bundle, fixed order, three repetitions. Includes cache maintenance, reconciliation and validation; excludes CLI startup and final output file writes. Stage medians need not sum to median total. Configuration detectors remain separate."}

if __name__=="__main__":
    result=run()
    print(json.dumps(result,indent=2))
    raise SystemExit(0 if result["passed"] else 1)
