"""Compare exact-output reconciliation optimization and inspect validator hot spots."""
import cProfile
import json
import pstats
import statistics
import tempfile
from pathlib import Path
from qryptoe_cbom.schema import validate_bom
from qryptoe_pcde.export import reconcile
from qryptoe_pcde.shared import discover_shared
from tools.profile_pcde_pipeline import build

def run():
    trials=[]
    hot={}
    validate_bom({"bomFormat":"CycloneDX","specVersion":"1.7","version":1})
    for density,reps in (("sparse",5),("dense",100)):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            build(root,reps)
            reports,_=discover_shared(root,1)
            for trial in range(5):
                results={}
                for mode in ((False,True) if trial%2==0 else (True,False)):
                    timing={}
                    bom,evidence=reconcile(*reports,timings=timing,optimize_tokens=mode)
                    results["optimized" if mode else "reference"]=(bom,evidence,timing)
                a,b=results["reference"],results["optimized"]
                passed=a[:2]==b[:2] and a[1]["validation"]["status"]=="passed"
                trials.append({"density":density,"trial":trial+1,"reference":a[2],
                               "optimized":b[2],"passed":passed})
            # Same complete validator, no modified schema, no skipped checks.
            profiler=cProfile.Profile()
            profiler.runcall(validate_bom,b[0])
            stats=pstats.Stats(profiler)
            hot[density]=[{"module":Path(filename).name,"function":name,
                           "line":line,"calls":data[1],"self_seconds":data[2],
                           "cumulative_seconds":data[3]}
                          for (filename,line,name),data in sorted(stats.stats.items(),
                              key=lambda kv:kv[1][3],reverse=True)[:18]]
    summary={}
    for density in ("sparse","dense"):
        group=[t for t in trials if t["density"]==density]
        summary[density]={mode:{k:statistics.median(t[mode][k] for t in group)
                               for k in group[0][mode]} for mode in ("reference","optimized")}
    return {"trials":trials,"summary":summary,"schema_hotspots":hot,"passed":all(t["passed"] for t in trials),
            "limitations":"Synthetic in-process reconciliation comparison on fixed discovery reports; five alternating pairs. Schema profiling has instrumentation overhead. All validation and consumer checks run in both modes; no claim of production acceleration."}

if __name__=="__main__":
    result=run()
    print(json.dumps(result,indent=2))
    raise SystemExit(0 if result["passed"] else 1)
