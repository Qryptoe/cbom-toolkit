"""Compare actual PCDE token detector invocations on synthetic installations."""
import json
import statistics
import time
from qryptoe_pcde.qm50_discovery_reuse import analyze_installations


def corpus(n,unique):
    if not 1<=unique<=n:
        raise ValueError("Invalid corpus")
    # No executable content, real endpoint identifiers, or client data.
    payloads=[(f"fixture {i:05d} "+("ordinary text "*24)+"\nRSA TLS\n").encode("ascii") for i in range(unique)]
    return [{"endpoint_id":f"endpoint-{i:05d}","artifact_id":"synthetic-source",
             "raw":payloads[i%unique]} for i in range(n)]


def benchmark():
    rows=[]
    for n in (100,1000,10000):
        for name,unique in (("five_percent_unique",max(1,n//20)),("all_unique",n)):
            data=corpus(n,unique)
            timings={False:[],True:[]}
            for trial in range(3):
                results={}
                for reuse in ((False,True) if trial%2==0 else (True,False)):
                    start=time.perf_counter()
                    results[reuse]=analyze_installations(data,reuse=reuse)
                    timings[reuse].append(time.perf_counter()-start)
                a,b=results[False],results[True]
                if any(a[k]!=b[k] for k in ("inventory","observations","coverage_gaps")):
                    raise AssertionError("Evidence changed")
                if len(a["observations"])!=2*n or a["coverage_gaps"]:
                    raise AssertionError("Unexpected synthetic truth")
                if a["metrics"]["content_analysis_calls"]!=n or b["metrics"]["content_analysis_calls"]!=unique:
                    raise AssertionError("Unexpected analysis count")
            base,accel=(statistics.median(timings[k]) for k in (False,True))
            rows.append({"installations":n,"case":name,"unique_contents":unique,
                         "baseline_analysis_calls":n,"reuse_analysis_calls":unique,
                         "analysis_call_reduction_percent":100*(n-unique)/n,
                         "baseline_median_seconds":base,"reuse_median_seconds":accel,
                         "observed_wall_time_reduction_percent":100*(base-accel)/base,
                         "trials":3,"same_inventory_observations_and_gaps":True})
    return {"format":"qm50-discovery-reuse-benchmark/0.1","results":rows,
            "limitations":["In-memory synthetic bytes, local token detection only.",
                           "No file traversal, Windows collectors, endpoint transport, binary parsing, or persistent cache.",
                           "Every installation is fingerprinted and receives its own evidence.",
                           "Wall time is environment-dependent; not migration-duration savings."]}

if __name__=="__main__":
    print(json.dumps(benchmark(),indent=2))
