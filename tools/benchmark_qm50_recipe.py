"""Actual synthetic check execution; measure procedure reuse, not migration days."""
import json
import statistics
import time
from collections import Counter
from qryptoe_pcde.qm50_recipe import VERSION,run_batch,verify_result


def recipe():
    return {"format":VERSION,"recipe_id":"synthetic-pqc-acceptance","revision":"1",
            "checks":[{"id":"protocol","expected":"TLS1.3"},
                      {"id":"key_exchange","expected":"ML-KEM-768"},
                      {"id":"peer_verification","expected":True},
                      {"id":"rollback","expected":True}]}


def contexts(n):
    rows=[]
    for i in range(n):
        observed={"tls_version":"TLS1.3","kem":"ML-KEM-768","peer_verified":True,"rollback_tested":True}
        if i%10==1:
            observed["peer_verified"]=False
        elif i%10==2:
            del observed["rollback_tested"]
        elif i%10==3:
            observed["kem"]="classical"
        rows.append({"application_id":f"app-{i:05d}","deployment_revision":"r1",
                     "run_id":f"synthetic-run-{i:05d}","observed":observed})
    return rows


def benchmark():
    rows=[]
    spec=recipe()
    for n in (100,1000,10000):
        data=contexts(n)
        times={False:[],True:[]}
        for trial in range(3):
            runs={}
            for reuse in ((False,True) if trial%2==0 else (True,False)):
                start=time.perf_counter()
                runs[reuse]=run_batch(spec,data,reuse=reuse)
                times[reuse].append(time.perf_counter()-start)
            a,b=runs[False],runs[True]
            if a["results"]!=b["results"]:
                raise AssertionError("Changed application evidence")
            if a["qualification_calls"]!=n or b["qualification_calls"]!=1:
                raise AssertionError("Unexpected qualification count")
            if any(r["execution_calls"]!=n or r["checks_executed"]!=4*n for r in (a,b)):
                raise AssertionError("Mandatory check execution changed")
        counts=Counter(r["status"] for r in b["results"])
        expected={"synthetic_checks_passed":7*n//10,"not_accepted":3*n//10}
        if counts!=expected:
            raise AssertionError("Failed/unknown cases incorrectly accepted")
        if not all(verify_result(spec,c,r) for c,r in zip(data,b["results"],strict=True)):
            raise AssertionError("Inconsistent evidence")
        base,accel=(statistics.median(times[k]) for k in (False,True))
        rows.append({"applications":n,"baseline_qualification_calls":n,"reuse_qualification_calls":1,
                     "execution_calls_per_arm":n,"checks_executed_per_arm":4*n,"outcomes":dict(counts),
                     "baseline_median_seconds":base,"reuse_median_seconds":accel,
                     "observed_wall_time_reduction_percent":100*(base-accel)/base,
                     "exact_evidence_agreement":True,"trials":3})
    return {"format":"qm50-synthetic-recipe-benchmark/0.1","results":rows,
            "limitations":["Local synthetic dictionary checks only; not TLS handshakes, real PQC validation or rollback tests.",
                           "Fresh check evaluation against supplied synthetic values, not trusted live observations.",
                           "Timing includes recipe validation, context validation, check evaluation and result construction.",
                           "Evidence consistency recomputation outside timed arms; digests are not authentication or replay protection.",
                           "No migration-duration, operational assurance or execution authority claim."]}

if __name__=="__main__":
    print(json.dumps(benchmark(),indent=2))
