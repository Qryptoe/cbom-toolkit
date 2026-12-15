"""Measure local real PQC primitive execution with and without recipe reuse."""
from collections import Counter
import json
import statistics
import time
import cryptography
from qryptoe_pcde.qm50_pqc_recipe import recipe,run_batch,semantic_projection,CHECKS,qualify,UnsupportedParameterSet


def contexts(n):
    return [{"application_id":f"app-{i:04d}","deployment_revision":"r1",
             "fault":"altered_ciphertext" if i%10==1 else "altered_message" if i%10==2 else "none"}
            for i in range(n)]


def compare(n,spec,trials=3):
    data=contexts(n)
    times={False:[],True:[]}
    for trial in range(trials):
        results={}
        for reuse in ((False,True) if trial%2==0 else (True,False)):
            start=time.perf_counter()
            results[reuse]=run_batch(spec,data,reuse=reuse)
            times[reuse].append(time.perf_counter()-start)
        a,b=results[False],results[True]
        if semantic_projection(a)!=semantic_projection(b) or a["run_id"]==b["run_id"]:
            raise AssertionError("Semantic outcomes differ or reused run")
        if a["qualification_calls"]!=n or b["qualification_calls"]!=1:
            raise AssertionError("Qualification count differs")
        for run in (a,b):
            if run["execution_calls"]!=n or run["checks_executed"]!=n*len(CHECKS):
                raise AssertionError("Mandatory operations changed")
            for c,r in zip(data,run["results"],strict=True):
                expected={k:True for k in CHECKS}
                if c["fault"]=="altered_ciphertext":
                    expected["kem_roundtrip"]=False
                if c["fault"]=="altered_message":
                    expected["signature_valid"]=False
                if r["checks"]!=expected or r["status"]!=("synthetic_primitive_checks_passed" if all(expected.values()) else "not_accepted"):
                    raise AssertionError("Positive/negative control mismatch")
            for key in ("ciphertext_sha256","signature_sha256"):
                if len({r[key] for r in run["results"]})!=n:
                    raise AssertionError("Repeated random artifact")
    counts=Counter(r["status"] for r in b["results"])
    base,accel=(statistics.median(times[k]) for k in (False,True))
    return {"applications":n,"kem":spec["kem"],"signature":spec["signature"],
            "baseline_qualification_calls":n,"reuse_qualification_calls":1,
            "execution_calls_per_arm":n,"checks_per_arm":len(CHECKS)*n,"outcomes":dict(counts),
            "baseline_median_seconds":base,"reuse_median_seconds":accel,
            "wall_time_reduction_percent":100*(base-accel)/base,
            "semantic_agreement":True,"trials":trials}


def benchmark():
    from cryptography.hazmat.backends.openssl.backend import backend
    rows=[compare(100,recipe(k,s)) for k,s in (("ML-KEM-768","ML-DSA-44"),("ML-KEM-768","ML-DSA-65"),("ML-KEM-1024","ML-DSA-87"))]
    try:
        qualify(recipe("ML-KEM-512","ML-DSA-44"))
    except UnsupportedParameterSet:
        unsupported=[{"parameter_set":"ML-KEM-512","status":"unsupported_api","executed":False}]
    else:
        rows.append(compare(100,recipe("ML-KEM-512","ML-DSA-44")))
        unsupported=[]
    rows.append(compare(1000,recipe()))
    return {"format":"qm50-pqc-primitive-reuse-benchmark/0.1","cryptography_version":cryptography.__version__,
            "backend":backend.openssl_version_text(),"results":rows,"unsupported":unsupported,
            "limitations":["Real local ML-KEM and ML-DSA library operations with ephemeral synthetic inputs.",
                           "Same backend performs both sides; not independent implementation interoperability, KAT or FIPS validation.",
                           "No actual TLS negotiation, peer trust, rollback, deployment, or application migration.",
                           "Fresh random artifacts compared semantically, not byte equality. Evidence digests are unauthenticated.",
                           "Recipe reuse does not eliminate any required primitive operation. No calendar-duration claim."]}

if __name__=="__main__":
    print(json.dumps(benchmark(),indent=2))
