"""Actual stable local synthetic files; compare all four PCDE evidence routes."""
import json
import statistics
import tempfile
import time
from pathlib import Path
from qryptoe_pcde.shared import discover_shared


def build(root,files,unique_groups):
    from cryptography.hazmat.primitives.asymmetric import ed25519
    from cryptography.hazmat.primitives import serialization
    if files%5 or not 1<=unique_groups<=files//5:
        raise ValueError("Invalid fixture size")
    payloads=[]
    for i in range(unique_groups):
        key=ed25519.Ed25519PrivateKey.generate().public_key().public_bytes(
            serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo)
        payloads.append({"source.py":(f"# fixture {i}\n"+("ordinary text "*24)+"\nRSA TLS\n").encode(),
                         "package.json":json.dumps({"name":f"fixture-{i}","dependencies":{"jose":"6.1.0"}}).encode(),
                         "pyproject.toml":f'[project]\nname="fixture-{i}"\ndependencies=["cryptography==51.0.1"]\n'.encode(),
                         "nginx.conf":f"# fixture {i}\nssl_protocols TLSv1.2 TLSv1.3;\n".encode(),
                         "key.pub":key})
    for i in range(files//5):
        d=root/f"installation-{i:05d}"
        d.mkdir()
        for name,raw in payloads[i%unique_groups].items():
            (d/name).write_bytes(raw)


def compare(root,trials=3):
    times={False:[],True:[]}
    for trial in range(trials):
        results={}
        for reuse in ((False,True) if trial%2==0 else (True,False)):
            start=time.perf_counter()
            results[reuse]=discover_shared(root,workers=1,include_configuration=True,experiment_content_reuse=reuse)
            times[reuse].append(time.perf_counter()-start)
        a,am=results[False]
        b,bm=results[True]
        if a!=b or any(am[k]!=bm[k] for k in ("read_attempts","bytes_read","routed_file_counts","eligible_files")):
            raise AssertionError("Mixed-file evidence or coverage changed")
    base,accel=(statistics.median(times[k]) for k in (False,True))
    return {"eligible_files":am["eligible_files"],"bytes_read_per_arm":am["bytes_read"],
            "baseline_parse_calls":am["read_attempts"],
            "reuse_parse_calls":bm["content_reuse"]["misses"],
            "reuse_hits":bm["content_reuse"]["hits"],"memo_bypassed_admissions":bm["content_reuse"]["bypassed_admissions"],
            "baseline_median_seconds":base,"reuse_median_seconds":accel,
            "observed_wall_time_reduction_percent":100*(base-accel)/base,
            "observations_by_channel":{r["format"]:len(r["observations"]) for r in a},
            "gaps_by_channel":{r["format"]:len(r["coverage_gaps"]) for r in a},
            "exact_report_agreement":True,"trials":trials}


def benchmark():
    rows=[]
    for files in (100,1000,10000):
        for label,groups in (("five_percent_unique",max(1,files//100)),("all_unique",files//5)):
            with tempfile.TemporaryDirectory() as tmp:
                root=Path(tmp)
                build(root,files,groups)
                row=compare(root)
                if row["eligible_files"]!=files or row["reuse_parse_calls"]!=5*groups:
                    raise AssertionError("Unexpected parser invocation count")
                if row["reuse_hits"]!=files-5*groups:
                    raise AssertionError("Unexpected hit count")
                n=files//5
                expected={"qryptoe-pcde-observations/0.1":2*n,
                          "qryptoe-pcde-public-object-observations/0.1":n,
                          "qryptoe-pcde-library-observations/0.1":2*n,
                          "qryptoe-pcde-configuration-observations/0.1":n}
                if row["observations_by_channel"]!=expected:
                    raise AssertionError("Unexpected synthetic truth")
                rows.append({"case":label,"files":files,"unique_contents":5*groups,**row})
    return {"format":"qm50-mixed-file-reuse-benchmark/0.1","results":rows,
            "limitations":["Stable local synthetic files, serial single-pass fresh versus reuse.",
                           "Every eligible file is read; timings include traversal, read, parsing and report construction.",
                           "Memo admission bounds constrain raw content and row counts, not actual process RSS.",
                           "No persistent or distributed cache, Windows collection, effective configuration or runtime evidence.",
                           "No enterprise migration duration claim."]}

if __name__=="__main__":
    print(json.dumps(benchmark(),indent=2))
