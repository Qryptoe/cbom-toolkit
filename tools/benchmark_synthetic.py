"""Reproducible synthetic structural-inspection benchmark, not a capacity claim."""
import argparse
import json
import platform
import statistics
import time
import tracemalloc
from qryptoe_cbom import inspect_bom

def inventory(n):
    assets, deps = [], []
    for i in range(n):
        ref = f"crypto-{i}"
        app = f"app-{i}"
        assets.extend([
            {"type": "cryptographic-asset", "name": "Synthetic RSA", "bom-ref": ref,
             "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {
                 "algorithmFamily": "RSASSA-PKCS1", "primitive": "signature",
                 "nistQuantumSecurityLevel": 0}}},
            {"type": "application", "name": "Synthetic application", "bom-ref": app},
        ])
        deps.extend([{"ref": app, "dependsOn": [ref]}, {"ref": ref, "dependsOn": []}])
    return {"bomFormat": "CycloneDX", "specVersion": "1.7", "version": 1,
            "components": assets, "dependencies": deps}

def measure(n, repeats):
    doc = inventory(n)
    warm = inspect_bom(doc)
    assert warm["asset_count"] == n
    timings = []
    for _ in range(repeats):
        start = time.perf_counter()
        result = inspect_bom(doc)
        timings.append(time.perf_counter() - start)
        assert result == warm
    del result, warm
    tracemalloc.start()
    result = inspect_bom(doc)
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    assert result["asset_count"] == n
    return {"cryptographic_assets": n, "components": 2*n, "edges": n,
            "repeats": repeats, "median_seconds": round(statistics.median(timings), 6),
            "max_seconds": round(max(timings), 6), "traced_peak_bytes": peak}

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--sizes", nargs="+", type=int, default=[100,1000,5000])
    parser.add_argument("--repeats", type=int, default=3)
    args = parser.parse_args()
    if not 1 <= args.repeats <= 10 or any(not 1 <= n <= 10000 for n in args.sizes):
        parser.error("sizes must be 1–10000; repeats 1–10")
    print(json.dumps({"python": platform.python_version(), "platform": platform.platform(),
                      "topology": "disjoint application-to-RSA pairs",
                      "measurements": [measure(n,args.repeats) for n in args.sizes]},indent=2))

if __name__ == "__main__":
    main()
