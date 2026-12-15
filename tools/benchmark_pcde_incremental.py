"""Compare cold, unchanged and one-percent-changed scans against fresh truth."""
import json
import tempfile
import time
from pathlib import Path
from qryptoe_pcde.cache import scan_incremental
from qryptoe_pcde.engine import scan
from tools.benchmark_pcde import build

def timed(fn):
    start = time.perf_counter()
    result = fn()
    return result, time.perf_counter() - start

def observations(report):
    return {(x["path"], x["line"], x["column"], x["detector"], x["label"])
            for x in report["observations"]}

def main():
    trials = []
    for trial in range(3):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "corpus"
            root.mkdir()
            cache = Path(tmp) / "cache.json"
            truth = build(root, 600, 100)
            full, full_time = timed(lambda: scan(root))
            cold, cold_time = timed(lambda: scan_incremental(root, cache))
            warm, warm_time = timed(lambda: scan_incremental(root, cache))
            initial_ok = all(observations(r) == truth and not r["skipped"] for r in (full, cold, warm))
            for i in range(6):
                name = f"file-{i:05}.txt"
                path = root / name
                content = path.read_text()
                path.write_text(content + "RSA\n", encoding="utf-8")
                truth.add((name, 101, 1, "rsa", "RSA"))
            changed, changed_time = timed(lambda: scan_incremental(root, cache))
            fresh, fresh_time = timed(lambda: scan(root))
            passed = (initial_ok and observations(changed) == observations(fresh) == truth
                      and not changed["skipped"] and cold["cache"]["misses"] == 600
                      and warm["cache"]["hits"] == 600 and warm["cache"]["misses"] == 0
                      and changed["cache"]["hits"] == 594 and changed["cache"]["misses"] == 6
                      and all(r["read_attempts"] == 600 for r in (cold, warm, changed)))
            trials.append({"trial": trial + 1, "passed": passed,
                           "full_serial_seconds": full_time, "cold_seconds": cold_time,
                           "warm_seconds": warm_time, "changed_seconds": changed_time,
                           "fresh_after_change_seconds": fresh_time,
                           "cold": cold["cache"], "warm": warm["cache"],
                           "changed": changed["cache"], "files_read_each_scan": 600,
                           "initial_observations": len(observations(cold)),
                           "changed_observations": len(observations(changed))})
    result = {"trials": trials, "passed": all(t["passed"] for t in trials),
              "limitations": "Trusted local cache; in-process timings include hashing and cache read/write, exclude CLI startup. Synthetic token corpus only."}
    print(json.dumps(result, indent=2))
    return 0 if result["passed"] else 1

if __name__ == "__main__":
    raise SystemExit(main())
