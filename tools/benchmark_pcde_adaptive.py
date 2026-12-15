"""Measure cache-aware scheduling on controlled 0%, 1%, 20% and cold workloads."""
import json
import statistics
import tempfile
import time
from pathlib import Path
from qryptoe_pcde.cache import scan_incremental
from qryptoe_pcde.engine import scan
from tools.benchmark_pcde import build

def obs(r):
    return {(x["path"], x["line"], x["column"], x["detector"], x["label"]) for x in r["observations"]}

def run():
    trials = []
    for trial in range(3):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "corpus"
            root.mkdir()
            cache = Path(tmp) / "cache.json"
            serial_cache = Path(tmp) / "serial-cache.json"
            truth = build(root, 600, 100)
            for phase, changes in (("cold", 0), ("warm", 0), ("delta_1pct", 6), ("delta_20pct", 120)):
                for i in range(changes):
                    name = f"file-{i:05}.txt"
                    p = root / name
                    line = len(p.read_text().splitlines()) + 1
                    with p.open("a") as f:
                        f.write("RSA\n")
                    truth.add((name, line, 1, "rsa", "RSA"))
                result = {}
                # Alternate mode order across trials.
                modes = [("adaptive", cache, 2), ("serial_incremental", serial_cache, 1)]
                if trial % 2:
                    modes.reverse()
                for mode, path, workers in modes:
                    start = time.perf_counter()
                    report = scan_incremental(root, path, workers)
                    elapsed = time.perf_counter() - start
                    expected = 600 if phase == "cold" else changes
                    correct = (obs(report) == truth and report["cache"]["misses"] == expected
                               and report["read_attempts"] == 600 and not report["skipped"])
                    if mode == "adaptive":
                        correct &= report["cache"]["pool_started"] == (phase in ("cold", "delta_20pct"))
                    result[mode] = {"seconds": elapsed, "cache": report["cache"], "correct": correct}
                fresh = scan(root)
                trials.append({"trial": trial + 1, "phase": phase, "changed": changes,
                               "observations": len(truth), "modes": result,
                               "passed": obs(fresh) == truth and all(x["correct"] for x in result.values())})
    summary = {}
    for phase in ("cold", "warm", "delta_1pct", "delta_20pct"):
        subset = [t for t in trials if t["phase"] == phase]
        summary[phase] = {mode: statistics.median(t["modes"][mode]["seconds"] for t in subset)
                          for mode in ("adaptive", "serial_incremental")}
    return {"trials": trials, "median_seconds": summary, "passed": all(t["passed"] for t in trials),
            "limitations": "Synthetic stable local corpus; in-process wall time. No enterprise, adversarial or real-world detection claims."}

if __name__ == "__main__":
    result = run()
    print(json.dumps(result, indent=2))
    raise SystemExit(0 if result["passed"] else 1)
