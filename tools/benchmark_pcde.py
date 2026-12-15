"""Synthetic benchmark: identical detectors and truth across three execution modes."""
import argparse
import json
import os
import platform
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from qryptoe_pcde.detectors import GROUPS

def build(root, count, lines):
    truth = set()
    labels = [(g, label) for g, items in GROUPS.items() for label in items]
    for i in range(count):
        name = f"file-{i:05}.txt"
        group, label = labels[i % len(labels)]
        content = ["ordinary application data and nonmatching identifiers"] * lines
        line = 1 + (i % lines)
        content[line - 1] = "reference " + label
        truth.add((name, line, 11, group, label))
        (root / name).write_text("\n".join(content) + "\n", encoding="utf-8")
    return truth

def measure(root, mode, workers, truth):
    start = time.perf_counter()
    proc = subprocess.run([sys.executable, "-m", "qryptoe_pcde", str(root),
                           "--mode", mode, "--workers", str(workers)],
                          capture_output=True, text=True, timeout=180, check=True)
    elapsed = time.perf_counter() - start
    report = json.loads(proc.stdout)
    actual = {(x["path"], x["line"], x["column"], x["detector"], x["label"])
              for x in report["observations"]}
    tp, fp, fn = len(actual & truth), len(actual - truth), len(truth - actual)
    return {"wall_seconds": elapsed, "read_attempts": report["read_attempts"],
            "bytes_read": report["bytes_read"], "true_positives": tp,
            "false_positives": fp, "false_negatives": fn,
            "precision": tp / (tp + fp) if tp + fp else None,
            "recall": tp / (tp + fn) if tp + fn else None,
            "correct": actual == truth and not report["skipped"]}

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--files", type=int, default=600)
    p.add_argument("--lines", type=int, default=100)
    p.add_argument("--workers", type=int, default=2)
    p.add_argument("--repeats", type=int, default=3)
    p.add_argument("--output", type=Path)
    a = p.parse_args()
    if not 1 <= a.files <= 2000 or not 1 <= a.lines <= 200 or not 1 <= a.repeats <= 5:
        p.error("Synthetic benchmark limits exceeded")
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        truth = build(root, a.files, a.lines)
        modes = ("reference", "serial", "parallel")
        rows = {mode: [] for mode in modes}
        # Rotate order to reduce warm-cache/order bias; not a cold-cache test.
        for i in range(a.repeats):
            for mode in modes[i % 3:] + modes[:i % 3]:
                rows[mode].append(measure(root, mode, a.workers, truth))
        results = {mode: {"runs": values,
                         "median_wall_seconds": statistics.median(v["wall_seconds"] for v in values)}
                   for mode, values in rows.items()}
    base = results["reference"]["median_wall_seconds"]
    for row in results.values():
        row["speedup_vs_reference"] = base / row["median_wall_seconds"]
    passed = all(v["correct"] for values in rows.values() for v in values)
    result = {"files": a.files, "lines_per_file": a.lines, "detectors": len(GROUPS),
              "workers": a.workers, "python": platform.python_version(),
              "platform": platform.platform(), "logical_cpus": os.cpu_count(),
              "results": results, "passed": passed,
              "limitations": "Synthetic token ground truth only; wall time includes CLI startup, process startup, reads and JSON. Warm filesystem cache possible. No CPU/RSS or real-world recall measured."}
    output = json.dumps(result, indent=2)
    if a.output:
        a.output.write_text(output + "\n", encoding="utf-8")
    print(output)
    return 0 if passed else 1

if __name__ == "__main__":
    raise SystemExit(main())
