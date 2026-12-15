"""Trusted synthetic cgroup v2 controller and worker probe (Linux only)."""
import errno
import json
import os
from pathlib import Path
import subprocess
import sys
import time


def current_group():
    rows = Path("/proc/self/cgroup").read_text().splitlines()
    paths = [r.split(":", 2)[2] for r in rows if r.startswith("0::")]
    if len(paths) != 1 or paths[0] == "/":
        raise RuntimeError("No dedicated unified cgroup")
    return paths[0], Path("/sys/fs/cgroup") / paths[0].lstrip("/")


def counters(path):
    return {k: int(v) for k, v in (line.split() for line in path.read_text().splitlines())}


def main():
    group, root = current_group()
    read = lambda name: (root / name).read_text().strip()
    cpu = [int(v) for v in read("cpu.max").split()]
    limits = {"memory_max": int(read("memory.max")), "swap_max": int(read("memory.swap.max")),
              "tasks_max": int(read("pids.max")), "cpu_quota_usec": cpu[0],
              "cpu_period_usec": cpu[1]}
    if limits["memory_max"] != 512*1024**2 or limits["swap_max"] != 0 or limits["tasks_max"] != 8 or cpu[0]*2 != cpu[1]:
        raise RuntimeError("Kernel readback differs from requested envelope")
    children = []
    rejected = False
    before = counters(root / "pids.events")["max"]
    baseline_memory = int(read("memory.current"))
    try:
        # Two small allocations are retained concurrently. No intentional OOM.
        for _ in range(2):
            child = subprocess.Popen([sys.executable, "-c",
                "import time; a=bytearray(32*1024**2); print('ready',flush=True); time.sleep(15)"],
                stdout=subprocess.PIPE, text=True)
            children.append(child)
        # Parent is protected by the unit wall timeout if a child cannot report.
        for child in children:
            if child.stdout.readline().strip() != "ready":
                raise RuntimeError("Synthetic allocation worker failed")
        memory_with_workers = int(read("memory.current"))
        # Bounded, non-recursive task-limit control; at most eight attempts.
        for _ in range(8):
            try:
                children.append(subprocess.Popen([sys.executable, "-c", "import time; time.sleep(15)"]))
            except OSError as exc:
                if exc.errno != errno.EAGAIN:
                    raise
                rejected = True
                break
        same_group = all(Path(f"/proc/{p.pid}/cgroup").read_text().splitlines().count("0::"+group)==1 for p in children)
        task_count = int(read("pids.current"))
        after = counters(root / "pids.events")["max"]
        ok = (same_group and rejected and task_count == 8 and after > before
              and memory_with_workers - baseline_memory >= 32*1024**2
              and memory_with_workers < limits["memory_max"])
        if not ok:
            raise RuntimeError("Aggregate controller observation failed")
        print(json.dumps({"passed": True, "limits": limits, "worker_count": len(children),
                          "same_group": same_group, "task_limit_rejected": rejected,
                          "pids_current": task_count, "pids_max_events_delta": after-before,
                          "baseline_memory_bytes": baseline_memory,
                          "memory_with_workers_bytes": memory_with_workers,
                          "memory_exhaustion_tested": False,
                          "cpu_throttling_tested": False}), flush=True)
    finally:
        for child in children:
            if child.poll() is None:
                child.terminate()
        for child in children:
            try:
                child.wait(timeout=2)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
            if child.stdout:
                child.stdout.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
