"""Linux research workload supervisor: per-process limits, not a sandbox.

For trusted local PCDE code and synthetic inputs only. No untrusted commands.
"""
import os
import resource
import signal
import subprocess
import sys
import time
from dataclasses import dataclass, asdict
from pathlib import Path


@dataclass(frozen=True)
class Budget:
    cpu_seconds: int = 30
    address_bytes: int = 1024 * 1024 * 1024
    file_bytes: int = 16 * 1024 * 1024
    open_files: int = 128
    wall_seconds: int = 60

    def validate(self):
        for name, value in asdict(self).items():
            if type(value) is not int or value <= 0:
                raise ValueError("Invalid resource budget: " + name)
        if self.cpu_seconds > 120 or self.wall_seconds > 180:
            raise ValueError("Research time budget exceeds limit")
        if self.address_bytes > 2 * 1024**3 or self.file_bytes > 16 * 1024**2 or self.open_files > 256:
            raise ValueError("Research resource budget exceeds limit")


def _apply(budget):
    limits = ((resource.RLIMIT_CPU, budget.cpu_seconds),
              (resource.RLIMIT_AS, budget.address_bytes),
              (resource.RLIMIT_FSIZE, budget.file_bytes),
              (resource.RLIMIT_NOFILE, budget.open_files),
              (resource.RLIMIT_CORE, 0))
    for kind, value in limits:
        _, old_hard = resource.getrlimit(kind)
        if old_hard != resource.RLIM_INFINITY and old_hard < value:
            value = old_hard
        resource.setrlimit(kind, (value, value))
    os.umask(0o077)


def supervise(module, args, directory, budget=Budget()):
    """Run an allowlisted module, retaining only bounded private diagnostic logs.

    Call from a single-threaded parent. The process group is not a security
    boundary; descendants that deliberately detach are out of scope.
    """
    if sys.platform != "linux":
        raise RuntimeError("Linux-only research supervisor")
    if module not in {"qryptoe_pcde.export", "qryptoe_pcde.readiness",
                      "tools.pcde_runtime_probe"}:
        raise ValueError("Module outside qualification allowlist")
    budget.validate()
    directory = Path(directory).resolve(strict=True)
    if not directory.is_dir() or directory.stat().st_mode & 0o077:
        raise ValueError("Expected private diagnostic directory")
    stdout = directory / "stdout.log"
    stderr = directory / "stderr.log"
    # Parent opens bounded-on-write files; child inherits RLIMIT_FSIZE.
    # Exclusive creation and restrictive mode avoid clobbering earlier logs.
    def open_log(path):
        return os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), "wb")
    started = time.monotonic()
    timed_out = False
    with open_log(stdout) as out, open_log(stderr) as err:
        process = subprocess.Popen([sys.executable, "-m", module, *map(str, args)],
                                   stdin=subprocess.DEVNULL, stdout=out, stderr=err,
                                   start_new_session=True, preexec_fn=lambda: _apply(budget))
        try:
            process.wait(timeout=budget.wall_seconds)
        except subprocess.TimeoutExpired:
            timed_out = True
        finally:
            # Clean up descendants in the same session even after leader exit.
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait()
    return {"returncode": process.returncode, "timed_out": timed_out,
            "elapsed_seconds": round(time.monotonic()-started, 4),
            "stdout_bytes": stdout.stat().st_size, "stderr_bytes": stderr.stat().st_size,
            "budget": asdict(budget)}
