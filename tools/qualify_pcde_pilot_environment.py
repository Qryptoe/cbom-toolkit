"""Phase 17 capability preflight and explicitly authorized synthetic run.

No infrastructure creation, host security changes, sudo, customer inputs or
unbounded fallback. Preflight establishes prerequisites, not qualification.
"""
import argparse
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile

from tools.qualify_pcde_cgroup import available, run_unit


def preflight():
    checks = {}
    checks["linux_x86_64"] = sys.platform == "linux" and platform.machine() == "x86_64"
    checks["python_3_12_16"] = sys.version_info[:3] == (3,12,16)
    checks["non_root"] = hasattr(os,"geteuid") and os.geteuid() != 0
    checks["namespace_tools"] = all(shutil.which(x) for x in ("unshare","mount","umount"))
    controllers = Path("/sys/fs/cgroup/cgroup.controllers")
    checks["unified_controllers"] = controllers.is_file() and {"cpu","memory","pids"} <= set(controllers.read_text().split())
    checks["user_manager"], reason = available() if checks["linux_x86_64"] else (False,"unsupported_platform")
    checks["namespace_creation"] = False
    namespace_error = None
    if checks["linux_x86_64"] and checks["namespace_tools"] and checks["non_root"]:
        try:
            # Ephemeral namespace capability only, no mount or storage writes.
            result = subprocess.run(["unshare","--user","--map-root-user","--mount","--propagation","private",
                                     "/bin/true"], stdin=subprocess.DEVNULL, capture_output=True,
                                    text=True, timeout=10)
            checks["namespace_creation"] = result.returncode == 0
            namespace_error = result.stderr[-500:] if result.returncode else None
        except (OSError,subprocess.TimeoutExpired) as exc:
            namespace_error = type(exc).__name__
    return {"status":"prerequisites_present_not_qualified" if all(checks.values()) else "blocked",
            "checks":checks,"user_manager_reason":reason,"namespace_diagnostic":namespace_error,
            "security_gate":"open","pilot_gate":"blocked","combined_execution":"not_run"}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--run-synthetic",action="store_true",
                   help="Run only in an explicitly authorized disposable host")
    p.add_argument("--operator-authorized",action="store_true",
                   help="Operator has approved this synthetic test and teardown")
    a = p.parse_args()
    if a.run_synthetic and not a.operator_authorized:
        p.error("Explicit operator authorization required")
    result = preflight()
    print(json.dumps(result),flush=True)
    if result["status"] == "blocked":
        return 2
    if not a.run_synthetic:
        return 0
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="pcde-storage-") as tmp:
        home=Path(tmp).resolve()
        source,storage,logs = (home/n for n in ("source","storage","logs"))
        for path in (source,storage,logs):
            path.mkdir(mode=0o700)
        (source/"sample.txt").write_text("RSA TLS ML-KEM-768\n",encoding="utf-8")
        rc,out = run_unit("tools.pcde_combined_probe",[storage,source],logs,tasks=16)
        if rc:
            print(json.dumps({"status":"failed_or_environment_blocked","returncode":rc,
                              "combined_execution":"not_qualified","security_gate":"open",
                              "diagnostic":(logs/"stderr.log").read_text(errors="replace")[-1000:]}))
            return 2
        observed=json.loads(out.read_text())
        if observed.get("status")!="passed_scoped" or not all(observed.get(k) is True for k in
            ("cgroup_inherited","generation_verified","source_unchanged","incomplete_rejected","fresh_retry")):
            raise RuntimeError("Combined evidence missing")
        if os.path.ismount(storage) or any(storage.iterdir()):
            raise RuntimeError("Parent storage unexpectedly modified")
        print(json.dumps({"status":"passed_scoped","observed":observed,
                          "parent_mount_unchanged":True,"pilot_gate":"blocked",
                          "limitations":"Synthetic combined test only; no actual OOM or CPU throttling probe, persistent quota, write confinement, network isolation, power loss or independent review."}),flush=True)
    return 0


if __name__=="__main__":
    raise SystemExit(main())
