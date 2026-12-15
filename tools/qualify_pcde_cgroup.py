"""Qualify aggregate limits via a disposable systemd user service.

No sudo, host controller changes, service installation or fallback to unbounded
execution. Requires an existing user manager with delegated v2 controllers.
"""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import uuid

from qryptoe_cbom.input import read_document
from qryptoe_pcde.export import canonical

ROOT = Path(__file__).resolve().parents[1]


def available():
    if sys.platform != "linux" or not Path("/sys/fs/cgroup/cgroup.controllers").is_file():
        return False, "unified_cgroup_v2_unavailable"
    if not shutil.which("systemd-run") or not shutil.which("systemctl"):
        return False, "systemd_tools_unavailable"
    result = subprocess.run(["systemctl", "--user", "show-environment"],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
    return (True, None) if result.returncode == 0 else (False, "user_manager_unavailable")


def run_unit(module, args, directory, *, tasks):
    if module not in {"tools.pcde_cgroup_probe", "qryptoe_pcde.export", "qryptoe_pcde.readiness", "tools.pcde_combined_probe"}:
        raise ValueError("Not a qualification module")
    unit = "pcde-qualify-" + uuid.uuid4().hex + ".service"
    command = ["systemd-run", "--user", "--wait", "--pipe", "--collect", "--quiet",
               "--unit="+unit, "--property=WorkingDirectory="+str(ROOT),
               "--property=MemoryMax=536870912", "--property=MemorySwapMax=0",
               "--property=TasksMax="+str(tasks), "--property=CPUQuota=50%",
               "--property=RuntimeMaxSec=30s", "--property=TimeoutStopSec=5s",
               "--property=KillMode=control-group", "--property=LimitFSIZE=16777216",
               "--property=LimitCORE=0", "--property=UMask=0077",
               "--property=NoNewPrivileges=yes",
               *(["--property=LimitCPU=30", "--property=LimitAS=1073741824",
                  "--property=LimitNOFILE=128"] if module == "tools.pcde_combined_probe" else []),
               sys.executable, "-m", module, *map(str,args)]
    out, err = directory/"stdout.log", directory/"stderr.log"
    try:
        with out.open("xb") as stdout, err.open("xb") as stderr:
            result = subprocess.run(command, stdout=stdout, stderr=stderr,
                                    stdin=subprocess.DEVNULL, timeout=45)
        return result.returncode, out
    finally:
        # Only this generated transient unit; never stop unrelated services.
        subprocess.run(["systemctl", "--user", "stop", unit],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)


def main():
    os.umask(0o077)
    ok, reason = available()
    if not ok:
        print(json.dumps({"status":"blocked","reason":reason,"aggregate_gate":"open",
                          "storage_quota":"not_tested","security_gate":"open"}))
        return 2
    with tempfile.TemporaryDirectory(prefix="pcde-cgroup-") as tmp:
        home = Path(tmp)
        def invoke(label, module, args=(), tasks=8):
            d = home/label
            d.mkdir(mode=0o700)
            rc, out = run_unit(module, args, d, tasks=tasks)
            if rc:
                print(json.dumps({"status":"failed_or_delegation_blocked","stage":label,
                                  "returncode":rc,"aggregate_gate":"open"}))
                raise RuntimeError("Transient unit did not complete")
            return out
        # Check actual readback first; never run workloads in a fallback group.
        probe = json.loads(invoke("probe","tools.pcde_cgroup_probe").read_text())
        if probe.get("passed") is not True:
            raise RuntimeError("No positive controller evidence")
        source=home/"source"
        source.mkdir(mode=0o700)
        sample=source/"sample.txt"
        sample.write_text("RSA TLS ML-KEM-768\n",encoding="utf-8")
        original=sample.read_bytes()
        bom,evidence=home/"bom.json",home/"evidence.json"
        invoke("export","qryptoe_pcde.export",[source,"--output",bom,"--evidence-output",evidence,"--workers",2],tasks=16)
        review=home/"review.json"
        invoke("review","qryptoe_pcde.readiness",[bom,evidence,"--output",review],tasks=16)
        b,e,r=map(read_document,(bom,evidence,review))
        if (e["cbom_canonical_json_sha256"]!=hashlib.sha256(canonical(b).encode("ascii")).hexdigest()
            or r["forecast"] is not None or sample.read_bytes()!=original):
            raise RuntimeError("Artifact integrity control failed")
        print(json.dumps({"status":"passed_scoped","controller_probe":probe,
                          "export_and_readiness":"passed_under_transient_units",
                          "storage_quota":"not_tested","aggregate_gate":"open","security_gate":"open",
                          "limitations":"Controller readback and task rejection; memory accounting only, no OOM test, no CPU throttling test, no aggregate disk quota or sandbox."},indent=2))
    return 0


if __name__=="__main__":
    raise SystemExit(main())
