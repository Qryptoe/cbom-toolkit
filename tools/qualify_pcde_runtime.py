"""Exercise actual PCDE and synthetic OS resource limit controls."""
import hashlib
import json
import os
import signal
import tempfile
import time
from pathlib import Path
from qryptoe_cbom.input import read_document
from qryptoe_pcde.export import canonical
from tools.pcde_runtime_supervisor import Budget, supervise


def main():
    checks = []
    def record(name, result, ok):
        checks.append({"control": name, "passed": bool(ok), "execution": result})
        if not ok:
            raise RuntimeError("Runtime control failed: " + name)
    with tempfile.TemporaryDirectory(prefix="pcde-runtime-") as tmp:
        home = Path(tmp)
        source = home / "source"
        source.mkdir(mode=0o700)
        (source / "synthetic.py").write_text("RSA TLS ML-KEM-768\n", encoding="utf-8")
        original = (source / "synthetic.py").read_bytes()
        def invoke(label, module, args=(), budget=Budget()):
            directory = home / label
            directory.mkdir(mode=0o700)
            result = supervise(module, args, directory, budget)
            return result, directory
        default = Budget()
        r, d = invoke("limits", "tools.pcde_runtime_probe", ["limits"])
        observed = json.loads((d/"stdout.log").read_text())
        expected = {"RLIMIT_CPU": default.cpu_seconds, "RLIMIT_AS": default.address_bytes,
                    "RLIMIT_FSIZE": default.file_bytes, "RLIMIT_NOFILE": default.open_files,
                    "RLIMIT_CORE": 0}
        record("inherited_hard_limits", r, r["returncode"] == 0 and all(
            0 <= observed[k][0] == observed[k][1] <= v for k,v in expected.items()))
        r, _ = invoke("cpu", "tools.pcde_runtime_probe", ["cpu"], Budget(cpu_seconds=1,wall_seconds=10))
        record("cpu_hard_limit",r,not r["timed_out"] and r["returncode"] == -signal.SIGKILL)
        r, _ = invoke("memory", "tools.pcde_runtime_probe", ["memory"], Budget(address_bytes=128*1024**2))
        record("address_space_limit",r,r["returncode"]==42 and not r["timed_out"])
        path=home/"limited.bin"
        r,_=invoke("file","tools.pcde_runtime_probe",["file",path],Budget(file_bytes=8192))
        record("file_size_limit",r,r["returncode"]==43 and path.stat().st_size==8192)
        pidfile=home/"child.pid"
        r,_=invoke("wall","tools.pcde_runtime_probe",["wall",pidfile],Budget(wall_seconds=2))
        pid=int(pidfile.read_text())
        def stopped():
            try:
                # An orphan zombie has ceased execution even if init has not reaped it.
                stat=Path(f"/proc/{pid}/stat").read_text()
                return stat.rsplit(")",1)[1].split()[0]=="Z"
            except FileNotFoundError:
                return True
        for _ in range(40):
            if stopped():
                break
            time.sleep(0.05)
        record("wall_timeout_group_cleanup",r,r["timed_out"] and r["returncode"]==-signal.SIGKILL and stopped())
        b,e=home/"bom.json",home/"evidence.json"
        r,_=invoke("export","qryptoe_pcde.export",[source,"--output",b,"--evidence-output",e,"--workers",2])
        bom,evidence=read_document(b),read_document(e)
        binding=hashlib.sha256(canonical(bom).encode("ascii")).hexdigest()
        record("bounded_export",r,r["returncode"]==0 and not r["timed_out"]
               and evidence["cbom_canonical_json_sha256"]==binding
               and (source/"synthetic.py").read_bytes()==original)
        review=home/"review.json"
        r,_=invoke("review","qryptoe_pcde.readiness",[b,e,"--output",review])
        record("bounded_readiness",r,r["returncode"]==0 and not r["timed_out"]
               and read_document(review)["forecast"] is None)
    print(json.dumps({"passed":True,"controls":checks,"control_count":len(checks),
                      "security_gate":"open","scope":"Linux trusted synthetic workloads",
                      "limitations":"Per-process CPU/address-space/file-size/descriptor caps and process-group timeout only. No aggregate memory, CPU, process-count or storage quota; no sandbox or detached-process guarantee."},indent=2))
    return 0


if __name__=="__main__":
    raise SystemExit(main())
