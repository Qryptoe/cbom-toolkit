"""Opt-in synthetic combined resource envelope, inside a delegated transient unit."""
import json
import os
from pathlib import Path
import resource
import subprocess
import sys

from qryptoe_pcde.generation import generate, verify_generation
from tools.pcde_cgroup_probe import current_group
from tools.pcde_storage_probe import (CAPACITY, INODES, require, verify_mount,
                                      fill_bytes, fill_inodes)


def verify_controllers():
    group, root = current_group()
    read = lambda name: (root/name).read_text().strip()
    quota, period = map(int, read("cpu.max").split())
    require(int(read("memory.max")) == 512*1024**2 and int(read("memory.swap.max")) == 0,
            "Aggregate memory readback mismatch")
    require(int(read("pids.max")) == 16 and quota*2 == period, "Aggregate task/CPU readback mismatch")
    limits = {}
    for name, expected in (("RLIMIT_CPU",30),("RLIMIT_AS",1024**3),
                           ("RLIMIT_FSIZE",16*1024**2),("RLIMIT_NOFILE",128),("RLIMIT_CORE",0)):
        soft, hard = resource.getrlimit(getattr(resource,name))
        require(0 <= soft <= hard <= expected, "Per-process limit mismatch: "+name)
        limits[name] = [soft,hard]
    return group, limits


def inner(path, source, namespace, expected_group):
    group, limits = verify_controllers()
    require(group == expected_group and os.readlink("/proc/self/ns/mnt") != namespace,
            "Namespace or cgroup inheritance mismatch")
    require(path.name == "storage" and path.parent.name.startswith("pcde-storage-")
            and source.parent == path.parent and source.name == "source"
            and path.is_dir() and not any(path.iterdir()), "Expected fresh dedicated storage")
    original = (source/"sample.txt").read_bytes()
    subprocess.run(["mount","-t","tmpfs","-o",
                    "size=64m,nr_inodes=512,mode=0700,nosuid,nodev,noexec",
                    "tmpfs",str(path)],check=True,timeout=10)
    try:
        initial = verify_mount(path)
        bytes_result = fill_bytes(path)
        require(os.statvfs(path).f_bfree == initial.f_bfree, "Bytes not reclaimed")
        inode_result = fill_inodes(path)
        require(os.statvfs(path).f_ffree == initial.f_ffree, "Inodes not reclaimed")
        temp = path/"temp"
        temp.mkdir(mode=0o700)
        os.environ["TMPDIR"] = str(temp)
        # Reset the Python tempfile cache after setting the dedicated location.
        import tempfile
        tempfile.tempdir = None
        target = path/"generation"
        marker = generate(source,target,workers=2)
        require(verify_generation(target) == marker and marker["status"] == "completed",
                "Generation verification failed")
        require((source/"sample.txt").read_bytes() == original, "Source changed")
        files = sorted(p for p in target.iterdir())
        require(len(files) == 4 and all(p.stat().st_dev == path.stat().st_dev
                                       and p.stat().st_mode & 0o077 == 0 for p in files),
                "Artifact placement or privacy mismatch")
        # Deliberately construct a synthetic incomplete attempt; actual SIGKILL
        # controls are separate regression tests, not claimed by this probe.
        partial = path/"incomplete"
        partial.mkdir(mode=0o700)
        from qryptoe_pcde.private_io import write_private_json
        from qryptoe_cbom.input import read_document
        write_private_json(partial/"bom.json",read_document(target/"bom.json"))
        try:
            verify_generation(partial)
        except (OSError,ValueError):
            rejected = True
        else:
            rejected = False
        require(rejected,"Incomplete attempt accepted")
        retry = path/"retry"
        require(generate(source,retry,workers=1)["status"] == "completed",
                "Fresh retry failed")
        print(json.dumps({"status":"passed_scoped","cgroup_inherited":True,
                          "per_process_limits":limits,"memory_max":512*1024**2,
                          "cpu_quota_percent":50,"tasks_max":16,"storage_bytes":CAPACITY,
                          "inode_limit":INODES,"byte_probe":bytes_result,"inode_probe":inode_result,
                          "reclaimed_after_probes":True,"generation_verified":True,
                          "artifact_bytes":{p.name:p.stat().st_size for p in files},
                          "source_unchanged":True,"incomplete_rejected":True,"fresh_retry":True,
                          "security_gate":"open","pilot_gate":"blocked"}),flush=True)
    finally:
        subprocess.run(["umount",str(path)],check=True,timeout=10)


def main():
    os.umask(0o077)
    sys.dont_write_bytecode = True
    os.environ["PYTHONDONTWRITEBYTECODE"] = "1"
    if len(sys.argv) == 3:
        group,_ = verify_controllers()
        namespace = os.readlink("/proc/self/ns/mnt")
        subprocess.run(["unshare","--user","--map-root-user","--mount","--propagation","private",
                        "--fork","--kill-child=SIGKILL",sys.executable,"-m","tools.pcde_combined_probe",
                        "inner",sys.argv[1],sys.argv[2],namespace,group],
                       check=True,timeout=25,stdin=subprocess.DEVNULL)
    elif len(sys.argv) == 6 and sys.argv[1] == "inner":
        inner(Path(sys.argv[2]).resolve(strict=True),Path(sys.argv[3]).resolve(strict=True),
              sys.argv[4],sys.argv[5])
    else:
        raise ValueError("Unexpected synthetic probe arguments")
    return 0


if __name__=="__main__":
    raise SystemExit(main())
