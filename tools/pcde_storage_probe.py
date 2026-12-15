"""Synthetic storage-budget probe; only inside a fresh private tmpfs mount."""
import errno
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

CAPACITY = 64 * 1024**2
INODES = 512
ROOT = Path(__file__).resolve().parents[1]


def require(condition, label):
    if not condition:
        raise RuntimeError(label)


def verify_mount(path):
    # The supervisor creates a fresh path without whitespace; never fill a
    # generic directory or an existing filesystem when the mount fails.
    entries = Path("/proc/self/mountinfo").read_text().splitlines()
    matches = [line for line in entries if line.split(" - ", 1)[0].split()[4] == str(path)]
    require(len(matches) == 1, "Missing dedicated mount")
    left, right = matches[0].split(" - ", 1)
    options = set(left.split()[5].split(","))
    require(right.split()[0] == "tmpfs" and {"nosuid","nodev","noexec"} <= options,
            "Unexpected mount filesystem or options")
    info = os.statvfs(path)
    require(info.f_blocks * info.f_frsize == CAPACITY and info.f_files == INODES,
            "Unexpected kernel storage capacity")
    return info


def fill_bytes(path):
    target = path / "byte-probe"
    target.mkdir()
    block = b"x" * (1024**2)
    rejected = False
    files = 0
    try:
        # Bounded by a fixed test budget, not until an arbitrary disk is full.
        for i in range(65):
            try:
                with (target / f"{i}.bin").open("xb", buffering=0) as stream:
                    if stream.write(block) != len(block):
                        raise RuntimeError("Unexpected short write")
                files += 1
            except OSError as exc:
                if exc.errno != errno.ENOSPC:
                    raise
                rejected = True
                break
        require(rejected and files == 64, "Byte quota did not reject at boundary")
        return {"complete_files": files, "bytes_written": files * len(block),
                "enospc": rejected}
    finally:
        shutil.rmtree(target)


def fill_inodes(path):
    target = path / "inode-probe"
    target.mkdir()
    available = os.statvfs(path).f_ffree
    require(0 < available <= INODES, "Invalid inode accounting")
    rejected = False
    created = 0
    try:
        for i in range(INODES + 1):
            try:
                (target / str(i)).touch(exist_ok=False)
                created += 1
            except OSError as exc:
                if exc.errno != errno.ENOSPC:
                    raise
                rejected = True
                break
        require(rejected and created == available, "Inode quota did not reject at boundary")
        return {"available_before": available, "files_created": created, "enospc": rejected}
    finally:
        shutil.rmtree(target)


def exercise_pcde(path, source):
    from qryptoe_cbom.input import read_document
    from qryptoe_pcde.export import canonical
    out = path / "artifacts"
    out.mkdir(mode=0o700)
    temp = path / "temp"
    temp.mkdir(mode=0o700)
    env = dict(os.environ, TMPDIR=str(temp), PYTHONDONTWRITEBYTECODE="1")
    b, e, r, cache = [out / n for n in ("bom.json","evidence.json","review.json","cache.json")]
    original = (source / "sample.txt").read_bytes()
    def call(module, *args):
        subprocess.run([sys.executable, "-m", module, *map(str,args)], cwd=ROOT,
                       env=env, check=True, stdin=subprocess.DEVNULL,
                       stdout=subprocess.DEVNULL, timeout=30)
    call("qryptoe_pcde.export",source,"--output",b,"--evidence-output",e,"--cache",cache,"--workers",2)
    call("qryptoe_pcde.readiness",b,e,"--output",r)
    bom, evidence, review = map(read_document,(b,e,r))
    digest = hashlib.sha256(canonical(bom).encode("ascii")).hexdigest()
    require(evidence["cbom_canonical_json_sha256"] == digest and review["forecast"] is None,
            "Artifact compatibility or binding failure")
    require((source/"sample.txt").read_bytes() == original, "Source modified")
    require(cache.is_file(), "Expected cache missing")
    require(all(p.stat().st_mode & 0o077 == 0 for p in (b,e,r,cache)), "Non-private artifact")
    require(all(p.stat().st_dev == path.stat().st_dev for p in (b,e,r,cache)), "Storage placement mismatch")
    return {"artifact_bytes": {p.name:p.stat().st_size for p in (b,e,r,cache)},
            "binding_verified": True, "source_unchanged": True}


def main():
    require(len(sys.argv)==4, "Expected mount, source, parent mount namespace")
    path, source = map(lambda s: Path(s).resolve(strict=True), sys.argv[1:3])
    require(os.readlink("/proc/self/ns/mnt") != sys.argv[3], "Not in separate mount namespace")
    require(path.name=="storage" and path.parent.name.startswith("pcde-storage-")
            and source.parent == path.parent and source.name == "source"
            and path.is_dir() and not any(path.iterdir()), "Not a fresh test path")
    mounted = False
    os.umask(0o077)
    try:
        subprocess.run(["mount","-t","tmpfs","-o","size=64m,nr_inodes=512,mode=0700,nosuid,nodev,noexec",
                        "tmpfs",str(path)],check=True,timeout=10)
        mounted = True
        initial = verify_mount(path)
        bytes_result = fill_bytes(path)
        require(os.statvfs(path).f_bfree == initial.f_bfree, "Byte allocation not recovered")
        inodes_result = fill_inodes(path)
        require(os.statvfs(path).f_ffree == initial.f_ffree, "Inode allocation not recovered")
        result = exercise_pcde(path,source)
        print(json.dumps({"status":"passed_scoped","filesystem":"tmpfs",
                          "capacity_bytes":CAPACITY,"inode_limit":INODES,
                          "byte_probe":bytes_result,"inode_probe":inodes_result,
                          "reclaimed_after_probes":True,"pcde":result,
                          "security_gate":"open","aggregate_gate":"open",
                          "limitations":"Dedicated volatile test storage only; no production persistent-volume quota, general write confinement or combined cgroup/storage qualification."}),flush=True)
    finally:
        if mounted:
            subprocess.run(["umount",str(path)],check=True,timeout=10)
    return 0


if __name__=="__main__":
    raise SystemExit(main())
