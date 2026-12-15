"""Qualify isolated storage without sudo or mounting in the parent namespace."""
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile


def main():
    if sys.platform!="linux" or not all(shutil.which(x) for x in ("unshare","mount","umount")):
        print(json.dumps({"status":"blocked","reason":"namespace_tools_unavailable","storage_gate":"open"}))
        return 2
    # No fallback to a normal filesystem, privileged runner or host mount.
    namespace = os.readlink("/proc/self/ns/mnt")
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="pcde-storage-") as tmp:
        root=Path(tmp).resolve()
        storage,source=root/"storage",root/"source"
        storage.mkdir(mode=0o700)
        source.mkdir(mode=0o700)
        (source/"sample.txt").write_text("RSA TLS ML-KEM-768\n",encoding="utf-8")
        args=["unshare","--user","--map-root-user","--mount","--propagation","private",
              "--fork","--kill-child=SIGKILL",sys.executable,"-m","tools.pcde_storage_probe",
              str(storage),str(source),namespace]
        p=subprocess.Popen(args,stdin=subprocess.DEVNULL,start_new_session=True)
        try:
            rc=p.wait(timeout=100)
        except subprocess.TimeoutExpired:
            os.killpg(p.pid,signal.SIGKILL)
            p.wait()
            print(json.dumps({"status":"failed","reason":"storage_probe_timeout","storage_gate":"open"}))
            return 2
        if rc:
            print(json.dumps({"status":"failed_or_namespace_blocked","returncode":rc,"storage_gate":"open"}))
            return 2
        if any(storage.iterdir()) or os.path.ismount(storage):
            raise RuntimeError("Unexpected parent mount or residual storage")
        print(json.dumps({"status":"passed_scoped","parent_mount_unchanged":True,"storage_gate":"open"}))
    return 0


if __name__=="__main__":
    raise SystemExit(main())
