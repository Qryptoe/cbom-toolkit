"""Synthetic controls for the Linux supervisor; never run on customer data."""
import json
import os
import resource
import sys
import time
import signal
import subprocess
from pathlib import Path


def main():
    mode = sys.argv[1]
    if mode == "limits":
        print(json.dumps({name: resource.getrlimit(getattr(resource, name))
                          for name in ("RLIMIT_CPU", "RLIMIT_AS", "RLIMIT_FSIZE",
                                       "RLIMIT_NOFILE", "RLIMIT_CORE")}))
        return 0
    if mode == "cpu":
        while True:
            pass
    if mode == "memory":
        try:
            bytearray(512 * 1024**2)
        except MemoryError:
            return 42
        return 1
    if mode == "file":
        signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
        try:
            with open(sys.argv[2], "wb", buffering=0) as stream:
                for _ in range(64):
                    stream.write(b"x"*4096)
        except OSError:
            return 43
        return 1
    if mode == "wall":
        # A same-process-group child is part of the timeout test.
        child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
        Path(sys.argv[2]).write_text(str(child.pid), encoding="ascii")
        time.sleep(30)
        return 1
    raise ValueError("Unknown synthetic probe")


if __name__ == "__main__":
    raise SystemExit(main())
