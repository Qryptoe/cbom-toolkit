import argparse
import json
import sys
from .engine import scan

def main():
    p = argparse.ArgumentParser(description="Experimental local cryptographic token discovery")
    p.add_argument("directory")
    p.add_argument("--mode", choices=["reference", "serial", "parallel"], default="serial")
    p.add_argument("--workers", type=int, default=2)
    a = p.parse_args()
    try:
        result = scan(a.directory, a.mode, a.workers)
    except (OSError, ValueError, RuntimeError) as exc:
        print("Scan error: " + type(exc).__name__, file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
