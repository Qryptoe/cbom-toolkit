import argparse
import json
import sys
from .engine import scan
from .cache import scan_incremental

def main():
    p = argparse.ArgumentParser(description="Experimental local cryptographic token discovery")
    p.add_argument("directory")
    p.add_argument("--mode", choices=["reference", "serial", "parallel", "incremental", "adaptive"], default="serial")
    p.add_argument("--workers", type=int, default=2)
    p.add_argument('--cache', help='Trusted local cache path outside the scan root (incremental mode only)')
    a = p.parse_args()
    if (a.mode in ('incremental', 'adaptive')) != bool(a.cache):
        p.error('--cache is required only for incremental or adaptive mode')
    try:
        result = scan_incremental(a.directory, a.cache, a.workers if a.mode == 'adaptive' else 1) if a.mode in ('incremental', 'adaptive') else scan(a.directory, a.mode, a.workers)
    except (OSError, ValueError, RuntimeError) as exc:
        print("Scan error: " + type(exc).__name__, file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
