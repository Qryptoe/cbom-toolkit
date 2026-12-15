import argparse
import json
import sys
from pathlib import Path
from . import inspect_bom

def main():
    parser = argparse.ArgumentParser(description="Inspect a local CycloneDX JSON inventory")
    parser.add_argument("input", type=Path)
    args = parser.parse_args()
    try:
        report = inspect_bom(json.loads(args.input.read_text(encoding="utf-8")))
    except (OSError, ValueError, RecursionError) as exc:
        print(f"Input error: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0

if __name__ == "__main__":
    sys.exit(main())
