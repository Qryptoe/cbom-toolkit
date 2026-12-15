"""Experimental completion protocol for a trusted local PCDE generation.

A valid completion manifest is required by this entry point. Legacy individual
CLI files are not completion records. No authentication or tenant isolation.
"""
import argparse
import os
import stat
import sys
from pathlib import Path

from qryptoe_cbom.input import read_document
from .export import discover
from .private_io import write_private_json, write_private_json_pair
from .readiness import build_review, digest

FORMAT = "qryptoe-pcde-completed-generation/0.1"
NAMES = ("bom.json", "evidence.json", "review.json")
MARKER = "complete.json"


def private_directory(path):
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_mode & 0o077:
        raise ValueError("Expected private non-symlink generation directory")


def sync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def manifest_for(documents):
    return {"format": FORMAT, "status": "completed",
            "content_sha256": {name: digest(value)
                               for name, value in zip(NAMES, documents, strict=True)},
            "scope": "local_discovery_and_readiness_review",
            "authenticity": "not_authenticated"}


def load_verified_generation(directory):
    """Load one verified content snapshot; trusted stable directory required."""
    directory = Path(directory)
    private_directory(directory)
    paths = [directory / name for name in (MARKER, *NAMES)]
    for path in paths:
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077:
            raise ValueError("Expected private regular generation artifact")
    marker, *documents = map(read_document, paths)
    if marker != manifest_for(documents):
        raise ValueError("Generation completion manifest mismatch")
    bom, evidence, review = documents
    if review != build_review(bom, evidence):
        raise ValueError("Generation review mismatch")
    return marker, documents


def verify_generation(directory):
    """Reject absent, malformed or mismatched completion records."""
    return load_verified_generation(directory)[0]


def generate(root, directory, workers=2):
    """Create a new generation, never resume or overwrite an interrupted one."""
    if sys.platform != "linux":
        raise ValueError("Generation qualification is Linux only")
    source = Path(root)
    if source.is_symlink():
        raise ValueError("Source must not be a symlink")
    source = source.resolve(strict=True)
    directory = Path(directory)
    target = directory.resolve()
    if target == source or source in target.parents:
        raise ValueError("Generation directory must be outside source")
    directory.mkdir(mode=0o700, exist_ok=False)
    private_directory(directory)
    sync_directory(directory.parent)
    bom, evidence = discover(source, workers)
    review = build_review(bom, evidence)
    write_private_json_pair(directory / NAMES[0], bom, directory / NAMES[1], evidence)
    write_private_json(directory / NAMES[2], review)
    # Persist directory entries before publishing the completion marker.
    # No cleanup on failure: incomplete generations are retained for review,
    # and a retry must use a fresh directory.
    sync_directory(directory)
    write_private_json(directory / MARKER, manifest_for((bom, evidence, review)))
    sync_directory(directory)
    return verify_generation(directory)


def main():
    parser = argparse.ArgumentParser(description="Experimental PCDE completed generation")
    actions = parser.add_subparsers(dest="action", required=True)
    run = actions.add_parser("run")
    run.add_argument("source")
    run.add_argument("directory")
    run.add_argument("--workers", type=int, default=2)
    verify = actions.add_parser("verify")
    verify.add_argument("directory")
    args = parser.parse_args()
    try:
        result = (generate(args.source, args.directory, args.workers)
                  if args.action == "run" else verify_generation(args.directory))
    except (OSError, ValueError, TypeError, KeyError, RuntimeError, RecursionError, ImportError) as exc:
        print("Generation error: " + type(exc).__name__, file=sys.stderr)
        return 2
    print(result["status"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
