"""Verify the retained wheel lock and SBOM for the Linux PCDE candidate.

The historical acquisition is preserved; this replay is not signed provenance.
No customer inputs, package credentials, or production deployment.
"""
import argparse
from email.parser import BytesParser
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
PINS = ROOT / "requirements-pcde-pilot-linux-py312.txt"
LOCK = ROOT / "requirements-pcde-pilot-linux-py312.lock"
MANIFEST = ROOT / "docs/evidence/pcde-phase16g-wheels-2026-12-15.json"
RETAINED_SBOM = ROOT / "docs/evidence/pcde-phase16g-sbom-2026-12-15.cdx.json"


def normalized(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def require(condition, label):
    if not condition:
        raise RuntimeError(label)


def run(*args, capture=False):
    return subprocess.run([str(x) for x in args], cwd=ROOT, check=True,
                          text=True, stdout=subprocess.PIPE if capture else None,
                          timeout=180).stdout


def pip(python, *args, capture=False):
    return run(python, "-m", "pip", "--isolated", *args, capture=capture)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--cli", required=True, type=Path)
    args = parser.parse_args()
    require(sys.version_info[:3] == (3, 12, 16) and sys.platform == "linux"
            and platform.machine() == "x86_64", "Unsupported candidate environment")
    pins = {}
    for line in PINS.read_text(encoding="utf-8").splitlines():
        if not line or line.startswith("#"):
            continue
        name, version = line.split("==")
        key = normalized(name.split("[")[0])
        require(key not in pins, "Duplicate pin")
        pins[key] = (name, version)
    require(len(pins) == 21, "Unexpected candidate package count")
    retained = json.loads(MANIFEST.read_text(encoding="utf-8"))
    expected = {row["name"]: row for row in retained["wheels"]}
    require(len(retained["wheels"]) == len(expected) == len(pins) and set(expected) == set(pins), "Retained manifest incomplete")
    lock_lines = [line for line in LOCK.read_text(encoding="utf-8").splitlines() if line and not line.startswith("#")]
    expected_lines = [f"{pins[k][0]}=={pins[k][1]} --hash=sha256:{expected[k]['sha256']}" for k in sorted(pins)]
    require(lock_lines == expected_lines, "Retained lock and manifest disagree")
    require(all(expected[k]["version"] == pins[k][1] and re.fullmatch(r"[0-9a-f]{64}", expected[k]["sha256"]) for k in pins), "Invalid retained wheel metadata")
    retained_sbom = json.loads(RETAINED_SBOM.read_text(encoding="utf-8"))
    retained_components = {(normalized(x["name"]), x["version"]) for x in retained_sbom["components"]}
    require(retained_sbom.get("bomFormat") == "CycloneDX" and len(retained_sbom["components"]) == len(pins) and retained_components == {(k, v[1]) for k, v in pins.items()}, "Retained SBOM inventory mismatch")
    with tempfile.TemporaryDirectory(prefix="pcde-supply-") as tmp:
        directory = Path(tmp)
        wheels = directory / "wheels"
        wheels.mkdir()
        pip(sys.executable, "download", "--index-url", "https://pypi.org/simple",
            "--only-binary=:all:", "--no-deps", "--no-cache-dir",
            "--require-hashes", "--dest", wheels, "-r", LOCK)
        records = {}
        for wheel in sorted(wheels.glob("*.whl")):
            with zipfile.ZipFile(wheel) as archive:
                metadata = [n for n in archive.namelist() if n.endswith(".dist-info/METADATA")]
                require(len(metadata) == 1, "Unexpected wheel metadata")
                info = BytesParser().parsebytes(archive.read(metadata[0]))
            key = normalized(info["Name"])
            require(key in pins and key not in records and info["Version"] == pins[key][1],
                    "Wheel does not match observed pin")
            records[key] = {"name": key, "version": info["Version"], "wheel": wheel.name,
                            "sha256": hashlib.sha256(wheel.read_bytes()).hexdigest()}
        require(set(records) == set(pins), "Wheel inventory incomplete")
        require(records == expected, "Downloaded wheel differs from retained manifest")
        lock = LOCK
        print(json.dumps({"retained_lock_verified": True, "wheels": list(records.values())}), flush=True)
        env = directory / "replay"
        run(sys.executable, "-m", "venv", env)
        python = env / "bin" / "python"
        pip(python, "install", "--no-index", "--find-links", wheels,
            "--only-binary=:all:", "--require-hashes", "-r", lock)
        pip(python, "check")
        installed = {normalized(x["name"]): x["version"] for x in
                     json.loads(pip(python, "list", "--format=json", capture=True))
                     if normalized(x["name"]) not in {"pip", "setuptools"}}
        require(installed == {k: v[1] for k, v in pins.items()}, "Replay inventory mismatch")
        run(python, "-m", "unittest", "discover", "-s", "tests", "-p", "test_pcde*.py")
        run(python, "-m", "tools.qualify_pcde_cli", "--cli", args.cli.resolve())
        run(python, "-m", "tools.qualify_pcde_reliability")
        run(python, "-m", "tools.qualify_pcde_runtime")
        run(python, "-m", "tools.qualify_pcde_schedule")
        run(python, "-m", "tools.qualify_pcde_cost")
        # Separate audit tooling from the replayed candidate environment.
        audit = directory / "audit"
        run(sys.executable, "-m", "venv", audit)
        audit_python = audit / "bin" / "python"
        pip(audit_python, "install", "--index-url", "https://pypi.org/simple",
            "--only-binary=:all:", "pip-audit==2.10.1")
        sbom = directory / "sbom.json"
        outcome = subprocess.run([str(audit_python), "-m", "pip_audit", "--strict",
                                  "--require-hashes", "--disable-pip",
                                  "-r", str(lock), "--format", "cyclonedx-json",
                                  "--output", str(sbom)], cwd=ROOT, timeout=180)
        document = json.loads(sbom.read_text(encoding="utf-8"))
        require(document.get("bomFormat") == "CycloneDX", "Unexpected SBOM format")
        components = {(normalized(x["name"]), x["version"]) for x in document.get("components", [])}
        require(len(document.get("components", [])) == len(installed) and components == set(installed.items()) == retained_components, "SBOM package inventory mismatch")
        print(json.dumps({"package_sbom": document}), flush=True)
        require(outcome.returncode == 0, "Vulnerability audit did not pass")
        require(not document.get("vulnerabilities"), "SBOM contains reported vulnerabilities")
        print(json.dumps({"passed": True, "source_commit": os.environ.get("GITHUB_SHA"),
                          "run_id": os.environ.get("GITHUB_RUN_ID"),
                          "python": platform.python_version(), "platform": platform.platform(),
                          "packages": len(installed), "wheel_hash_replay": True, "retained_lock_verified": True,
                          "audit": "no known vulnerabilities reported for pinned packages",
                          "sbom_components": len(components), "security_gate": "open",
                          "supply_chain_gate": "open_pending_independent_provenance_review",
                          "limitations": "Retained wheel lock replay only; unsigned wheel hashes, audit tooling and interpreter binary not locked, OS/native dependencies and research validator excluded."},
                         indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
