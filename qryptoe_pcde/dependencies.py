"""Narrow, offline manifest detectors. Declarations are not installation or use."""
import argparse
import json
import re
import sys
import tomllib
from pathlib import Path
from qryptoe_cbom.input import unique_object, reject_constant, finite_float
from .engine import inventory, read_text, MAX_TOTAL_BYTES, MAX_FINDINGS

FILENAMES = {"pyproject.toml", "package.json", "package-lock.json"}
PYTHON = {"cryptography", "pycryptodome"}
NPM = {"jose", "node-forge"}
REQ_NAME = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9_.-]*)(?=\s*(?:\[|[<>=!~;@]|$))", re.ASCII)
EXACT = re.compile(r"[0-9]{1,9}(?:\.[0-9]{1,9}){1,3}(?:[-+][A-Za-z0-9.-]{1,40})?", re.ASCII)
PY_PIN = re.compile(r"\s*==\s*([0-9]{1,9}(?:\.[0-9]{1,9}){1,3})\s*", re.ASCII)

def pointer(value):
    return str(value).replace("~", "~0").replace("/", "~1")

def normalize_python(name):
    return re.sub(r"[-_.]+", "-", name).lower()

def exact_version(value):
    return value if isinstance(value, str) and EXACT.fullmatch(value) else None

def row(detector, name, source, location, status, version=None, scope=None, qualifier=None):
    return {"detector": detector, "package": name, "source_format": source,
            "source_pointer": location, "status": status, "exact_version_reported": version,
            "scope": scope, "qualifier": qualifier,
            "installation": "not_verified", "operational_use": "not_verified"}

def python_detector(doc):
    rows, gaps = [], []
    project = doc.get("project")
    if not isinstance(project, dict):
        return rows, ["pep621_project_not_reported"]
    dynamic = project.get("dynamic", [])
    if isinstance(dynamic, list) and any(k in dynamic for k in ("dependencies", "optional-dependencies")):
        gaps.append("dynamic_dependencies_not_resolved")
    groups = [("dependencies", "/project/dependencies", project.get("dependencies", []))]
    optional = project.get("optional-dependencies", {})
    if not isinstance(optional, dict):
        gaps.append("invalid_optional_dependencies")
    else:
        # Avoid exposing arbitrary group names; source pointer is local evidence.
        for key, values in sorted(optional.items()):
            groups.append(("optional", "/project/optional-dependencies/" + pointer(key), values))
    for scope, location, requirements in groups:
        if not isinstance(requirements, list):
            gaps.append("invalid_requirement_list")
            continue
        for index, req in enumerate(requirements):
            if not isinstance(req, str) or len(req) > 4096:
                gaps.append("unsupported_requirement")
                continue
            match = REQ_NAME.match(req)
            if not match:
                gaps.append("unsupported_requirement")
                continue
            name = normalize_python(match.group(1))
            if name not in PYTHON:
                continue
            tail = req[match.end():]
            # Only simple unconditional == numeric pins are emitted. Never emit
            # arbitrary version expressions, markers, direct URLs or credentials.
            pin = PY_PIN.fullmatch(tail)
            qualifier = "direct_reference_not_resolved" if "@" in tail else (
                "conditional_or_extra" if ";" in tail or "[" in tail else (
                    "exact_numeric_pin" if pin else "constraint_not_resolved"))
            rows.append(row("python_crypto_manifest", name, "pep621_pyproject",
                            location + "/" + str(index), "declared_name_not_resolved",
                            pin.group(1) if pin else None, scope, qualifier))
    return rows, gaps

def npm_manifest_detector(doc):
    rows, gaps = [], []
    for scope in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
        values = doc.get(scope, {})
        if not isinstance(values, dict):
            gaps.append("invalid_dependency_map")
            continue
        for name in sorted(NPM & values.keys()):
            value = values[name]
            if not isinstance(value, str):
                gaps.append("invalid_dependency_value")
                continue
            # An alias or local/remote spec may not actually designate this package.
            pin = exact_version(value)
            rows.append(row("npm_crypto_manifest", name, "npm_package_json",
                            "/" + scope + "/" + pointer(name), "declared_name_not_resolved",
                            pin, scope, "exact_version" if pin else "constraint_or_source_not_resolved"))
    return rows, gaps

def npm_lock_detector(doc):
    rows, gaps = [], []
    if type(doc.get("lockfileVersion")) is not int or doc["lockfileVersion"] not in (2, 3):
        return rows, ["unsupported_lockfile_version"]
    packages = doc.get("packages")
    if not isinstance(packages, dict):
        return rows, ["invalid_lockfile_packages"]
    for location, record in sorted(packages.items()):
        # Only ordinary node_modules package locations, including nested copies.
        parts = location.split("/")
        if len(parts) < 2 or parts[-2] != "node_modules" or parts[-1] not in NPM:
            continue
        name = parts[-1]
        if any(p in ("", ".", "..") for p in parts) or "\\" in location:
            gaps.append("invalid_lock_package_path")
            continue
        if not isinstance(record, dict):
            gaps.append("invalid_lock_package_record")
            continue
        if record.get("link") is True or ("name" in record and record["name"] != name):
            gaps.append("aliased_or_linked_lock_entry_not_resolved")
            continue
        version = exact_version(record.get("version"))
        rows.append(row("npm_crypto_manifest", name, "npm_package_lock",
                        "/packages/" + pointer(location), "lock_record_not_installed_verified",
                        version, "lock_entry", "recorded_version" if version else "version_not_resolved"))
    return rows, gaps

def detect_manifest(text, filename):
    try:
        if filename == "pyproject.toml":
            rows, reasons = python_detector(tomllib.loads(text))
        else:
            doc = json.loads(text, object_pairs_hook=unique_object, parse_constant=reject_constant,
                             parse_float=finite_float)
            if not isinstance(doc, dict):
                raise ValueError("Expected manifest object")
            rows, reasons = (npm_manifest_detector(doc) if filename == "package.json"
                             else npm_lock_detector(doc))
    except (ValueError, RecursionError):
        rows, reasons = [], ["unparsed_manifest"]
    return rows, reasons

def scan_dependencies(root):
    paths, excluded = inventory(Path(root), {".toml", ".json"}, filenames=FILENAMES)
    # Non-target files are out of scope rather than per-file discovery failures.
    gaps = [{"path": p, "reason": why} for p, why in excluded if why != "file_type_excluded"]
    findings = []
    total = 0
    for path, relative in paths:
        _, text, reason, count = read_text(path)
        total += count
        if total > MAX_TOTAL_BYTES:
            raise ValueError("Actual bytes exceed corpus limit")
        if reason:
            gaps.append({"path": relative, "reason": reason})
            continue
        rows, reasons = detect_manifest(text, Path(relative).name)
        findings.extend({"path": relative, **entry} for entry in rows)
        gaps.extend({"path": relative, "reason": why} for why in reasons)
        if len(findings) + len(gaps) > MAX_FINDINGS:
            raise ValueError("Report limit exceeded")
    return {"format": "qryptoe-pcde-library-observations/0.1",
            "detectors": ["python_crypto_manifest", "npm_crypto_manifest"],
            "eligible_manifests": len(paths), "read_attempts": len(paths), "bytes_read": total,
            "observations": findings, "coverage_gaps": gaps,
            "limitations": "Four allowlisted package names only; no resolution, integrity, installed-version, runtime use, transitive graph or completeness assurance."}

def main():
    p = argparse.ArgumentParser(description="Experimental local crypto library manifest discovery")
    p.add_argument("directory")
    args = p.parse_args()
    try:
        report = scan_dependencies(args.directory)
    except (OSError, ValueError, RuntimeError) as exc:
        print("Scan error: " + type(exc).__name__, file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
