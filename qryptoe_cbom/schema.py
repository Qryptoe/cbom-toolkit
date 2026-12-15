"""Offline validation against the locally pinned CycloneDX schema bundle."""
import hashlib
import json
from functools import lru_cache
from pathlib import Path

BUNDLE = Path(__file__).resolve().parents[1] / "schemas"

@lru_cache(maxsize=2)
def _validator(version):
    try:
        from jsonschema import Draft7Validator, FormatChecker
        from referencing import Registry, Resource
    except ImportError as exc:
        raise ValueError("Schema validation requires: pip install -r requirements-validation.txt") from exc
    manifest = json.loads((BUNDLE / "manifest.json").read_text(encoding="utf-8"))
    resources = []
    schemas = {}
    for name, expected in manifest["git_blob_sha1"].items():
        raw = (BUNDLE / name).read_bytes()
        actual = hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()
        if actual != expected:
            raise ValueError(f"Schema bundle mismatch: {name}")
        schema = json.loads(raw)
        schemas[name] = schema
        resource = Resource.from_contents(schema)
        resources.append((schema["$id"], resource))
    # Registry's default retrieval function denies unknown resources.
    registry = Registry().with_resources(resources)
    return Draft7Validator(schemas[f"bom-{version}.schema.json"],
                           registry=registry, format_checker=FormatChecker())

def validate_bom(document):
    """Raise ValueError for a schema violation; no remote resolution."""
    if not isinstance(document, dict) or document.get("bomFormat") != "CycloneDX":
        raise ValueError("Expected a CycloneDX JSON object")
    version = document.get("specVersion")
    if version not in ("1.6", "1.7"):
        raise ValueError("Supported specification versions: 1.6 and 1.7")
    validator = _validator(version)
    error = next(validator.iter_errors(document), None)
    if error is not None:
        location = "$" + "".join(f"[{part!r}]" for part in error.absolute_path)
        raise ValueError(f"CycloneDX {version} schema violation at {location}: {error.message}")
    return {"spec_version": version, "schema_release": "1.7.2", "status": "passed",
            "limitations": "JSON schema checks only; no evidence or semantic assurance."}
