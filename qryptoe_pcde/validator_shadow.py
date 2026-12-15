"""Opt-in research shadow check. Never substitutes for authoritative validation."""
import hashlib
import importlib.metadata
import json
from functools import lru_cache
from time import perf_counter_ns
from qryptoe_cbom.schema import BUNDLE

def reject_external(uri):
    raise ValueError("Unregistered schema retrieval denied")

@lru_cache(maxsize=1)
def compile_validators():
    import jsonschema_rs
    manifest=json.loads((BUNDLE/"manifest.json").read_text(encoding="utf-8"))
    schemas={}
    resources=[]
    for name,expected in manifest["git_blob_sha1"].items():
        raw=(BUNDLE/name).read_bytes()
        actual=hashlib.sha1(b"blob "+str(len(raw)).encode("ascii")+b"\0"+raw).hexdigest()
        if actual!=expected:
            raise ValueError("Schema bundle mismatch")
        schema=json.loads(raw)
        schemas[name]=schema
        resources.append((schema["$id"],schema))
    registry=jsonschema_rs.Registry(resources, draft=jsonschema_rs.Draft7, retriever=reject_external)
    return {version:jsonschema_rs.Draft7Validator(schemas[f"bom-{version}.schema.json"],
             registry=registry,offline=True,validate_formats=True)
            for version in ("1.6","1.7")}

def check_shadow(bom):
    """Call only after successful authoritative validation of this generated BOM."""
    start=perf_counter_ns()
    try:
        compiled=compile_validators()
        if not compiled[bom["specVersion"]].is_valid(bom):
            raise ValueError("Research shadow rejected authoritative CBOM")
    except (KeyError, TypeError) as exc:
        raise ValueError("Research shadow could not validate CBOM") from exc
    return {"status":"agreement_on_accepted_generated_bom",
            "authority":"python_jsonschema","candidate":"jsonschema-rs",
            "candidate_version":importlib.metadata.version("jsonschema-rs"),
            "elapsed_ns":perf_counter_ns()-start,
            "adoption_gate":"blocked_general_equivalence",
            "limitations":"Additional acceptance check only; never an alternative validation authority."}
