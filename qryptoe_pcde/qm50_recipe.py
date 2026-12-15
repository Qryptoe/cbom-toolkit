"""Synthetic validation recipes. Reuse checked procedure, never acceptance.

No commands, remote access, deployment, real cryptographic assurance, or
authorization. Results bind to exact synthetic inputs; hashes are not signatures.
"""
from dataclasses import dataclass
import hashlib
import json
import re

MAX_CHECKS=16
MAX_APPS=10000
ID=re.compile(r"[A-Za-z0-9_.-]{1,80}")
HEX=re.compile(r"[0-9a-f]{64}")
VERSION="qm50-synthetic-validation/0.1"
CHECK_FIELDS={
    "protocol":"tls_version",
    "key_exchange":"kem",
    "peer_verification":"peer_verified",
    "rollback":"rollback_tested",
}
VALUES={
    "tls_version":frozenset(("TLS1.2","TLS1.3")),
    "kem":frozenset(("ML-KEM-512","ML-KEM-768","ML-KEM-1024","classical")),
    "peer_verified":frozenset((True,False)),
    "rollback_tested":frozenset((True,False)),
}


def digest(value):
    return hashlib.sha256(json.dumps(value,sort_keys=True,separators=(",",":"),
                       ensure_ascii=True,allow_nan=False).encode("ascii")).hexdigest()


def valid_id(x):
    return isinstance(x,str) and ID.fullmatch(x) is not None


def valid_value(field,value):
    if field in ("peer_verified","rollback_tested"):
        return type(value) is bool
    return isinstance(value,str) and value in VALUES[field]


@dataclass(frozen=True)
class QualifiedRecipe:
    recipe_id: str
    revision: str
    checks: tuple
    recipe_sha256: str


def qualify(recipe):
    if not isinstance(recipe,dict) or set(recipe)!={"format","recipe_id","revision","checks"} or recipe["format"]!=VERSION:
        raise ValueError("Invalid recipe")
    if not valid_id(recipe["recipe_id"]) or not valid_id(recipe["revision"]):
        raise ValueError("Invalid recipe identity")
    rows=recipe["checks"]
    if not isinstance(rows,list) or not 1<=len(rows)<=MAX_CHECKS:
        raise ValueError("Invalid checks")
    compiled=[]
    seen=set()
    for row in rows:
        if not isinstance(row,dict) or set(row)!={"id","expected"}:
            raise ValueError("Invalid check")
        i=row["id"]
        if not isinstance(i,str) or i not in CHECK_FIELDS or i in seen:
            raise ValueError("Unknown or duplicate check")
        field=CHECK_FIELDS[i]
        if not valid_value(field,row["expected"]):
            raise ValueError("Invalid expected value")
        seen.add(i)
        compiled.append((i,field,row["expected"]))
    if seen!=set(CHECK_FIELDS):
        raise ValueError("All synthetic acceptance checks required")
    return QualifiedRecipe(recipe["recipe_id"],recipe["revision"],tuple(compiled),digest(recipe))


def check_context(context):
    if not isinstance(context,dict) or set(context)!={"application_id","deployment_revision","run_id","observed"}:
        raise ValueError("Invalid context")
    if any(not valid_id(context[k]) for k in ("application_id","deployment_revision","run_id")):
        raise ValueError("Invalid context identity")
    observed=context["observed"]
    if not isinstance(observed,dict) or set(observed)-set(VALUES):
        raise ValueError("Unknown observation field")
    if any(v is not None and not valid_value(k,v) for k,v in observed.items()):
        raise ValueError("Invalid observation")


def execute(qualified,context):
    # A trusted, local compiled procedure; never accept an untrusted serialized
    # QualifiedRecipe. Freshly evaluate every check on every supplied context.
    if not isinstance(qualified,QualifiedRecipe):
        raise ValueError("Expected qualified procedure")
    check_context(context)
    rows=[]
    for i,field,expected in qualified.checks:
        value=context["observed"].get(field)
        status="unknown" if value is None else "pass" if type(value) is type(expected) and value==expected else "fail"
        rows.append({"id":i,"expected":expected,"observed":value,"status":status})
    complete=all(r["status"]=="pass" for r in rows)
    return {"format":VERSION,"recipe_sha256":qualified.recipe_sha256,
            "context_sha256":digest(context),"application_id":context["application_id"],
            "deployment_revision":context["deployment_revision"],"run_id":context["run_id"],
            "checks":rows,"status":"synthetic_checks_passed" if complete else "not_accepted",
            "execution_authorized":False,"operational_security_verified":False}


def verify_result(recipe,context,result):
    """Recompute exact expected record; detect stale/incomplete/altered results.

    This establishes internal consistency only, not authenticity or proof of
    execution. No replay protection without an external trusted run ledger.
    """
    try:
        expected=execute(qualify(recipe),context)
        return isinstance(result,dict) and digest(result)==digest(expected)
    except (ValueError,TypeError,KeyError,RecursionError):
        return False


def run_batch(recipe,contexts,*,reuse=False):
    if type(reuse) is not bool or not isinstance(contexts,list) or not 1<=len(contexts)<=MAX_APPS:
        raise ValueError("Invalid synthetic batch")
    identities=set()
    for c in contexts:
        check_context(c)
        key=(c["application_id"],c["deployment_revision"],c["run_id"])
        if key in identities:
            raise ValueError("Duplicate application run identity")
        identities.add(key)
    qualified=qualify(recipe) if reuse else None
    rows=[execute(qualified if reuse else qualify(recipe),c) for c in contexts]
    return {"results":rows,"qualification_calls":1 if reuse else len(contexts),
            "execution_calls":len(rows),"checks_executed":sum(len(r["checks"]) for r in rows),
            "execution_authorized":False}
