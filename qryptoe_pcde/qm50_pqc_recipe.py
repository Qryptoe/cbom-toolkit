"""QM50 primitive qualification experiment, synthetic and local only.

Real library operations with fresh ephemeral keys per application/run.
Not a TLS protocol, FIPS validation, live deployment or authenticated evidence.
No secret bytes, private keys or shared-secret digests leave the function.
"""
from dataclasses import dataclass
import hashlib
import hmac
import json
import re
import uuid

FORMAT="qm50-local-pqc-primitive-recipe/0.1"
CHECKS=("kem_roundtrip","kem_altered_ciphertext_differs","signature_valid",
        "signature_altered_message_rejected","signature_wrong_context_rejected")
KEMS=("ML-KEM-512","ML-KEM-768","ML-KEM-1024")
SIGNATURES=("ML-DSA-44","ML-DSA-65","ML-DSA-87")
FAULTS=("none","altered_ciphertext","altered_message")
ID=re.compile(r"[A-Za-z0-9_.-]{1,80}")
MAX_APPLICATIONS=1000

class UnsupportedParameterSet(ValueError):
    """Requested parameter set unavailable in the installed API."""

def digest(value):
    return hashlib.sha256(json.dumps(value,sort_keys=True,separators=(",",":"),
                       ensure_ascii=True,allow_nan=False).encode("ascii")).hexdigest()

def hash_bytes(value):
    return hashlib.sha256(value).hexdigest()

def recipe(kem="ML-KEM-768",signature="ML-DSA-65"):
    return {"format":FORMAT,"kem":kem,"signature":signature,"checks":list(CHECKS)}

@dataclass(frozen=True)
class PreparedRecipe:
    kem: str
    signature: str
    sha256: str
    kem_type: object
    signature_type: object


def qualify(spec):
    if not isinstance(spec,dict) or set(spec)!={"format","kem","signature","checks"}:
        raise ValueError("Invalid recipe")
    if (spec["format"]!=FORMAT or spec["kem"] not in KEMS or
            spec["signature"] not in SIGNATURES or spec["checks"]!=list(CHECKS)):
        raise ValueError("Unsupported recipe or incomplete checks")
    # Optional cryptography dependency imported only when invoked.
    from cryptography.hazmat.primitives.asymmetric import mlkem,mldsa
    kem_type=getattr(mlkem,spec["kem"].replace("-","")+"PrivateKey",None)
    signature_type=getattr(mldsa,spec["signature"].replace("-","")+"PrivateKey",None)
    if kem_type is None or signature_type is None:
        raise UnsupportedParameterSet("Requested parameter set unavailable; no substitution")
    return PreparedRecipe(spec["kem"],spec["signature"],digest(spec),kem_type,signature_type)


def validate_context(row):
    if not isinstance(row,dict) or set(row)!={"application_id","deployment_revision","fault"}:
        raise ValueError("Invalid synthetic application context")
    if any(not isinstance(row[k],str) or ID.fullmatch(row[k]) is None
           for k in ("application_id","deployment_revision")) or row["fault"] not in FAULTS:
        raise ValueError("Invalid context identity or fault")


def flip_first(raw):
    return bytes((raw[0]^1,))+raw[1:]


def execute(prepared,row,run_id):
    """Fresh KEM and signature operations, even when a required check fails."""
    from cryptography.exceptions import InvalidSignature
    if not isinstance(prepared,PreparedRecipe) or not isinstance(run_id,str) or ID.fullmatch(run_id) is None:
        raise ValueError("Trusted prepared recipe and run identifier required")
    validate_context(row)
    # Sign a run-bound synthetic message, never customer material.
    message=json.dumps({"format":FORMAT,"context":row,"run_id":run_id,
                        "recipe_sha256":prepared.sha256},sort_keys=True,separators=(",",":")).encode("ascii")
    domain=b"QM50-LOCAL-PRIMITIVE-TEST-V1"
    kem=prepared.kem_type.generate()
    secret,ciphertext=kem.public_key().encapsulate()
    altered=flip_first(ciphertext)
    selected=altered if row["fault"]=="altered_ciphertext" else ciphertext
    recovered=kem.decapsulate(selected)
    # ML-KEM implicit rejection: a changed valid-length ciphertext yields a
    # different secret. This is not an authenticated ciphertext rejection API.
    changed=kem.decapsulate(altered)
    roundtrip=hmac.compare_digest(secret,recovered)
    different=not hmac.compare_digest(secret,changed)
    signer=prepared.signature_type.generate()
    public=signer.public_key()
    signature=signer.sign(message,context=domain)
    def verifies(data,context):
        try:
            public.verify(signature,data,context=context)
            return True
        except InvalidSignature:
            return False
    signature_ok=verifies(message+b"!" if row["fault"]=="altered_message" else message,domain)
    altered_message=not verifies(message+b"!",domain)
    wrong_context=not verifies(message,domain+b"-WRONG")
    results=dict(zip(CHECKS,(roundtrip,different,signature_ok,altered_message,wrong_context),strict=True))
    # Only public/nonsecret artifact digests and observed outcomes are retained.
    return {"format":FORMAT,"application_id":row["application_id"],
            "deployment_revision":row["deployment_revision"],"run_id":run_id,
            "context_sha256":digest(row),"recipe_sha256":prepared.sha256,
            "kem":prepared.kem,"signature_algorithm":prepared.signature,
            "synthetic_fault":row["fault"],"checks":results,
            "message_sha256":hash_bytes(message),"ciphertext_sha256":hash_bytes(ciphertext),
            "signature_sha256":hash_bytes(signature),
            "status":"synthetic_primitive_checks_passed" if all(results.values()) else "not_accepted",
            "operation_counts":{"kem_keygen":1,"encapsulate":1,"decapsulate":2,
                                "signature_keygen":1,"sign":1,"verify":3},
            "execution_authorized":False,"operational_security_verified":False}


def run_batch(spec,contexts,*,reuse=False):
    if type(reuse) is not bool or not isinstance(contexts,list) or not 1<=len(contexts)<=MAX_APPLICATIONS:
        raise ValueError("Invalid bounded batch")
    seen=set()
    for row in contexts:
        validate_context(row)
        ident=(row["application_id"],row["deployment_revision"])
        if ident in seen:
            raise ValueError("Duplicate application/revision")
        seen.add(ident)
    run_id=uuid.uuid4().hex
    prepared=qualify(spec) if reuse else None
    rows=[execute(prepared if reuse else qualify(spec),row,run_id) for row in contexts]
    return {"run_id":run_id,"results":rows,"qualification_calls":1 if reuse else len(rows),
            "execution_calls":len(rows),"checks_executed":len(rows)*len(CHECKS),
            "execution_authorized":False}


def semantic_projection(result):
    """Compare observed outcomes, not random artifacts or run identifiers."""
    return [{k:r[k] for k in ("application_id","deployment_revision","context_sha256",
             "recipe_sha256","kem","signature_algorithm","synthetic_fault","checks","status",
             "operation_counts","execution_authorized","operational_security_verified")}
            for r in result["results"]]
