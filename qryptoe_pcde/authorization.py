"""Research-only signature verification for scoped planning authorization.

No signing keys, key issuance, replay prevention, or deployment authorization.
A separately trusted policy and stable private input directories are required.
"""
import argparse
import hashlib
import re
import sys
import time
from pathlib import Path

from qryptoe_cbom.input import read_document
from .export import canonical
from .generation import load_verified_generation
from .handoff import handoff
from .private_io import write_private_json
from .readiness import digest

FORMAT = "qryptoe-pcde-signed-planning-authorization/0.1"
POLICY_FORMAT = "qryptoe-pcde-authorization-trust-policy/0.1"
PURPOSE = "conditional_migration_planning"
DOMAIN = b"QRYPT0E-PCDE-PLANNING-AUTHORIZATION-V1\x00"
MAX_TTL_SECONDS = 86400
FIELDS = {"format","algorithm","purpose","issuer","audience","scope_id","request_id",
          "key_id","generation_sha256","approval_sha256","engine_commit",
          "issued_at","expires_at"}
POLICY_FIELDS = {"format","issuer","audience","scope_id","request_id","key_id",
                 "public_key_hex","engine_commit","not_before","not_after","revoked"}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def identifier(value):
    return isinstance(value,str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:@/-]{0,127}",value) is not None


def hex_string(value,length):
    return isinstance(value,str) and re.fullmatch(r"[0-9a-f]{"+str(length)+r"}",value) is not None


def epoch(value):
    return type(value) is int and 0 <= value <= 253402300799


def signing_bytes(claims):
    """Canonical restricted flat record; domain-separated, not generic JCS."""
    require(isinstance(claims,dict) and set(claims)==FIELDS,"Unexpected signed claims")
    require(claims["format"]==FORMAT and claims["algorithm"]=="Ed25519"
            and claims["purpose"]==PURPOSE,"Unsupported authorization type")
    for name in ("issuer","audience","scope_id","request_id"):
        require(identifier(claims[name]),"Invalid claim identifier")
    for name,length in (("key_id",64),("generation_sha256",64),("approval_sha256",64),("engine_commit",40)):
        require(hex_string(claims[name],length),"Invalid claim digest")
    issued,expires=claims["issued_at"],claims["expires_at"]
    require(epoch(issued) and epoch(expires) and 0 < expires-issued <= MAX_TTL_SECONDS,
            "Invalid authorization lifetime")
    return DOMAIN+canonical(claims).encode("ascii")


def verify_signed_authorization(marker, documents, approval, envelope, policy, *, now):
    """Verify exact authorized contents against a separately supplied trust policy.

    The caller must authenticate policy distribution and clock externally.
    The expected commit is a signed declaration, not runtime attestation.
    """
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    require(isinstance(envelope,dict) and set(envelope)=={"claims","signature_hex"},
            "Unexpected authorization envelope")
    claims=envelope["claims"]
    message=signing_bytes(claims)
    signature=envelope["signature_hex"]
    require(hex_string(signature,128),"Invalid signature encoding")
    require(isinstance(policy,dict) and set(policy)==POLICY_FIELDS
            and policy["format"]==POLICY_FORMAT,"Unexpected trusted policy")
    require(policy["revoked"] is False,"Key revoked or policy invalid")
    require(hex_string(policy["public_key_hex"],64),"Invalid public key encoding")
    public=bytes.fromhex(policy["public_key_hex"])
    require(hashlib.sha256(public).hexdigest()==policy["key_id"],"Trusted key fingerprint mismatch")
    for name in ("issuer","audience","scope_id","request_id","key_id","engine_commit"):
        require(claims[name]==policy[name],"Authorization context mismatch")
    start,end=policy["not_before"],policy["not_after"]
    require(epoch(now) and epoch(start) and epoch(end) and start<end
            and start<=claims["issued_at"]<=now<claims["expires_at"]<=end,
            "Authorization or key outside validity window")
    require(claims["generation_sha256"]==digest(marker)
            and claims["approval_sha256"]==digest(approval),"Authorization content mismatch")
    try:
        Ed25519PublicKey.from_public_bytes(public).verify(bytes.fromhex(signature),message)
    except InvalidSignature as exc:
        raise ValueError("Invalid authorization signature") from exc
    bom,evidence,review=documents
    # Called with a verified generation snapshot, not an arbitrary marker.
    from .generation import manifest_for
    require(marker==manifest_for(documents),"Generation content mismatch")
    require(isinstance(approval,dict) and approval.get("approved_by")==claims["issuer"]
            and approval.get("review_sha256")==digest(review),"Approval identity or review mismatch")
    result=handoff(bom,evidence,approval)
    return {"format":"qryptoe-pcde-authorization-verification/0.1",
            "signature_status":"verified_against_configured_key",
            "algorithm":"Ed25519","post_quantum":False,
            "claims":claims,"envelope_sha256":digest(envelope),
            "trust_policy_sha256":digest(policy),"verified_at":now,
            "handoff":result,"replay_status":"not_enforced",
            "identity_status":"depends_on_external_key_and_policy_authority",
            "execution_authorized":False,"pilot_gate":"blocked",
            "limitations":["Classical signature research baseline, not PQC.",
                           "Local policy, clock and stable source trust required.",
                           "No persistent replay ledger or runtime attestation.",
                           "Signature is not evidence of operational use or enterprise approval."]}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("generation",type=Path)
    p.add_argument("approval",type=Path)
    p.add_argument("envelope",type=Path)
    p.add_argument("--trust-policy",required=True,type=Path)
    p.add_argument("--output",required=True,type=Path)
    a=p.parse_args()
    try:
        output=a.output.resolve()
        generation=a.generation.resolve(strict=True)
        require(output!=generation and generation not in output.parents,
                "Output must be outside generation")
        require(output not in {x.resolve() for x in (a.approval,a.envelope,a.trust_policy)},
                "Output must be distinct")
        marker,documents=load_verified_generation(a.generation)
        approval,envelope,policy=map(read_document,(a.approval,a.envelope,a.trust_policy))
        result=verify_signed_authorization(marker,documents,approval,envelope,policy,now=int(time.time()))
        write_private_json(a.output,result)
    except (ValueError,OSError,TypeError,KeyError,RuntimeError,RecursionError,ImportError) as exc:
        print("Authorization error: "+type(exc).__name__,file=sys.stderr)
        return 2
    print(result["signature_status"])
    return 0


if __name__=="__main__":
    raise SystemExit(main())
