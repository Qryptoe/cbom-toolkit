"""Local post-handshake policy gate; not a TLS provider or downgrade-proof negotiation."""
import ssl

REQUIRED={29:("x25519","classical",32),4588:("X25519MLKEM768","hybrid_pqc_traditional",1120)}

def group_policy(evidence,required):
    if type(required) is not int or required not in REQUIRED:
        raise ValueError("Unsupported group policy")
    name,family,size=REQUIRED[required]
    observed=isinstance(evidence,dict) and evidence.get("status")=="key_share_observed"
    permitted=bool(observed and type(evidence.get("group_code")) is int
                   and evidence["group_code"]==required and evidence.get("group")==name
                   and evidence.get("family")==family and evidence.get("server_share_bytes")==size)
    return {"required_group_code":required,"required_group":name,
            "observed_group_code":evidence.get("group_code") if observed else None,
            "permitted":permitted,
            "status":"matched_observed_group" if permitted else "required_group_not_established",
            "scope":"synthetic_post_handshake_gate"}


def probe_server_curve_api():
    """Test a specific API, not all possible OpenSSL provider capabilities.

    Python 3.12 documents set_ecdh_curve as server-side. Success is not
    evidence that both peers are restricted to a single negotiated group.
    """
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    try:
        ctx.set_ecdh_curve("X25519MLKEM768")
    except (ValueError,ssl.SSLError,NotImplementedError,AttributeError) as exc:
        return {"status":"unsupported_server_curve_api","exception_type":type(exc).__name__,
                "hybrid_handshake_executed":False,"runtime":ssl.OPENSSL_VERSION}
    return {"status":"server_curve_api_accepted_unqualified",
            "hybrid_handshake_executed":False,"runtime":ssl.OPENSSL_VERSION}
