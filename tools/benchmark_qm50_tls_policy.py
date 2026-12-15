"""Local required-group gate and runtime API capability preflight."""
import json
import ssl
from qryptoe_pcde.qm50_tls_recipe import prepare,execute
from qryptoe_pcde.qm50_tls_policy import probe_server_curve_api

def benchmark():
    # Force the known classical server curve for a deterministic negative
    # control, not a claim that this API restricts the client.
    classical=prepare("none")
    classical.server.set_ecdh_curve("X25519")
    good=execute(classical,required_group=29)
    if good["status"]!="synthetic_tls_checks_passed" or not good["group_policy"]["permitted"]:
        raise AssertionError("Classical control did not establish required group")
    classical=prepare("none")
    classical.server.set_ecdh_curve("X25519")
    rejected=execute(classical,required_group=4588)
    if (rejected["status"]!="not_accepted" or rejected["failure"]!="required_group_or_handshake_policy"
            or rejected["application_data_exchanged"] or rejected["kem_group"]!="x25519"):
        raise AssertionError("Classical-only handshake not blocked")
    return {"format":"qm50-required-tls-group-preflight/0.1","runtime":ssl.OPENSSL_VERSION,
            "classical_control":good,"hybrid_required_classical_peer":rejected,
            "hybrid_api_probe":probe_server_curve_api(),
            "hybrid_negotiation_qualification":"blocked_pending_qualified_runtime",
            "limitations":["Actual local classical TLS handshake; application-data gate occurs after handshake.",
                           "Not transport-level downgrade prevention or forced hybrid-only negotiation.",
                           "Specific Python server curve API probe does not establish all runtime capabilities.",
                           "No network, dependency changes, or production access."]}
if __name__=="__main__":
    print(json.dumps(benchmark(),indent=2))
