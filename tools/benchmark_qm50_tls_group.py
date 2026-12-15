"""Observe actual local TLS key-share selection, without contacting a network."""
import json
import ssl
from qryptoe_pcde.qm50_tls_recipe import prepare,execute

def benchmark():
    results=[execute(prepare("none"),observe_group=True) for _ in range(3)]
    if any(r["status"]!="synthetic_tls_checks_passed" or r["key_share_evidence"]["status"]!="key_share_observed" for r in results):
        raise AssertionError("Expected completed TLS and explicit group evidence")
    if any(r["operational_security_verified"] or r["execution_authorized"] for r in results):
        raise AssertionError("Synthetic scope violated")
    return {"format":"qm50-local-tls-group-observation/0.1","ssl_backend":ssl.OPENSSL_VERSION,
            "results":results,"limitations":["Actual local successful TLS handshakes with classical certificate authentication.",
            "Only narrow group allowlist; unknown codes are retained.",
            "Synthetic hybrid parser fixtures are not hybrid handshake execution.",
            "No forced hybrid-only profile, independent backend interoperability, or production approval."]}
if __name__=="__main__":
    print(json.dumps(benchmark(),indent=2))
