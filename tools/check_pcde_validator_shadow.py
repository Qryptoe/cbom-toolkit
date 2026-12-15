"""Actual dual-engine generated-BOM check and minimal disagreement diagnostics."""
import json
import re
import tempfile
from pathlib import Path
from datetime import datetime,timezone,timedelta
from cryptography import x509
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from qryptoe_cbom.schema import BUNDLE
from qryptoe_pcde.export import discover
from tools.profile_pcde_pipeline import build
from tools.benchmark_pcde_validators import baseline,candidate
from tools.check_pcde_validator_boundaries import mutations
from qryptoe_pcde.validator_shadow import compile_validators

def run():
    validators=compile_validators()
    diagnostics=[]
    for version in ("1.6","1.7"):
        schema=json.loads((BUNDLE/f"bom-{version}.schema.json").read_text())
        for label,doc,_ in mutations(version):
            if label not in ("serialNumber-2","hash-4","timestamp-7"):
                continue
            row={"version":version,"case":label,"reference":baseline(doc),"candidate":candidate(doc,validators)}
            if label.startswith("serial"):
                pattern=schema["properties"]["serialNumber"]["pattern"]
                value=doc["serialNumber"]
            elif label.startswith("hash"):
                pattern=schema["definitions"]["hash-content"]["pattern"]
                value=doc["components"][0]["hashes"][0]["content"]
            else:
                pattern=None
            if pattern:
                row.update({"schema_pattern":pattern,"python_regex_search":bool(re.search(pattern,value)),
                            "python_regex_fullmatch":bool(re.fullmatch(pattern,value))})
            diagnostics.append(row)
    cases=[]
    with tempfile.TemporaryDirectory() as tmp:
        root=Path(tmp)/"input"
        root.mkdir()
        build(root,5)
        # Add actual parsed certificate and corresponding SPKI; include non-ASCII path.
        key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
        now=datetime(2026,1,1,tzinfo=timezone.utc)
        name=x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME,"SYNTHETIC")])
        cert=(x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
              .serial_number(1).not_valid_before(now).not_valid_after(now+timedelta(days=30)).sign(key,hashes.SHA256()))
        (root/"cert-é.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        (root/"public.pub").write_bytes(key.public_key().public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo))
        for density,reps in (("sparse",5),("dense",100)):
            for p in root.glob("project-*/source.py"):
                p.write_text("RSA TLS\n"*reps)
            cache=Path(tmp)/f"{density}.json"
            for phase,cp in (("fresh",None),("cold",cache),("warm",cache)):
                bom,e=discover(root,2,cache_path=cp,profile=True,validator_shadow=True)
                fresh,f=discover(root,1)
                passed=(bom==fresh and e["by_bom_ref"]==f["by_bom_ref"] and e["coverage_gaps"]==f["coverage_gaps"]
                        and e["validator_shadow"]["status"]=="agreement_on_accepted_generated_bom"
                        and e["validation"]["status"]=="passed")
                cases.append({"density":density,"phase":phase,"passed":passed,
                              "components":e["component_count"],"observations":e["channel_observation_counts"],
                              "profile_ns":e["pipeline_profile"],"shadow":e["validator_shadow"]})
    diagnostic_ok=all(row["reference"]!=row["candidate"] and
                      (row.get("python_regex_search") is True and row.get("python_regex_fullmatch") is False
                       if row["case"]!="timestamp-7" else row["reference"] is False and row["candidate"] is True)
                      for row in diagnostics)
    return {"passed":len(diagnostics)==6 and diagnostic_ok and all(c["passed"] for c in cases),
            "diagnostics":diagnostics,"cases":cases,"adoption_gate":"blocked_general_equivalence",
            "limitations":"Shadow adds overhead, does not replace or accelerate authoritative validation. Generated synthetic accepted BOMs only. Timing includes candidate check when opted in; not a candidate-only pipeline speedup."}
if __name__=="__main__":
    result=run()
    print(json.dumps(result,indent=2))
    raise SystemExit(0 if result["passed"] else 1)
