"""End-to-end generated public synthetic objects, manifests, tokens and official validation."""
import argparse
import json
import subprocess
import tempfile
from datetime import datetime, timezone, timedelta
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from qryptoe_pcde.export import discover

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--cli",type=Path,required=True)
    args=p.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        root=Path(tmp)/"input"
        root.mkdir()
        (root/"source.py").write_text("RSA TLS X.509\nML-KEM-768\nRSA\n")
        (root/"pyproject.toml").write_text('[project]\ndependencies=["cryptography==51.0.1"]\n')
        (root/"package.json").write_text(json.dumps({"dependencies":{"jose":"6.1.0"}}))
        key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
        now=datetime(2026,1,1,tzinfo=timezone.utc)
        name=x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME,"SYNTHETIC ONLY")])
        cert=(x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
              .serial_number(1).not_valid_before(now).not_valid_after(now+timedelta(days=30)).sign(key,hashes.SHA256()))
        (root/"cert.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        (root/"key.pub").write_bytes(key.public_key().public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo))
        bom,evidence=discover(root)
        out=Path(tmp)/"bom.json"
        out.write_text(json.dumps(bom))
        result=subprocess.run([str(args.cli.resolve()),"validate","--input-file",str(out),
                               "--input-format","json","--input-version","v1_7","--fail-on-errors"],
                              capture_output=True,text=True,timeout=60)
        passed=(result.returncode==0 and evidence["component_count"]==7
                and evidence["cryptographic_asset_count"]==5 and evidence["dependency_edge_count"]==0
                and len(evidence["unexported_observations"])==1
                and evidence["channel_observation_counts"]=={"token":5,"public_object":2,"library":2}
                and "SYNTHETIC ONLY" not in json.dumps([bom,evidence]))
        print(json.dumps({"passed":passed,"schema":evidence["validation"],
                          "official_cli_exit":result.returncode,"components":evidence["component_count"],
                          "crypto_assets":evidence["cryptographic_asset_count"],
                          "observations":evidence["channel_observation_counts"],
                          "unexported_observations":len(evidence["unexported_observations"]),
                          "dependency_edges":evidence["dependency_edge_count"],
                          "diagnostic":(result.stdout+result.stderr)[-2000:] if result.returncode else None},indent=2))
        return 0 if passed else 1
if __name__=="__main__":
    raise SystemExit(main())
