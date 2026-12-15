"""Local in-memory TLS acceptance experiment. No sockets or external endpoints.

Classical ephemeral certificate authentication, actual TLS handshake and
encrypted application data. Python ssl does not expose negotiated KEM group
here; no PQC negotiation claim, even when TLS 1.3 succeeds.
"""
from dataclasses import dataclass
from datetime import datetime,timedelta,timezone
import hashlib
import ssl
import tempfile
from pathlib import Path

FAULTS=("none","wrong_hostname","untrusted_peer","version_mismatch")
HOST="qm50.synthetic.invalid"
MAX_STEPS=64
MAX_BYTES=256*1024

@dataclass
class Fixture:
    client: ssl.SSLContext
    server: ssl.SSLContext
    hostname: str
    expected_cert_sha256: str


def prepare(fault):
    if fault not in FAULTS:
        raise ValueError("Unknown synthetic fault")
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes,serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID,ExtendedKeyUsageOID
    now=datetime.now(timezone.utc)
    root_key=ec.generate_private_key(ec.SECP256R1())
    root_name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,"QM50 Synthetic Root")])
    root=(x509.CertificateBuilder().subject_name(root_name).issuer_name(root_name)
          .public_key(root_key.public_key()).serial_number(x509.random_serial_number())
          .not_valid_before(now-timedelta(minutes=5)).not_valid_after(now+timedelta(hours=1))
          .add_extension(x509.BasicConstraints(ca=True,path_length=0),critical=True)
          .add_extension(x509.KeyUsage(digital_signature=False,content_commitment=False,key_encipherment=False,
                         data_encipherment=False,key_agreement=False,key_cert_sign=True,crl_sign=True,
                         encipher_only=False,decipher_only=False),critical=True)
          .sign(root_key,hashes.SHA256()))
    leaf_key=ec.generate_private_key(ec.SECP256R1())
    leaf=(x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,HOST)]))
          .issuer_name(root_name).public_key(leaf_key.public_key()).serial_number(x509.random_serial_number())
          .not_valid_before(now-timedelta(minutes=5)).not_valid_after(now+timedelta(hours=1))
          .add_extension(x509.BasicConstraints(ca=False,path_length=None),critical=True)
          .add_extension(x509.SubjectAlternativeName([x509.DNSName(HOST)]),critical=False)
          .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),critical=False)
          .sign(root_key,hashes.SHA256()))
    server=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    client=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    client.minimum_version=client.maximum_version=ssl.TLSVersion.TLSv1_3
    server.minimum_version=server.maximum_version=(ssl.TLSVersion.TLSv1_2 if fault=="version_mismatch" else ssl.TLSVersion.TLSv1_3)
    client.verify_mode=ssl.CERT_REQUIRED
    client.check_hostname=True
    if fault!="untrusted_peer":
        client.load_verify_locations(cadata=root.public_bytes(serialization.Encoding.PEM).decode("ascii"))
    # Temporary private fixture directory; only ephemeral synthetic key written.
    # load_cert_chain requires a file on the supported Python SSL API.
    with tempfile.TemporaryDirectory(prefix="qm50-tls-") as directory:
        cert=Path(directory)/"cert.pem"
        key=Path(directory)/"key.pem"
        cert.write_bytes(leaf.public_bytes(serialization.Encoding.PEM))
        with key.open("xb") as stream:
            key.chmod(0o600)
            stream.write(leaf_key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,
                                                serialization.NoEncryption()))
        server.load_cert_chain(str(cert),str(key))
    return Fixture(client,server,"wrong.synthetic.invalid" if fault=="wrong_hostname" else HOST,
                   hashlib.sha256(leaf.public_bytes(serialization.Encoding.DER)).hexdigest())


def execute(fixture,*,observe_group=False,required_group=None):
    if required_group is not None:
        if type(required_group) is not int or required_group not in (29,4588):
            raise ValueError("Unsupported synthetic group policy")
        observe_group=True
    ci,co,si,so=(ssl.MemoryBIO() for _ in range(4))
    client=fixture.client.wrap_bio(ci,co,server_side=False,server_hostname=fixture.hostname)
    server=fixture.server.wrap_bio(si,so,server_side=True)
    total=0
    server_wire=bytearray()
    def transfer(source,target):
        nonlocal total
        raw=source.read()
        total+=len(raw)
        if total>MAX_BYTES:
            raise RuntimeError("TLS transcript bound exceeded")
        if raw:
            if observe_group and source is so:
                server_wire.extend(raw)
            target.write(raw)
    done=[False,False]
    try:
        for _ in range(MAX_STEPS):
            for i,obj in enumerate((client,server)):
                if not done[i]:
                    try:
                        obj.do_handshake()
                        done[i]=True
                    except (ssl.SSLWantReadError,ssl.SSLWantWriteError):
                        pass
                transfer(co,si)
                transfer(so,ci)
            if all(done):
                break
        else:
            raise RuntimeError("Handshake exceeded bounded steps")
    except ssl.SSLCertVerificationError as exc:
        return {"status":"not_accepted","failure":"certificate_verification","verify_code":exc.verify_code,
                "tls_version":None,"kem_group":"not_observed","operational_security_verified":False,
                "execution_authorized":False}
    except ssl.SSLError as exc:
        return {"status":"not_accepted","failure":"tls_handshake","ssl_reason":exc.reason,
                "tls_version":None,"kem_group":"not_observed","operational_security_verified":False,
                "execution_authorized":False}
    handshake_wire=bytes(server_wire)
    peer=client.getpeercert(binary_form=True)
    version=client.version()
    checks={"tls13":version=="TLSv1.3" and server.version()==version,
            "peer_certificate_matches":hashlib.sha256(peer).hexdigest()==fixture.expected_cert_sha256,
            "hostname_and_trust_required":fixture.client.check_hostname and fixture.client.verify_mode==ssl.CERT_REQUIRED}
    evidence=None
    if observe_group:
        from .qm50_tls_group import observe,ParseError
        try:
            evidence=observe(handshake_wire)
        except ParseError:
            evidence={"status":"parse_failed","group_code":None,"group":None,"family":"unknown"}
    if required_group is not None:
        from .qm50_tls_policy import group_policy
        policy=group_policy(evidence,required_group)
        if not policy["permitted"] or not all(checks.values()):
            return {"status":"not_accepted","failure":"required_group_or_handshake_policy",
                    "tls_version":version,"cipher":client.cipher()[0],
                    "kem_group":evidence["group"] or "not_observed",
                    "checks":checks,"key_share_evidence":evidence,"group_policy":policy,
                    "application_data_exchanged":False,
                    "operational_security_verified":False,"execution_authorized":False}
    # Small in-memory encrypted data exchange in both directions.
    request=b"qm50-synthetic-request"
    reply=b"qm50-synthetic-response"
    client.write(request)
    transfer(co,si)
    checks["request_received"]=server.read(len(request))==request
    server.write(reply)
    transfer(so,ci)
    checks["response_received"]=client.read(len(reply))==reply
    result={"status":"synthetic_tls_checks_passed" if all(checks.values()) else "not_accepted",
            "checks":checks,"tls_version":version,"cipher":client.cipher()[0],
            "certificate_sha256":hashlib.sha256(peer).hexdigest(),
            "certificate_signature_family":"ECDSA","kem_group":"not_observed",
            "operational_security_verified":False,"execution_authorized":False}
    if observe_group:
        result["key_share_evidence"]=evidence
        result["kem_group"]=evidence["group"] or "not_observed"
    if required_group is not None:
        result["group_policy"]=policy
        result["application_data_exchanged"]=True
    return result
