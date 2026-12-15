"""Two public-object detectors. No private-key loading, networking or trust validation."""
import argparse
import base64
import binascii
import hashlib
import json
import os
import re
import stat
import sys
from pathlib import Path
from .engine import inventory, MAX_FILE_BYTES, MAX_TOTAL_BYTES, MAX_FINDINGS

EXTENSIONS = {".pem", ".crt", ".cer", ".der", ".pub"}
MAX_BLOCKS = 64
BEGIN = re.compile(rb"^-----BEGIN ([A-Z0-9 ]{1,64})-----[ \t]*\r?$", re.MULTILINE)
END = re.compile(rb"^-----END ([A-Z0-9 ]{1,64})-----[ \t]*\r?$", re.MULTILINE)
PRIVATE = re.compile(rb"-----BEGIN [^\r\n]{0,64}PRIVATE KEY-----")
SUPPORTED = {b"CERTIFICATE", b"PUBLIC KEY"}

def _crypto():
    from cryptography import x509
    from cryptography.exceptions import UnsupportedAlgorithm
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa, ec, dsa, ed25519, ed448, x25519, x448, dh
    return x509, serialization, UnsupportedAlgorithm, (rsa, ec, dsa, ed25519, ed448, x25519, x448, dh)

def _public_metadata(key, serialization, types):
    rsa, ec, dsa, ed25519, ed448, x25519, x448, dh = types
    family = "unsupported_public_key_type"
    parameter = None
    for cls, name in ((rsa.RSAPublicKey, "RSA"), (ec.EllipticCurvePublicKey, "EC"),
                      (dsa.DSAPublicKey, "DSA"), (ed25519.Ed25519PublicKey, "Ed25519"),
                      (ed448.Ed448PublicKey, "Ed448"), (x25519.X25519PublicKey, "X25519"),
                      (x448.X448PublicKey, "X448"), (dh.DHPublicKey, "DH")):
        if isinstance(key, cls):
            family = name
            break
    if family == "EC":
        parameter = key.curve.name
    elif family in ("Ed25519", "Ed448", "X25519", "X448"):
        parameter = family
    der = key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return {"public_key_family": family, "key_size_bits": getattr(key, "key_size", None),
            "parameter_set": parameter, "spki_sha256": hashlib.sha256(der).hexdigest()}, der

def _certificate(der, modules):
    x509, serialization, _, types = modules
    cert = x509.load_der_x509_certificate(der)
    if cert.public_bytes(serialization.Encoding.DER) != der:
        raise ValueError("Noncanonical certificate or trailing data")
    info = {"detector": "x509_certificate", "asset_type": "certificate",
            "certificate_sha256": hashlib.sha256(der).hexdigest(),
            "signature_algorithm_oid": cert.signature_algorithm_oid.dotted_string,
            "subject_public_key_algorithm_oid": cert.public_key_algorithm_oid.dotted_string,
            "not_before": cert.not_valid_before_utc.isoformat(),
            "not_after": cert.not_valid_after_utc.isoformat(),
            "trust_validation": "not_performed"}
    try:
        public, _ = _public_metadata(cert.public_key(), serialization, types)
        info.update(public)
    except modules[2]:
        info["public_key_family"] = "unsupported_public_key_type"
    return info

def _public_key(der, modules):
    _, serialization, _, types = modules
    key = serialization.load_der_public_key(der)
    info, canonical = _public_metadata(key, serialization, types)
    if canonical != der:
        raise ValueError("Expected canonical SubjectPublicKeyInfo")
    return {"detector": "spki_public_key", "asset_type": "public_key", **info}

def detect_objects(raw, suffix, modules):
    """Return parsed metadata and explicit coverage gaps; never return input bytes."""
    rows, gaps = [], []
    if PRIVATE.search(raw):
        return [], ["private_key_marker_file_excluded"]
    starts = list(BEGIN.finditer(raw))
    ends = list(END.finditer(raw))
    if starts or ends or b"-----BEGIN " in raw or b"-----END " in raw:
        if len(starts) != len(ends) or not starts or len(starts) > MAX_BLOCKS:
            return [], ["malformed_or_excess_pem_blocks"]
        last = 0
        blocks = []
        for begin, end in zip(starts, ends, strict=True):
            if begin.start() < last or end.start() < begin.end() or begin[1] != end[1]:
                return [], ["malformed_or_excess_pem_blocks"]
            if raw[last:begin.start()].strip():
                gaps.append("unparsed_non_pem_content")
            last = end.end()
            blocks.append((begin[1], raw[begin.end():end.start()], begin.start()))
        if raw[last:].strip():
            gaps.append("unparsed_non_pem_content")
        for label, body, position in blocks:
            if label not in SUPPORTED:
                gaps.append("unsupported_pem_label")
                continue
            try:
                der = base64.b64decode(b"".join(body.split()), validate=True)
                row = _certificate(der, modules) if label == b"CERTIFICATE" else _public_key(der, modules)
                rows.append({**row, "encoding": "PEM", "line": raw.count(b"\n", 0, position) + 1})
            except (ValueError, binascii.Error, modules[2]):
                gaps.append("unparsed_public_object")
    elif suffix in (".der", ".cer", ".crt", ".pub"):
        for parser in (_certificate, _public_key):
            try:
                row = parser(raw, modules)
                rows.append({**row, "encoding": "DER", "line": None})
                break
            except (ValueError, modules[2]):
                continue
        if not rows:
            gaps.append("unsupported_or_unparsed_der")
    else:
        gaps.append("no_supported_public_object")
    return rows, gaps

def scan_structured(root):
    modules = _crypto()
    paths, excluded = inventory(Path(root), EXTENSIONS)
    gaps = [{"path": p, "reason": r} for p, r in excluded]
    observations = []
    total = attempts = 0
    for path, rel in paths:
        attempts += 1
        try:
            flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
            fd = os.open(path, flags)
            with os.fdopen(fd, "rb") as stream:
                if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                    gaps.append({"path": rel, "reason": "non_regular_file"})
                    continue
                raw = stream.read(MAX_FILE_BYTES + 1)
        except OSError:
            gaps.append({"path": rel, "reason": "read_error"})
            continue
        total += len(raw)
        if total > MAX_TOTAL_BYTES:
            raise ValueError("Actual bytes exceed corpus limit")
        if len(raw) > MAX_FILE_BYTES:
            gaps.append({"path": rel, "reason": "file_size_limit"})
            continue
        rows, reasons = detect_objects(raw, Path(rel).suffix.lower(), modules)
        observations.extend({"path": rel, **row, "status": "parsed_public_object_not_operationally_verified"} for row in rows)
        gaps.extend({"path": rel, "reason": reason} for reason in reasons)
        if len(observations) + len(gaps) > MAX_FINDINGS:
            raise ValueError("Report limit exceeded")
    return {"format": "qryptoe-pcde-public-object-observations/0.1",
            "detectors": ["x509_certificate", "spki_public_key"],
            "eligible_files": len(paths), "read_attempts": attempts, "bytes_read": total,
            "observations": observations, "coverage_gaps": gaps,
            "limitations": "Parsed object metadata only; no trust, signature, ownership, runtime use, private-key or inventory completeness assurance."}

def main():
    p = argparse.ArgumentParser(description="Experimental local public-object metadata discovery")
    p.add_argument("directory")
    a = p.parse_args()
    try:
        result = scan_structured(a.directory)
    except ImportError:
        print("Install requirements-pcde-structured.txt to enable structured discovery", file=sys.stderr)
        return 2
    except (OSError, ValueError, RuntimeError) as exc:
        print("Scan error: " + type(exc).__name__, file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
