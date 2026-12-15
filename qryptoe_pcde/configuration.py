"""Narrow static protocol configuration observers; not effective config evaluators."""
import argparse
import json
import re
import sys
from pathlib import Path
from .engine import inventory, read_text, MAX_FINDINGS, MAX_TOTAL_BYTES

FILENAMES = {"nginx.conf", "sshd_config"}
TLS_VERSIONS = {"SSLv2", "SSLv3", "TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"}
SSH_DIRECTIVES = {"kexalgorithms": "KexAlgorithms", "hostkeyalgorithms": "HostKeyAlgorithms"}
SSH_KEX = {"curve25519-sha256", "curve25519-sha256@libssh.org",
           "diffie-hellman-group14-sha256", "diffie-hellman-group-exchange-sha256",
           "ecdh-sha2-nistp256", "sntrup761x25519-sha512@openssh.com",
           "sntrup761x25519-sha512", "mlkem768x25519-sha256"}
SSH_HOST = {"ssh-ed25519", "ssh-rsa", "rsa-sha2-256", "rsa-sha2-512",
            "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521"}
MAX_DIRECTIVE_TOKENS = 128

def observation(detector, protocol, directive, line, values, scope, operation):
    return {"detector": detector, "protocol": protocol, "directive": directive,
            "line": line, "recognized_values": values, "scope": scope,
            "operation": operation, "status": "configuration_declaration_not_effective_verified",
            "operational_use": "not_verified"}

def nginx(text):
    """Only unquoted, unescaped syntax; preserve declarations, not block inheritance."""
    rows, gaps = [], []
    clean = "\n".join(line.split("#", 1)[0] for line in text.splitlines())
    # Do not misinterpret delimiters inside quoted or escaped values. Fail closed
    # on the entire file; no partial claims from an unsupported lexical grammar.
    if any(c in clean for c in ('"', "'", "\\", "$")):
        return [], ["unsupported_nginx_lexical_syntax"]
    tokens = re.finditer(r"[^\s{};]+|[{};]", clean)
    pending, depth, line = [], 0, 1
    for match in tokens:
        token = match.group()
        if not pending:
            line = clean.count("\n", 0, match.start()) + 1
        if token in ("{", "}", ";"):
            if token == "{":
                if not pending:
                    return [], ["unsupported_nginx_block_syntax"]
                depth += 1
            elif token == "}":
                if pending or depth == 0:
                    return [], ["unsupported_nginx_block_syntax"]
                depth -= 1
            elif pending:
                if pending[0] == "include":
                    gaps.append("nginx_include_not_resolved")
                elif pending[0] == "ssl_protocols":
                    values = pending[1:]
                    if not values or any(v not in TLS_VERSIONS for v in values):
                        gaps.append("unsupported_tls_protocol_values")
                    else:
                        rows.append(observation("nginx_tls_config", "tls", "ssl_protocols",
                                                line, values, "block_context_unresolved", "declared_list"))
            pending = []
        else:
            pending.append(token)
            if len(pending) > MAX_DIRECTIVE_TOKENS:
                return [], ["nginx_directive_limit"]
    if pending or depth:
        return [], ["incomplete_nginx_configuration"]
    return rows, gaps

def sshd(text):
    """Recognize explicit list syntax without evaluating defaults, Match or Include."""
    rows, gaps = [], []
    scope = "global_text"
    seen = set()
    for line, source in enumerate(text.splitlines(), 1):
        # Quoted or escaped content is outside this deliberately narrow grammar.
        clean = source.split("#", 1)[0].strip()
        if not clean:
            continue
        if any(c in clean for c in ('"', "'", "\\")):
            return [], ["unsupported_sshd_lexical_syntax"]
        parts = clean.split(None, 1)
        directive = parts[0].lower()
        if directive == "match":
            scope = "match_context_unresolved"
            gaps.append("sshd_match_not_evaluated")
            continue
        if directive == "include":
            gaps.append("sshd_include_not_resolved")
            continue
        if directive not in SSH_DIRECTIVES:
            continue
        if len(parts) != 2:
            gaps.append("missing_ssh_algorithm_list")
            continue
        value = parts[1].strip()
        op = {"+":"append_to_defaults", "-":"remove_from_defaults", "^":"prepend_to_defaults"}.get(value[:1], "replace_list")
        if value[:1] in ("+", "-", "^"):
            value = value[1:]
        names = value.split(",")
        allowed = SSH_KEX if directive == "kexalgorithms" else SSH_HOST
        if len(names) > MAX_DIRECTIVE_TOKENS or not names or any(n not in allowed for n in names):
            gaps.append("unsupported_ssh_algorithm_list")
            continue
        if (scope,directive) in seen:
            gaps.append("repeated_sshd_directive_not_resolved")
        seen.add((scope,directive))
        rows.append(observation("openssh_server_config", "ssh", SSH_DIRECTIVES[directive],
                                line, names, scope, op))
    return rows, gaps

def scan_configuration(root):
    paths, excluded = inventory(Path(root), None, filenames=FILENAMES)
    gaps = [{"path":p,"reason":reason} for p,reason in excluded if reason != "file_type_excluded"]
    rows = []
    total = 0
    for path, rel in paths:
        _, text, reason, count = read_text(path)
        total += count
        if total > MAX_TOTAL_BYTES:
            raise ValueError("Actual bytes exceed configuration corpus limit")
        if reason:
            gaps.append({"path":rel,"reason":reason})
        else:
            found, reasons = nginx(text) if Path(rel).name == "nginx.conf" else sshd(text)
            rows.extend({"path":rel,**row} for row in found)
            gaps.extend({"path":rel,"reason":r} for r in reasons)
        if len(rows) + len(gaps) > MAX_FINDINGS:
            raise ValueError("Report limit exceeded")
    return {"format":"qryptoe-pcde-configuration-observations/0.1",
            "detectors":["nginx_tls_config","openssh_server_config"],
            "read_attempts":len(paths),"bytes_read":total,"observations":rows,"coverage_gaps":gaps,
            "limitations":"Static limited syntax only. No defaults, includes, inheritance, installed version, effective configuration, negotiation or operational use established."}

def main():
    p=argparse.ArgumentParser(description="Experimental local protocol configuration discovery")
    p.add_argument("directory")
    a=p.parse_args()
    try:
        report=scan_configuration(a.directory)
    except (OSError,ValueError,RuntimeError) as exc:
        print("Scan error: "+type(exc).__name__,file=sys.stderr)
        return 2
    print(json.dumps(report,indent=2))
    return 0

if __name__=="__main__":
    raise SystemExit(main())
