"""Small deterministic detector groups; labels are source references, not usage."""
import re

RULESET_VERSION = "pcde-token-0.1"
MAX_TOKEN_OBSERVATIONS = 100000
# Exact ASCII token boundaries; no arbitrary regular expressions supplied by inputs.
GROUPS = {
    "rsa": ("RSA", "RSA-PSS"),
    "elliptic_curve": ("ECDSA", "ECDH"),
    "curve25519": ("Ed25519", "X25519"),
    "block_cipher": ("AES", "3DES"),
    "hash": ("SHA-256", "MD5"),
    "ml_kem": ("ML-KEM", "ML-KEM-768"),
    "ml_dsa": ("ML-DSA", "ML-DSA-65"),
    "hash_signature": ("SLH-DSA",),
    "protocol": ("TLS", "SSH"),
    "certificate": ("X.509",),
}
# Longer variants are matched first. A specialized token is not counted again
# as its generic prefix; '-' and '.' are identifier characters here.
PATTERNS = {
    group: re.compile(r"(?<![A-Za-z0-9_.-])(?:" +
                      "|".join(re.escape(x) for x in sorted(labels, key=lambda x: (-len(x), x))) +
                      r")(?![A-Za-z0-9_.-])", re.IGNORECASE | re.ASCII)
    for group, labels in GROUPS.items()
}
CANONICAL = {label.lower(): label for labels in GROUPS.values() for label in labels}

def detect(text, groups=None):
    """Return distinct (line, column, detector, label) observations."""
    groups = tuple(GROUPS) if groups is None else groups
    result = []
    for line_no, line in enumerate(text.splitlines(), 1):
        for group in groups:
            for match in PATTERNS[group].finditer(line):
                if len(result) >= MAX_TOKEN_OBSERVATIONS:
                    raise ValueError("Per-file token observation limit exceeded")
                result.append((line_no, match.start() + 1, group, CANONICAL[match.group().lower()]))
    return sorted(result)
