# SR-04A — signed planning authorization research contract

Status: candidate; CI pending; no production trust policy or customer keys exist.

Existing local approval is a content-bound assertion, not authenticated identity. This optional layer verifies a detached Ed25519 signature over a restricted, flat claim record. Ed25519 is classical, not post-quantum; this is a baseline for protocol semantics, not the proposed long-term cryptographic suite. Do not claim FIPS compliance or quantum resistance. Use the existing cryptography package, no new dependency.

The signed record contains purpose, issuer, audience, scope ID, request ID, SHA-256 fingerprint of the raw 32-byte public key, canonical generation manifest digest, entire approval document digest (including plan, decisions and assumptions), expected engine commit declaration, integer UTC issue and expiry seconds. Expiry is exclusive, max lifetime 24 hours. The exact signing bytes are the ASCII domain string QRYPT0E-PCDE-PLANNING-AUTHORIZATION-V1 followed by NUL, then compact sorted-key ASCII JSON. Only exact fields, constrained identifiers, lowercase hexadecimal digests, integer timestamps and the fixed algorithm are permitted; not a general JCS profile. Signature is 64 raw bytes encoded as lowercase hexadecimal. Unknown fields/algorithms fail closed.

A separate trust policy, obtained and authenticated outside the envelope, pins a single public key, its fingerprint, issuer, audience, scope, request, expected engine commit, key validity interval and revoked=false. The operator must securely distribute this policy, establish real identity and authority, maintain trusted time, revocation and key lifecycle. An attacker-supplied policy cannot establish trust. No key generation or signing utility shipped; unit tests generate ephemeral keys only.

The verifier loads one verified generation snapshot, compares the claims to its canonical manifest and complete approval, checks the signature and runs existing semantic handoff checks. The output remains private and no-overwrite. The legacy handoff retains its local-assertion label. A valid signature is not runtime attestation, independent source provenance, proof of operational usage, migration execution authorization or pilot authorization. It can be verified more than once: request context binding alone does NOT prevent replay. SR-04B must implement durable single-use authorization consumption and expiry/revocation policy; distributed ledger and authenticated trust distribution remain separate operational work.

```sh
python -m qryptoe_pcde.authorization GENERATION APPROVAL.json ENVELOPE.json --trust-policy TRUSTED_POLICY.json --output VERIFICATION.json
```

Run only on synthetic material in a trusted stable private filesystem; no concurrent mutation protection. The CLI trusts local clock and operator-selected policy. Use exact frozen inputs; never accept trust policy from the same untrusted submission. No production key management, PKI, HSM, signed customer decision, pilot or execution permission. Independent review and PQ signature agility assessment remain required.
