# Phase 4A — two structured public-object detectors

Research implementation verified: all eight dedicated tests passed in [structured CI run 49544272209](https://github.com/Qryptoe/cbom-toolkit/actions/runs/49544272209), job 152541294492, commit 696115938ed8130209dc649744c52ab78f6a7c0d. The optional parser audit reported no known vulnerabilities at that time. The parser emitted a DSA deprecation warning; future compatibility needs review. Independent of token scanning, its cache and frozen CBOM release. Uses optional pinned pyca cryptography 51.0.1 ([release](https://pypi.org/project/cryptography/51.0.1/)); no custom ASN.1 implementation. CI installs binary wheels, runs synthetic tests and checks resolved dependencies for advisories.

```sh
python -m pip install -r requirements-pcde-structured.txt
python -m qryptoe_pcde.structured ./authorized-public-object-fixtures
```

1. X.509 certificate detector: canonical DER or PEM certificate, certificate digest, validity dates, signature OID, subject public-key algorithm OID and supported key metadata.
2. SubjectPublicKeyInfo detector: canonical DER or PEM PUBLIC KEY, SPKI digest, supported key family, size when exposed by parser, curve/parameter name when known.

Matching SPKI digests can correlate public key objects across certificates and files. This is identity evidence, not proof of possession, trust, actual deployment or dependency. Reports omit raw keys, certificate subjects, issuers, serials, SANs and source contents. Paths, fingerprints and dates remain sensitive.

Only .pem/.crt/.cer/.der/.pub are eligible. Private-key PEM markers cause entire-file exclusion; private-key loaders are never invoked. Unknown formats, PKCS#1 public-key PEM, SSH keys, keystores, malformed inputs, noncanonical DER and unsupported algorithms are not claimed as discovered. DER is attempted only with public-object parsers. No private-key enumeration or extraction. No trust-chain validation, signature checking, runtime negotiation, key ownership or inventory completeness. Public-object parsing is serial, separate from token/adaptive mode. The file limits and stable trusted-directory assumptions remain; not a sandbox. No actual customer objects in public CI. Synthetic private signing keys are generated transiently in memory solely for test certificates and private-marker exclusion tests; never committed or uploaded.

Next: validate broader fixtures and dependency provenance; design explicit structured/token evidence reconciliation, then schema-validated CBOM export. Do not equate a textual reference with a parsed object.

See [Phase 4B library evidence](pcde-dependencies.md) for additional narrow detector research.
