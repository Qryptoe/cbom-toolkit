# Draft revision 3 — producer feedback disposition

Source: [Mihir's review](https://github.com/Qryptoe/cbom-toolkit/pull/3#pullrequestreview-6357318691). Draft support, not formal joint acceptance.

- CORE-05: separate exact hit-set, one RSA asset, four bound occurrences, and zero hits on line 7 as named independent expectations. No scanner execution.
- CORE-07: retain all four states without implying deployed dependency absence.
- CORE-02/03/08: independently consult the pinned CycloneDX 1.7.2 registry (blob 5e0d204800b1c48e68238b33a887733b6a140705) and NIST CSOR algorithm registration page (updated 2026-09-09, checked 2026-12-15). Each row now records exact registry variant pattern, primitive, standard reference, CSOR ASN.1 symbol, arc and leaf, and resolved OID. All six match those primary sources. This is a Qryptoe source cross-check, not an independent third-party certification or joint approval. Category claims remain absent from structural probes. ASN.1 parameter absence is distinct from CycloneDX parameter-set identifier.

Official CLI validation: a dedicated workflow separately records local schema results and pinned CLI v0.33.1 exit codes, exact input digests and diagnostics for all six draft probes. No results claimed before CI. Neither schema validation nor this CLI test alone establishes registry conformance or scanner recall.

## Licensing proposal (not agreed)

Qryptoe's existing repository license is Apache-2.0; the pinned CryptoScan repository uses MIT. Propose Apache-2.0 for newly authored shared fixture source, JSON, expected outputs and spec documents, subject to both maintainers' explicit agreement and confirmation of contribution authority. Alternatively agree on a separate mutually acceptable permissive license before freezing. Neither existing project's license is changed. Preserve upstream notices and avoid copying implementation code or customer data into fixtures. No redistribution or relicensing of the other project's work is authorized by this proposal.

Remaining gates: review official CLI evidence, mutual licensing decision, agree complete fixture-specific expectations and manifests including exact source bytes, then independently execute. Keep PR #3 draft and unmerged.

## Recorded structural validation

All six probes passed both validators on frozen commit `8a643bfeb2189c094b2ef6ade6724727bd6cbbc4` ([CI run](https://github.com/Qryptoe/cbom-toolkit/actions/runs/49614477907/job/152792482599)). [Retained report](evidence/draft-probe-validation-2026-12-15.json) preserves input hashes, exit codes and diagnostics. This closes the requested draft structural validation task only; it is not scanner execution or registry conformance, license agreement or joint approval.

## CORE-05 collaborator CI evidence (December 15, 2026)

Inspected [CryptoScan draft PR #21](https://github.com/munnamihir/cryptoscan-pqc/pull/21) at exact producer commit `25ce2e48870b0da3709ddc11d3c2c394b97839c6` and [successful producer-consumer job](https://github.com/munnamihir/cryptoscan-pqc/actions/runs/49620024749/job/152812459596). Both repositories contain the same seven-line source blob `985112d8555fa8adab0827dac46aaec0d98f6698`. The job checks out Qryptoe `a3830a6ba7d0b218479e4b90cd9cf5228c394e36`, scans the source to 1.6 and 1.7 JSON, invokes the Qryptoe validation/evidence-summary CLI and reports one RSA asset with four preserved occurrences for each version. The producer's Python 3.9/3.12 jobs also pass the exact source and lexical discovery tests. See [retained CI evidence](evidence/core05-producer-consumer-ci-2026-12-15.json).

Status: collaborator CI independently inspected; end-to-end pass on these exact draft commits. Not a separately executed Qryptoe test, pinned release rerun, or official CLI validation of the actual generated CORE-05 outputs. No inference of operational use. The prior six hand-authored CLI probes are a different scope. Licensing and final joint fixture approval remain open; each project remains independent, with no commitments or requirements imposed on the other maintainer. No change to the shared contract or fixture source.
