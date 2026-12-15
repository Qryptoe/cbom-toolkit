# Registry alignment — independent review package

Frozen functional target: `77bab65a4e2a49287c37ea26e5af2aec7c04fe2c`. Documentation-only consolidation after this target. [Qualification job](https://github.com/Qryptoe/cbom-toolkit/actions/runs/49622359146/job/152820815536): 283 integrated tests, all four official CLI checks passed, legacy raw evidence and strict exposure equal. [Machine-readable target](review-target.json). Review not appointed. No release approval or pilot authorization.

## Reproduce

Use an authorized disposable Linux x86_64 research environment, Python 3.12.16, and the checked-in pilot dependency lock. Check out the exact functional target in a fresh working directory. Review the workflow and install verified locked wheels; no secrets, customer data or network scanning. The workflow downloads official CycloneDX CLI v0.33.1 and verifies SHA-256 bfc8b2538da86fe239bc53658bbb63c1c8c510a293c1e6891aa5bea5d3c58746. Run:

```sh
python -m pip --isolated install --index-url https://pypi.org/simple --only-binary=:all: --require-hashes -r requirements-pcde-pilot-linux-py312.lock
python -m pip check
python -m unittest discover -s tests -p 'test_pcde*.py' -v
python -m tools.check_pcde_registry_names --cli /path/to/verified/cyclonedx
python -m tools.check_pcde_registry_semantics --cli /path/to/verified/cyclonedx
```

Use synthetic, locally authorized input only. The CLI profile is opt-in; native identity probes are deliberately synthetic and not exported from lexical observations. For a single fresh synthetic source tree containing source tokens and optional selected SSH configuration, use private output paths outside source:

```sh
python -m qryptoe_pcde.export SOURCE --output BOM.json --evidence-output EVIDENCE.json --registry-names --include-configuration
python -m qryptoe_pcde.evidence_classification BOM.json EVIDENCE.json --output CLASSIFICATION.json
python -m qryptoe_pcde.identifier_reconciliation BOM.json EVIDENCE.json --output IDENTIFIERS.json
python -m qryptoe_pcde.hybrid_identity BOM.json EVIDENCE.json --output HYBRIDS.json
python -m qryptoe_pcde.dependency_semantics BOM.json EVIDENCE.json --output RELATIONSHIPS.json
```

These are separate views over the same inputs, not a transactional multi-file bundle. No operational approval implied. Check each output digest against its source and retain the exact environment and test logs privately. Output names must not already exist.

## Review acceptance register (all open)

| ID | Review question | Evidence |
| --- | --- | --- |
| RA-01 | Are finite family/variant/primitive mappings correct against pinned registry, including unresolved RSA and absent sntrup761? | R1/R2 tests and source crosswalk |
| RA-02 | Do candidate metadata, native fields, and reported provenance stay distinct even with conflicts or tampered sidecar? | R2/R3 tests |
| RA-03 | Are public-object identity and certificate signature semantics separated, with no cross-channel deployment merges? | R4 tests |
| RA-04 | Are aliases, hybrid member roles, removal directives, and unresolved names correctly preserved? | R5 tests |
| RA-05 | Are missing/empty states, dependsOn/provides, certificate associations and definition roles separate? | R6 tests |
| RA-06 | Do resource bounds, repeated validation, input stability, privacy and output lifecycle withstand adversarial review? | Not yet qualified for combined views |
| RA-07 | Are legacy and downstream planning semantics unchanged, and changed hashes excluded from old approvals? | R1–R6 tests; integration review outstanding |

Reviewer should record exact commit, environment, method, findings and severity, reproducible sanitized evidence, and disposition. No automatic pass from internal CI. Do not merge until scope and outstanding findings are reviewed. Primary PCDE branch security gates, including SR-04 replay and authorized Linux environment, remain separate. CORE-05 producer-consumer CI is independently documented on the fixture branch and does not qualify this registry research. Do not impose review or deliverable obligations on independent project maintainers.

## Closeout

R1–R6 are now one frozen research target, not a production rollout. Next recommended priority is independent review and returning to PCDE's outstanding authorization and pilot-environment gates rather than adding more registry research modules.
