# Draft community contribution: representing incomplete cryptographic dependency evidence

Status: internal proposal for public technical discussion; not submitted upstream, endorsed, or accepted.

## Motivation

A consumer of a CBOM needs to distinguish a reported dependency from an implemented capability, and an explicitly empty graph entry from an absent graph entry. The existing CycloneDX schemas already describe these distinctions. This proposal requests no schema change and does not introduce a competing standard.

The existing [CBOM dependency example](https://github.com/CycloneDX/bom-examples) demonstrates provides and dependsOn. We suggest discussing whether an additional paired, minimal example demonstrating omitted versus explicit empty dependency entries would improve consumer interoperability, especially during PQC inventory review.

## Proposed paired example

Both versions use the same synthetic application, library and two cryptographic assets. An application reports a dependency on the library. The library reports a dependency on one cryptographic asset and that it provides both assets. One asset has an explicit empty dependency entry; the other is omitted from the graph. A second fixture adds an explicit empty entry for the previously omitted asset, holding other fields fixed.

Expected consumer observations:

- A provides edge identifies a reported implementation; it is not proof of runtime use.
- A dependsOn edge is a reported dependency; it is not independent runtime verification.
- An omitted dependency entry is opaque rather than proof that the entity is dependency-free.
- An explicit empty entry reports no dependencies in the supplied graph; it does not independently establish inventory completeness.
- Changing only the empty-entry declaration must not change the reported usage or implementation edges.

The [paired fixtures](../examples/dependency-evidence/README.md) are now committed, with semantic regression tests and independent CLI comparison configured. Both fixtures passed the pinned official CLI and local validator; the semantic regression suite also passed ([CI run](https://github.com/Qryptoe/cbom-toolkit/actions/runs/49449833496)). Feedback is requested on whether this supplements existing examples, and which repository or working group is the appropriate venue. Maintainers may prefer an existing fixture or another approach.

## Supporting evidence

The public Qryptoe toolkit at commit 7fc1a8a70f904b0412d1633455405178b1637082 passed 87 tests on Python 3.11, 3.12 and 3.13 and ten synthetic acceptance/rejection comparisons against the official CycloneDX CLI v0.33.1. Those checks establish agreement on the tested inputs, not proof of full semantic conformance. See [CI results](https://github.com/Qryptoe/cbom-toolkit/actions/runs/49447001301) and [reproduction instructions](release-readiness.md). Qryptoe's own dependency consumer reports omitted graph entries separately.

At the subsequent tested commit a781f22ed5ea1fcc80a6a38a04628aa99623fbad, 98 tests per Python environment and 12 CLI comparisons passed, including the paired fixtures. See [recorded evidence](evidence/paired-fixtures-2026-12-14.json).

## Contribution channel

The [Cryptography Feature Working Group](https://cyclonedx.org/participate/working-groups/) lists its #cryptography-bom Slack channel and meeting invitation. The broader [PQC migration example issue #64](https://github.com/CycloneDX/bom-examples/issues/64) already exists; this proposal is narrower and does not duplicate its migration example. Ask the working group or maintainers whether these fixtures are useful before proposing a PR.

## Proposed discussion text

Hello CycloneDX maintainers,

We are developing a small Apache-2.0 research toolkit to investigate how consumers can use CBOM dependency evidence during PQC migration planning. The existing CBOM examples and specification already distinguish implementation from usage and describe missing graph entries as opaque.

Would a paired, minimal synthetic CBOM example showing an omitted dependency entry versus an explicitly empty entry be useful in bom-examples? We would like to help clarify the expected consumer interpretation without changing the schema. Our paired fixtures and consumer tests are available at https://github.com/Qryptoe/cbom-toolkit/tree/main/examples/dependency-evidence. We would welcome feedback on whether this distinction warrants a standalone example.

If useful, we would welcome guidance on the appropriate contribution venue and preferred fixture conventions.

Repository: https://github.com/Qryptoe/cbom-toolkit

## Boundaries

No customer data, proprietary work, security certification claim, product pitch, or affiliation claim is included. No upstream action has been taken. Follow maintainers' contribution requirements before opening an issue or PR.
