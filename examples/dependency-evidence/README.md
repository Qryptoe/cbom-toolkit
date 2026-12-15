# Paired dependency-evidence fixtures

These two synthetic CycloneDX 1.7 documents differ only in the declaration of an empty dependency entry for the ECDH asset. Neither is a record of an actual application or implementation.

| Observation | omitted.json | explicit-empty.json |
| --- | --- | --- |
| RSA has an explicit dependency entry | yes | yes |
| ECDH has an explicit dependency entry | no | yes |
| Library reports it provides ECDH | yes | yes |
| Library reports a dependency on ECDH | no | no |

An omitted graph entry is opaque; an explicit empty entry reports no outgoing dependencies in this graph. Neither establishes actual runtime behavior or inventory completeness. The provides relationship is unchanged. No new fields or standard changes are proposed.

Run from repository root:

```sh
python -m qryptoe_cbom --validate examples/dependency-evidence/omitted.json
python -m qryptoe_cbom --validate examples/dependency-evidence/explicit-empty.json
python -m unittest discover -s tests -v
```

The CI comparison also validates both fixtures with the pinned CycloneDX CLI. See the [draft proposal](../../docs/community-proposal.md).
