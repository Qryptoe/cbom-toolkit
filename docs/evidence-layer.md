# Experimental producer-neutral evidence layer

Research branch only; not part of the frozen v0.1.0 candidate.

The default report remains unchanged. `--evidence-summary` adds source JSON pointers, field presence and occurrence/property counts, not raw evidence values. `--include-evidence` explicitly copies producer evidence, arbitrary properties, cryptoProperties, document serial/version, and timestamp/tool metadata without interpreting them. These may contain sensitive paths, names, metadata or secrets; only use authorized input and never publish unsanitized output. Counts are not evidence quality scores. A malformed occurrence array is reported as unknown (null), not zero. Use schema validation for structural guarantees.

`--name-candidates` adds a separately labeled exact case-insensitive display-name candidate, not a verified algorithm identity. A limited list of canonical names and parameter-specific names is recognized; legacy aliases and substring matches are deliberately excluded. Disagreements with reported fields or mapped OIDs are flagged on the candidate. Candidates never change strict exposure, graph results, migration sequencing or readiness. Review candidate disagreements manually even if the strict classifier has identified an OID. No operation is marked independently verified.

Example:

```sh
python -m qryptoe_cbom --validate --evidence-summary --name-candidates examples/synthetic-cbom.json
```

The integration workflow compares the same two CryptoScan outputs against the frozen consumer and current research implementation. It checks exact preservation of evidence values on opt-in, count agreement, and unchanged strict exposure and dependency semantics. It reports candidate statuses separately. No customer data, inferred dependency edges or guessed migration dates.
