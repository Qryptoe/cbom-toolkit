# Exposure classification v0.1

The rules identify **reported** algorithms; they do not authenticate inventories or establish security. Exact family and selected OID mappings are used, never a substring of a component name. Missing or unsupported identifiers remain unknown. CycloneDX 1.6 lacks algorithmFamily; supported OIDs may identify some of those assets.

Sources: [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final), [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final), [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final), [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final), and [NIST CSOR algorithm OIDs](https://csrc.nist.gov/projects/computer-security-objects-register/algorithm-registration). The initial rules are intentionally incomplete: ML-KEM and ML-DSA parameter sets are mapped; SLH-DSA requires manual parameter review. Symmetric/hash security depends on strength and context. A schema-valid level 6 is not a NIST security category.

Conflicts between recognized OIDs, family, primitive or expected parameter category are flagged. A combiner with directly reported classical and recognized PQC members is classified as a mixed combiner requiring review. This does not prove secure composition, usage, negotiation or downgrade resistance; provides edges are not used as membership evidence. Protocols, certificates and key material require contextual analysis. Positive levels do not override conflicting evidence.

Every result is inventory-only. No migration deadlines or risk scores are inferred. Independent evidence, trust chain inspection, configuration checks and human review remain essential.
