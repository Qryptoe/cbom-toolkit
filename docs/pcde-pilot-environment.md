# PCDE pilot environment requirements — proposed, not provisioned

This is a readiness specification, not deployment authorization.

| Boundary | Proposed minimum | Evidence required | Current state |
| --- | --- | --- | --- |
| Source | Authorized sanitized immutable/read-only snapshot | Scope manifest, digest and source isolation tests | Open |
| Execution | Single tenant, isolated disposable Linux environment; no production credentials or endpoints | Independently verified platform identity, network restrictions, access policy | Open |
| Runtime | Reviewed per-process caps and supervised group cleanup | Runtime qualification in target environment | Internal synthetic pass only |
| Aggregate | Delegated cgroups v2, memory and tasks limits, quota/rate and deadline | Kernel readback, rejection, throttling and memory-exhaustion tests | Partial |
| Storage | Private dedicated bounded volume, byte and inode ceilings; no ordinary-filesystem fallback | ENOSPC, reclamation, combined envelope and interrupted publication tests | Blocked on CI namespace permission |
| Artifacts | Mandatory generation completion verifier, private output/cache and authenticated external evidence record | Incomplete attempt rejection, tamper/replay, retention/deletion and recovery tests | Partial |
| Supply chain | Exact locked wheels, approved OS/runtime and tools | Provenance and native/OS inventory, dated audit, independent review | Partial |
| Authorization | Written scope and independent approval, explicit owner decisions | Reviewed commit, residual risk acceptance and authenticated sign-off | Open |

Start with synthetic fixtures and verify environment capabilities before ingest. The existing GitHub runner cannot create the required uid mapping; do not change its security settings, use sudo, or claim the isolated-storage test passed. Obtain an authorized disposable environment with sufficient delegation from its operator before performing the combined tests. No provider or host has been chosen. No new infrastructure has been provisioned. No pilot start date, budget or capacity promise.

## Next acceptance sequence

1. Confirm environment owner, permission, isolation, private storage and teardown procedure.
2. Reproduce storage tests on a bounded filesystem; record actual kernel byte/inode rejection.
3. Combine process and aggregate limits with storage and mandatory completion protocol in a single supervised synthetic run; include failure and clean retry.
4. Independent security/engineering review and disposition of all SR items; retest remediation.
5. Obtain explicit nonproduction pilot scope/data processing approval and operational owner sign-off. No production authorization follows automatically.
