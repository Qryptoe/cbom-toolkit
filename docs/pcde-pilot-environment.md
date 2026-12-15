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

## Phase 17A — executable qualification package

Use the frozen reviewed candidate and its retained dependency lock on a specifically authorized disposable Linux x86-64 host with CPython 3.12.16. The operator must establish authorization, private working space, read-only source, network isolation and teardown externally; this harness does not attest to those controls. Do not use customer material.

Preflight (no storage mount, only ephemeral namespace capability check):

```sh
python -m tools.qualify_pcde_pilot_environment
```

Exit 2 means blocked; exit 0 means prerequisites observed, not qualification. The preflight checks platform, interpreter version, non-root identity, tools, unified controller availability, existing user manager and unprivileged namespace creation. The current hosted runner has historically failed uid_map creation.

Only after explicit environment operator authorization, run the combined synthetic control:

```sh
python -m tools.qualify_pcde_pilot_environment --run-synthetic --operator-authorized
```

The combined candidate starts an allowlisted transient service with aggregate memory/CPU/task/runtime limits and hard per-process limits. Inside the same cgroup it creates a separate mount namespace, verifies exact limits, mounts only a fresh private 64 MiB/512-inode tmpfs, verifies byte and inode rejection/reclamation, generates and verifies the completed CBOM/evidence/review/manifest, rejects a synthetic incomplete attempt, and performs a fresh retry. The parent checks no mount or output remains in its namespace. No fallback, no sudo, no host setting changes. Record the transcript, exact commit, environment and operator authorization. No qualification claimed until observed success on an authorized host. Per-file logs outside the tmpfs remain subject to the service file limit, not the tmpfs budget. Actual OOM, CPU throttling, persistent-volume quotas, adversarial confinement, network isolation and power-loss durability remain separate tests. Existing SIGKILL controls remain separately verified; the combined probe tests incomplete-state rejection rather than injecting a crash. This qualification code is a new candidate, not a change to the frozen engine source; independent review must include the harness before use.

## Phase 17B — candidate environment

See the [environment selection decision](pcde-environment-selection.md). A disposable full Linux VM is the provisional architecture; host assignment, cost authorization and actual preflight remain open. No infrastructure has been provisioned.
