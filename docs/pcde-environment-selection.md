# Phase 17B — environment selection decision

**Status: architecture selected provisionally; no authorized host assigned.** No infrastructure acquired, no spending approved, no credentials requested, no pilot approved.

## Candidate comparison

| Option | Decision | Rationale |
| --- | --- | --- |
| Existing GitHub hosted runner | Not suitable for combined test | Repeated uid_map denial; preserve failed storage workflow |
| Existing authorized disposable full Linux VM | Preferred if available | No incremental acquisition required; actual controls still need verification |
| Temporary cloud full Linux VM | Conditional alternative | Dedicated guest kernel, disposable lifecycle and explicit owner policy; confirm preflight before test |
| Managed application container | Not selected | Namespace, mount and user-manager delegation cannot be presumed |
| Shared production host or existing production app VM | Rejected | Unacceptable blast radius and credential/data exposure |

Proposed starting size: Debian 13 x86-64 guest, 2 vCPUs, 4 GiB RAM, at least 40 GiB storage, exact CPython 3.12.16 installed from a separately approved and verified source. The Python runtime is not assumed to ship with the OS. This sizing is a research starting point and does not establish customer workload capacity. Debian is a candidate, not a known passing image. Verify kernel, cgroups, security policy, Python provenance and runtime/lock compatibility. Ubuntu 24.04's documented AppArmor restrictions on unprivileged namespaces warrant caution; do not globally disable or bypass protections for any distribution.

Public pricing reference checked 2026-12-15: [DigitalOcean Basic Droplet pricing](https://www.digitalocean.com/pricing/droplets), 2 vCPUs, 4 GiB, 80 GiB, advertised USD 24/month cap and USD 0.03571/hour. Actual region, charges, minimums, taxes, add-ons and plan availability must be confirmed at purchase; this is not a budget authorization. Do not create any billable service without explicit approval. Prefer a pre-existing approved disposable host. See [Ubuntu 24.04 release notes](https://documentation.ubuntu.com/release-notes/24.04/) for namespace security-policy considerations.

## Operator handoff

Before executing a combined probe, obtain the following privately from the authorized operator: host identifier, owner/authorization record, approved cost and lifetime (if applicable), immutable OS image identity and patch status, runtime acquisition verification, network/egress policy, access and teardown procedures, synthetic-only source scope and private log destination. Do not commit host credentials, customer material or identifying private infrastructure details to this public repository.

Use a clean checkout of qualification commit `453e07e6c1ad638db4c015528b237e6b5c307030` (frozen engine source `a64ad8517060a0961267cbd7a3f43770e7a56370`) and its exact retained package lock. Verify the harness and security boundaries before execution. Run the preflight as a non-root account under the existing approved host security policy, then stop if any prerequisite is missing. Confirm actual cgroup and namespace capabilities rather than relying on cloud product descriptions.

```sh
python -m tools.qualify_pcde_pilot_environment
```

An exit 0 is prerequisite evidence only. After the operator explicitly authorizes the synthetic test and confirms external isolation/teardown controls, use the documented combined qualification command in [the runbook](pcde-pilot-environment.md). Capture the transcript and verify the expected evidence and actual exit status. Report blocked, failed and passed_scoped independently. Destroy disposable resources according to the approved teardown plan after retaining sanitized evidence privately. No production credentials, live network probing, customer material or relaxed host policy.

## Remaining gate

Host assignment and operator authorization remain prerequisites. No preflight on the proposed VM, combined execution, independent sign-off or customer pilot has occurred. Continue independent review preparation in parallel; keep the frozen target and both collaboration branches intact.

[Machine-readable decision](evidence/pcde-phase17b-environment-selection.json) · [Phase 17A verified evidence](evidence/pcde-phase17a-2026-12-15.json)
