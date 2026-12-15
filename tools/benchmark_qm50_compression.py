"""QM50 controlled shared-remediation benchmark (synthetic, not a planner).

Identical application scope and acceptance tasks; alternative shared remediation
is an explicit hypothetical equivalence assumption, never inferred from CBOM
identity or a dependency graph. Preparation and adaptation are charged in full.
"""
import json
from collections import Counter
from tools.qualify_pcde_schedule import sequence, task, estimate, feasible
from qryptoe_pcde.qm50_schedule import optimize_schedule


def fixture(apps,covered,individual,prep,upgrade,adapt,vendor,qa_capacity):
    values=(apps,covered,individual,prep,upgrade,adapt,vendor,qa_capacity)
    if any(type(x) is not int for x in values) or not (
            1<=apps<=40 and 0<=covered<=apps and 1<=individual<=5
            and 0<=prep<=10 and 1<=upgrade<=20 and 0<=adapt<=5
            and 0<=vendor<=30 and 1<=qa_capacity<=8):
        raise ValueError("Invalid synthetic workload")
    horizon=365
    scope=[f"app-{i:03d}" for i in range(apps)]
    capacity={"engineer":[1]*horizon,"qa":[qa_capacity]*horizon}

    def plan(shared):
        tasks=[]
        durations={}
        gates={}
        rules={}
        def add(tid,days,resource,preds=(),gate=None):
            tasks.append(task(tid,preds,gate=gate is not None))
            durations[tid]=estimate(days,days,days)
            rules[tid]=({resource:1},[(0,horizon)])
            if gate is not None:
                gates[tid]={"vendor":estimate(gate,gate,gate)}
        if shared and covered:
            add("prep-shared",prep,"engineer")
            add("upgrade-shared",upgrade,"engineer",["prep-shared"],vendor)
        for i,name in enumerate(scope):
            if shared and i<covered:
                predecessor="upgrade-shared"
                if adapt:
                    predecessor="remediate-"+name
                    add(predecessor,adapt,"engineer",["upgrade-shared"])
            else:
                predecessor="remediate-"+name
                add(predecessor,individual,"engineer")
            add("validate-"+name,1,"qa",[predecessor])
        assumptions={"format":"qryptoe-duration-assumptions/0.1","as_of":"2026-12-15",
                     "durations":durations,"gate_release_offsets":gates}
        return sequence(tasks),assumptions,rules

    return scope,capacity,horizon,plan(False),plan(True)


def compare(label,**params):
    scope,capacity,horizon,baseline,alternative=fixture(**params)
    rows=[]
    for seq,assum,rules in (baseline,alternative):
        # For large models both arms use the same incumbent search policy.
        out=optimize_schedule(seq,assum,"baseline",capacity,rules,horizon)
        if out["completion_days"] is None:
            raise AssertionError("Expected feasible synthetic workload")
        starts={r["id"]:r["start_offset_days"] for r in out["tasks"]}
        if not feasible(starts,seq,assum,"baseline",capacity,rules,horizon):
            raise AssertionError("Schedule failed independent feasibility check")
        acceptance={t["id"] for t in seq["tasks"] if t["id"].startswith("validate-")}
        if acceptance!={"validate-"+x for x in scope}:
            raise AssertionError("Changed acceptance scope")
        if any(assum["durations"][i]["baseline"]!=1 or rules[i][0]!={"qa":1}
               for i in acceptance):
            raise AssertionError("Changed validation effort")
        effort={name:sum(rules[t["id"]][0].get(name,0)*assum["durations"][t["id"]]["baseline"]
                         for t in seq["tasks"]) for name in capacity}
        rows.append({"completion_days":out["completion_days"],"task_count":len(seq["tasks"]),
                     "acceptance_task_count":len(acceptance),"resource_unit_days":effort,
                     "optimality_proven":out["optimality_proven"],
                     "precedence_gate_lower_bound_days":out["lower_bound_days"]})
    a,b=rows
    return {"case":label,"inputs":params,"baseline":a,"shared":b,
            "days_saved":a["completion_days"]-b["completion_days"],
            "reduction_percent":100*(a["completion_days"]-b["completion_days"])/a["completion_days"],
            "same_capacity_and_validation":True,"equivalence":"synthetic_assumption_not_verified",
            "cost_equivalence":"not_assessed","execution_authorized":False}


CASES=[
    ("small_shared",dict(apps=4,covered=4,individual=3,prep=1,upgrade=2,adapt=0,vendor=0,qa_capacity=1)),
    ("medium_shared",dict(apps=10,covered=10,individual=3,prep=1,upgrade=2,adapt=0,vendor=0,qa_capacity=1)),
    ("partial_coverage",dict(apps=25,covered=15,individual=3,prep=2,upgrade=4,adapt=1,vendor=0,qa_capacity=2)),
    ("validation_bottleneck",dict(apps=10,covered=10,individual=1,prep=1,upgrade=2,adapt=0,vendor=0,qa_capacity=1)),
    ("vendor_delay",dict(apps=6,covered=6,individual=3,prep=1,upgrade=2,adapt=0,vendor=30,qa_capacity=1)),
    ("adaptation_overhead",dict(apps=8,covered=8,individual=2,prep=2,upgrade=4,adapt=2,vendor=0,qa_capacity=2)),
    ("no_eligible_coverage",dict(apps=4,covered=0,individual=3,prep=1,upgrade=2,adapt=0,vendor=0,qa_capacity=1)),
]


def benchmark():
    rows=[compare(label,**params) for label,params in CASES]
    return {"format":"qm50-shared-remediation-benchmark/0.1","case_count":len(rows),
            "cases_at_least_50_percent":sum(r["reduction_percent"]>=50 for r in rows),
            "outcomes":dict(sorted(Counter("improved" if r["days_saved"]>0 else
                       "unchanged" if r["days_saved"]==0 else "slower" for r in rows).items())),
            "results":rows,
            "limitations":["Purposefully contrasting synthetic workloads, not representative of enterprise prevalence.",
                           "Shared coverage and equivalent migration outcomes are hypothetical inputs, not demonstrated.",
                           "Identical resource capacity and validation task demands; monetary cost not modeled.",
                           "Same bounded scheduling algorithm in both arms, not an enterprise-scale optimality proof.",
                           "No operational change or deployment authorization."]}


if __name__=="__main__":
    print(json.dumps(benchmark(),indent=2))
