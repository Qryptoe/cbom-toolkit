"""Cumulative, evidence-bound status snapshots and remaining-schedule reforecasts."""
import argparse
import json
import sys
from copy import deepcopy
from pathlib import Path
from .private_io import open_private_output
from qryptoe_cbom import inspect_bom
from qryptoe_cbom.input import read_document
from qryptoe_cbom.planning import sequence_plan
from qryptoe_cbom.forecast import forecast_plan, SCENARIOS, _date, _estimate
from .handoff import handoff, nonempty
from .readiness import digest

def reforecast(bom,evidence,approval,snapshot):
    original=handoff(bom,evidence,approval)
    fields={"format","approval_sha256","as_of","reported_by","basis","tasks","gates","deadline_override"}
    if not isinstance(snapshot,dict) or set(snapshot)!=fields or snapshot["format"]!="qryptoe-pcde-progress-snapshot/0.1" or snapshot["approval_sha256"]!=original["approval_sha256"]:
        raise ValueError("Invalid or stale progress snapshot")
    if original["forecast"] is None:
        raise ValueError("Approved baseline forecast required")
    if not nonempty(snapshot["reported_by"]) or not nonempty(snapshot["basis"]):
        raise ValueError("Snapshot reporter and basis required")
    start=_date(approval["assumptions"]["as_of"],"baseline as_of")
    now=_date(snapshot["as_of"],"snapshot as_of")
    if now<start:
        raise ValueError("Snapshot precedes baseline")
    tasks={t["id"]:t for t in original["sequence"]["tasks"]}
    pending={tid for tid,t in tasks.items() if t["status"]=="pending"}
    updates=snapshot["tasks"]
    gate_updates=snapshot["gates"]
    expected_gates={tid for tid in pending if tasks[tid]["external_blockers"]}
    if not isinstance(updates,dict) or set(updates)!=pending or not isinstance(gate_updates,dict) or set(gate_updates)!=expected_gates:
        raise ValueError("Explicit status for every originally pending task and gate required")
    # Baseline-completed tasks were asserted complete at baseline as_of.
    finished={tid:start for tid,t in tasks.items() if t["status"]=="complete"}
    started={}
    durations={}
    release_dates={}
    gate_estimates={}
    for tid,row in updates.items():
        if not isinstance(row,dict) or set(row)!={"status","started_on","completed_on","remaining_duration","basis"} or not nonempty(row["basis"]):
            raise ValueError("Invalid task update")
        state=row["status"]
        if state not in ("not_started","in_progress","complete"):
            raise ValueError("Invalid reported task status")
        if state=="not_started":
            if row["started_on"] is not None or row["completed_on"] is not None:
                raise ValueError("Unstarted task cannot have actual dates")
        else:
            actual_start=_date(row["started_on"],"started_on")
            if not start<=actual_start<=now:
                raise ValueError("Actual start outside snapshot period")
            started[tid]=actual_start
        if state=="complete":
            actual_finish=_date(row["completed_on"],"completed_on")
            if not started[tid]<=actual_finish<=now or row["remaining_duration"] is not None:
                raise ValueError("Invalid completion or remaining estimate")
            finished[tid]=actual_finish
        else:
            if row["completed_on"] is not None:
                raise ValueError("Incomplete task cannot have completion date")
            if row["remaining_duration"] is not None:
                durations[tid]=deepcopy(_estimate(row["remaining_duration"],"remaining duration"))
    for tid,entries in gate_updates.items():
        if not isinstance(entries,dict) or set(entries)!=set(tasks[tid]["external_blockers"]):
            raise ValueError("Explicit status for every original gate required")
        for gate,row in entries.items():
            if not isinstance(row,dict) or set(row)!={"status","released_on","remaining_release_offset","basis"} or not nonempty(row["basis"]):
                raise ValueError("Invalid gate update")
            if row["status"]=="released":
                released=_date(row["released_on"],"released_on")
                if released>now or row["remaining_release_offset"] is not None:
                    raise ValueError("Invalid actual gate release")
                release_dates[(tid,gate)]=released
            elif row["status"]=="pending":
                if row["released_on"] is not None:
                    raise ValueError("Pending gate cannot have release date")
                if row["remaining_release_offset"] is not None:
                    gate_estimates.setdefault(tid,{})[gate]=deepcopy(_estimate(row["remaining_release_offset"],"remaining gate offset"))
            else:
                raise ValueError("Invalid reported gate status")
    for tid,actual_start in started.items():
        if any(p not in finished or finished[p]>actual_start for p in tasks[tid]["prerequisites"]):
            raise ValueError("Actual start contradicts finish-to-start prerequisites")
        if any((tid,g) not in release_dates or release_dates[(tid,g)]>actual_start for g in tasks[tid]["external_blockers"]):
            raise ValueError("Actual start contradicts external gate release")
    plan={"format":"qryptoe-migration-plan/0.1","tasks":[]}
    for tid,task in sorted(tasks.items()):
        t=deepcopy(task)
        if tid in finished:
            t["status"]="complete"
            t["external_blockers"]=[]
        else:
            t["external_blockers"]=[g for g in t["external_blockers"] if (tid,g) not in release_dates]
        plan["tasks"].append(t)
    assumptions={"format":"qryptoe-duration-assumptions/0.1","as_of":now.isoformat(),
                 "durations":durations,"gate_release_offsets":gate_estimates}
    old=approval["assumptions"]
    if old.get("deadline") is not None:
        assumptions.update(deadline=old["deadline"],deadline_source=old["deadline_source"])
    override=snapshot["deadline_override"]
    if override is not None:
        if not isinstance(override,dict) or set(override)!={"deadline","source","basis"} or not nonempty(override["source"]) or not nonempty(override["basis"]):
            raise ValueError("Explicit deadline change and basis required")
        assumptions.update(deadline=_date(override["deadline"],"new deadline").isoformat(),deadline_source=override["source"])
    sequence=sequence_plan(inspect_bom(bom),plan)
    revised=forecast_plan(sequence,assumptions)
    actual_complete=max(finished.values()).isoformat() if len(finished)==len(tasks) else None
    comparisons={}
    for scenario in SCENARIOS:
        before=original["forecast"]["scenarios"][scenario]
        after=revised["scenarios"][scenario]
        current=actual_complete or after["completion_date"]
        prior=before["completion_date"]
        variance=None if current is None or prior is None else (_date(current,"completion")-_date(prior,"baseline completion")).days
        deadline=assumptions.get("deadline")
        slack=None if current is None or deadline is None else (_date(deadline,"deadline")-_date(current,"completion")).days
        original_deadline=old.get("deadline")
        original_target_slack=None if current is None or original_deadline is None else (_date(original_deadline,"original deadline")-_date(current,"completion")).days
        comparisons[scenario]={"baseline_completion_date":prior,"current_completion_date":current,
                               "completion_variance_days":variance,
                               "remaining_days":after["completion_days"],
                               "current_deadline_slack_days":slack,
                               "original_deadline_slack_days":original_target_slack,
                               "deadline_status":"not_supplied" if deadline is None else "indeterminate" if slack is None else "exceeds_modeled_deadline" if slack<0 else "within_modeled_deadline",
                               "current_controlling_chain":after["one_controlling_chain"]}
    return {"format":"qryptoe-pcde-reforecast/0.1","approval_sha256":original["approval_sha256"],
            "snapshot_sha256":digest(snapshot),"review_sha256":original["review_sha256"],
            "reported_by":snapshot["reported_by"],"as_of":now.isoformat(),"elapsed_days":(now-start).days,
            "scope_status":original["scope_status"],"unresolved_review_ids":original["unresolved_review_ids"],
            "deferred_review_ids":original["deferred_review_ids"],"out_of_scope_review_ids":original["out_of_scope_review_ids"],
            "reported_completed_task_ids":sorted(finished),"reported_in_progress_task_ids":sorted(tid for tid,row in updates.items() if row["status"]=="in_progress"),
            "reported_actual_completion_date":actual_complete,
            "original_deadline":old.get("deadline"),"current_deadline":assumptions.get("deadline"),
            "deadline_override":deepcopy(override),"baseline":original["forecast"],"remaining_forecast":revised,
            "remaining_sequence":sequence,"remaining_assumptions":assumptions,
            "comparisons":comparisons,"resource_screening_status":"requires_new_as_of_aligned_resource_model",
            "limitations":["Cumulative local assertions, not independently verified progress or gate authorization.",
                           "All remaining durations and pending gate estimates explicitly supplied; no subtraction of elapsed time from baseline estimates.",
                           "In-progress work modeled as remaining work starting no earlier than snapshot as_of.",
                           "Remaining forecast is precedence/gate-only, not resource constrained; prior calendars and portfolio selection cannot be reused automatically.",
                           "Deadline changes do not erase variance against the original target.",
                           "No scope expansion or baseline mutation; a new approval is required for changed prerequisites, tasks or assets.",
                           "Reported actual finish for all-completed modeled scope is shown separately from as_of-based remaining forecast."]}

def main():
    p=argparse.ArgumentParser(description="Reforecast explicit migration progress without changing baseline")
    for name in ("bom","evidence","approval","snapshot"):
        p.add_argument(name,type=Path)
    p.add_argument("--output",type=Path,required=True)
    a=p.parse_args()
    try:
        paths=(a.bom,a.evidence,a.approval,a.snapshot)
        if a.output.is_symlink() or a.output.resolve() in {x.resolve() for x in paths}:
            raise ValueError("Output must be distinct")
        result=reforecast(*(read_document(x) for x in paths))
        with open_private_output(a.output) as f:
            json.dump(result,f,indent=2,sort_keys=True,allow_nan=False)
            f.write("\n")
    except (ValueError,OSError,TypeError,KeyError,RecursionError) as exc:
        print("Reforecast error: "+type(exc).__name__,file=sys.stderr)
        return 2
    print(json.dumps({"as_of":result["as_of"],"comparisons":result["comparisons"]}))
    return 0
if __name__=="__main__":
    raise SystemExit(main())
