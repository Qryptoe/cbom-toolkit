"""Explicit policy warnings over validated cumulative progress snapshots."""
import argparse
import json
import sys
from pathlib import Path
from .private_io import open_private_output
from qryptoe_cbom.input import read_document
from qryptoe_cbom.forecast import SCENARIOS, _date
from .handoff import nonempty
from .readiness import digest
from .reforecast import reforecast

def history_conflicts(previous,current):
    conflicts=[]
    rank={"not_started":0,"in_progress":1,"complete":2}
    for tid,old in sorted(previous["tasks"].items()):
        new=current["tasks"][tid]
        if rank[new["status"]]<rank[old["status"]] or any(
                old[k] is not None and old[k]!=new[k] for k in ("started_on","completed_on")):
            conflicts.append({"kind":"task_history_changed","task_id":tid})
    for tid,entries in sorted(previous["gates"].items()):
        for gate,old in sorted(entries.items()):
            new=current["gates"][tid][gate]
            if old["status"]=="released" and (new["status"]!="released" or new["released_on"]!=old["released_on"]):
                conflicts.append({"kind":"gate_history_changed","task_id":tid,"gate":gate})
    return conflicts

def assess(bom,evidence,approval,snapshot,policy,previous=None):
    current=reforecast(bom,evidence,approval,snapshot)
    fields={"format","approval_sha256","requested_by","basis","minimum_slack_days",
            "baseline_variance_trigger_days","trend_delay_trigger_days"}
    if not isinstance(policy,dict) or set(policy)!=fields or policy["format"]!="qryptoe-pcde-warning-policy/0.1" or policy["approval_sha256"]!=current["approval_sha256"]:
        raise ValueError("Invalid or stale warning policy")
    if not nonempty(policy["requested_by"]) or not nonempty(policy["basis"]):
        raise ValueError("Explicit warning requester and basis required")
    for key,minimum in (("minimum_slack_days",0),("baseline_variance_trigger_days",1),("trend_delay_trigger_days",1)):
        if type(policy[key]) is not int or not minimum<=policy[key]<=36500:
            raise ValueError("Invalid warning threshold")
    alerts=[]
    def add(code,severity,details):
        alerts.append({"code":code,"severity":severity,"details":details})
    comparisons=current["comparisons"]
    complete=current["reported_actual_completion_date"] is not None
    deadline=current["current_deadline"]
    if deadline is None:
        add("deadline_not_supplied","warning",{})
    elif not complete and _date(current["as_of"],"as_of")>_date(deadline,"deadline"):
        add("deadline_passed_with_unfinished_work","critical",{"deadline":deadline})
    unknown=[s for s in SCENARIOS if comparisons[s]["current_completion_date"] is None]
    if unknown:
        add("completion_indeterminate","warning",{"scenarios":unknown,
            "unscheduled_tasks":current["remaining_forecast"]["scenarios"]["baseline"]["unscheduled_tasks"]})
    missed=[s for s in SCENARIOS if comparisons[s]["current_deadline_slack_days"] is not None and comparisons[s]["current_deadline_slack_days"]<0]
    if missed:
        add("current_deadline_overrun","critical" if "baseline" in missed or "optimistic" in missed else "warning",
            {"scenario_overrun_days":{s:-comparisons[s]["current_deadline_slack_days"] for s in missed}})
    low=[s for s in SCENARIOS if comparisons[s]["current_deadline_slack_days"] is not None and 0<=comparisons[s]["current_deadline_slack_days"]<policy["minimum_slack_days"]]
    if low and not complete:
        add("contingency_below_policy","warning",{"minimum_slack_days":policy["minimum_slack_days"],
            "scenario_slack_days":{s:comparisons[s]["current_deadline_slack_days"] for s in low}})
    original_missed=[s for s in SCENARIOS if comparisons[s]["original_deadline_slack_days"] is not None and comparisons[s]["original_deadline_slack_days"]<0]
    if original_missed and current["original_deadline"]!=deadline:
        add("original_deadline_overrun_preserved","warning",{"original_deadline":current["original_deadline"],
            "scenario_overrun_days":{s:-comparisons[s]["original_deadline_slack_days"] for s in original_missed}})
    variance=comparisons["baseline"]["completion_variance_days"]
    if variance is not None and variance>=policy["baseline_variance_trigger_days"]:
        add("baseline_completion_deterioration","warning",{"variance_days":variance,
            "threshold_days":policy["baseline_variance_trigger_days"]})
    if current["unresolved_review_ids"] or current["deferred_review_ids"]:
        add("unresolved_scope","information",{"unresolved_count":len(current["unresolved_review_ids"]),
            "deferred_count":len(current["deferred_review_ids"])})
    if not complete:
        add("resource_screening_not_current","information",{"status":current["resource_screening_status"]})
    trend={"status":"previous_snapshot_not_supplied","previous_snapshot_sha256":None,"completion_movement_days":None}
    if previous is not None:
        prior=reforecast(bom,evidence,approval,previous)
        if _date(prior["as_of"],"previous as_of")>=_date(current["as_of"],"current as_of"):
            raise ValueError("Previous snapshot must strictly precede current snapshot")
        trend={"status":"compared","previous_snapshot_sha256":prior["snapshot_sha256"],
               "previous_as_of":prior["as_of"],"completion_movement_days":{}}
        conflicts=history_conflicts(previous,snapshot)
        if conflicts:
            trend.update(status="history_requires_reconciliation",completion_movement_days=None)
            add("progress_history_conflict","warning",{"conflicts":conflicts})
        else:
            for scenario in SCENARIOS:
                a=prior["comparisons"][scenario]["current_completion_date"]
                b=comparisons[scenario]["current_completion_date"]
                trend["completion_movement_days"][scenario]=None if a is None or b is None else (_date(b,"current completion")-_date(a,"previous completion")).days
            movement=trend["completion_movement_days"]["baseline"]
            if movement is not None and movement>=policy["trend_delay_trigger_days"]:
                add("baseline_completion_moved_later","warning",{"movement_days":movement,
                    "threshold_days":policy["trend_delay_trigger_days"]})
    severity_rank={"information":0,"warning":1,"critical":2}
    alerts.sort(key=lambda a:(-severity_rank[a["severity"]],a["code"]))
    return {"format":"qryptoe-pcde-early-warning/0.1","approval_sha256":current["approval_sha256"],
            "snapshot_sha256":current["snapshot_sha256"],"policy_sha256":digest(policy),
            "as_of":current["as_of"],"current_deadline":deadline,"original_deadline":current["original_deadline"],
            "scope_status":current["scope_status"],"reported_actual_completion_date":current["reported_actual_completion_date"],
            "comparisons":comparisons,"trend":trend,"alerts":alerts,
            "highest_alert_severity":alerts[0]["severity"] if alerts else "none",
            "limitations":["Deterministic policy signals, not probabilities or a readiness certification.",
                           "Snapshot dates, progress and policy thresholds are local assertions.",
                           "Comparison uses absolute completion dates, not revised remaining-day counts.",
                           "Resource feasibility is not recalculated; absence of a warning is not proof of safety.",
                           "No automatic monitoring, notification delivery or change authorization."]}

def main():
    p=argparse.ArgumentParser(description="Assess policy-based migration schedule warnings")
    for name in ("bom","evidence","approval","snapshot","policy"):
        p.add_argument(name,type=Path)
    p.add_argument("--previous",type=Path)
    p.add_argument("--output",type=Path,required=True)
    a=p.parse_args()
    try:
        paths=(a.bom,a.evidence,a.approval,a.snapshot,a.policy)
        inputs=paths+((a.previous,) if a.previous is not None else ())
        if a.output.is_symlink() or a.output.resolve() in {x.resolve() for x in inputs}:
            raise ValueError("Output must be distinct")
        result=assess(*(read_document(x) for x in paths),previous=read_document(a.previous) if a.previous else None)
        with open_private_output(a.output) as f:
            json.dump(result,f,indent=2,sort_keys=True,allow_nan=False)
            f.write("\n")
    except (ValueError,OSError,TypeError,KeyError,RecursionError) as exc:
        print("Early warning error: "+type(exc).__name__,file=sys.stderr)
        return 2
    print(json.dumps({"highest_alert_severity":result["highest_alert_severity"],"alert_count":len(result["alerts"])}))
    return 0
if __name__=="__main__":
    raise SystemExit(main())
