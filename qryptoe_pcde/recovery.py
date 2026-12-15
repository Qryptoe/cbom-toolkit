"""Bounded deadline-recovery search over explicitly declared compatible proposals."""
import argparse
import json
import sys
from copy import deepcopy
from itertools import combinations
from pathlib import Path
from .private_io import open_private_output
from qryptoe_cbom.input import read_document
from qryptoe_cbom.interventions import compare_interventions
from .intervention import evaluate
from .handoff import handoff, nonempty
from .readiness import digest

def recovery(bom,evidence,approval,proposal,search):
    analysis=evaluate(bom,evidence,approval,proposal)
    if not isinstance(search,dict) or set(search)!={"format","proposal_sha256","requested_by","compatibility_basis","eligible_option_ids","compatible_pairs","max_combination_size"}:
        raise ValueError("Invalid recovery search envelope")
    if search["format"]!="qryptoe-pcde-recovery-search/0.1" or search["proposal_sha256"]!=analysis["proposal_sha256"]:
        raise ValueError("Search does not bind current proposal")
    if not nonempty(search["requested_by"]) or not nonempty(search["compatibility_basis"]):
        raise ValueError("Explicit requester and compatibility basis required")
    options={p["id"]:p for p in proposal["options"]["interventions"]}
    ids=search["eligible_option_ids"]
    if not isinstance(ids,list) or not 1<=len(ids)<=8 or any(not isinstance(x,str) or x not in options for x in ids) or len(set(ids))!=len(ids):
        raise ValueError("Select 1 to 8 distinct existing options")
    limit=search["max_combination_size"]
    if type(limit) is not int or not 1<=limit<=3:
        raise ValueError("Combination size must be 1 to 3")
    pairs=search["compatible_pairs"]
    if not isinstance(pairs,list):
        raise ValueError("Compatible pairs must be explicit")
    allowed=set()
    for pair in pairs:
        if not isinstance(pair,list) or len(pair)!=2 or any(not isinstance(x,str) or x not in ids for x in pair) or pair[0]==pair[1]:
            raise ValueError("Invalid compatibility pair")
        key=tuple(sorted(pair))
        if key in allowed:
            raise ValueError("Duplicate compatibility pair")
        allowed.add(key)
    approved=handoff(bom,evidence,approval)
    if approved["forecast"]["deadline"] is None:
        raise ValueError("Recovery search requires an explicit deadline")
    candidates=[]
    skipped={"compatibility_not_declared":0,"overlapping_estimate_targets":0}
    members={}
    for size in range(1,min(limit,len(ids))+1):
        for group in combinations(sorted(ids),size):
            if any(pair not in allowed for pair in combinations(group,2)):
                skipped["compatibility_not_declared"]+=1
                continue
            merged={"id":"portfolio-"+digest(list(group)),"title":" + ".join(group),
                    "durations":{},"gate_release_offsets":{}}
            targets=set()
            conflict=False
            for option_id in group:
                option=options[option_id]
                for task,estimate in option.get("durations",{}).items():
                    target=("duration",task)
                    if target in targets:conflict=True
                    targets.add(target)
                    merged["durations"][task]=deepcopy(estimate)
                for task,gates in option.get("gate_release_offsets",{}).items():
                    for gate,estimate in gates.items():
                        target=("gate",task,gate)
                        if target in targets:conflict=True
                        targets.add(target)
                        merged["gate_release_offsets"].setdefault(task,{})[gate]=deepcopy(estimate)
            if conflict:
                skipped["overlapping_estimate_targets"]+=1
                continue
            candidates.append(merged)
            members[merged["id"]]=list(group)
    # At most 8 + 28 + 56 = 92 candidates, within existing engine's cap of 100.
    comparison=compare_interventions(approved["sequence"],approval["assumptions"],
                    {"format":"qryptoe-interventions/0.1","interventions":candidates})
    rows=[]
    for item in comparison["interventions"]:
        scenarios=item["scenarios"]
        slack={s:v["revised_deadline_slack_days"] for s,v in scenarios.items()}
        days={s:v["revised_completion_days"] for s,v in scenarios.items()}
        if any(v is None for v in slack.values()):
            status="indeterminate"
        elif all(v>=0 for v in slack.values()):
            status="within_deadline_all_modeled_scenarios"
        else:
            status="deadline_overrun_remains"
        rows.append({"id":item["id"],"option_ids":members[item["id"]],
                     "completion_days":days,"deadline_slack_days":slack,
                     "days_saved":{s:v["days_saved"] for s,v in scenarios.items()},
                     "status":status,"approval_status":"hypothetical_not_approved",
                     "controlling_chains":{s:v["revised_controlling_chain"] for s,v in scenarios.items()}})
    def rank(row):
        slack=row["deadline_slack_days"]["pessimistic"]
        # Fewer changes among successful portfolios; otherwise smallest modeled overrun.
        return (slack is None, max(0,-slack) if slack is not None else 0,
                len(row["option_ids"]),-(slack or 0),row["id"])
    rows.sort(key=rank)
    successes=[r for r in rows if r["status"]=="within_deadline_all_modeled_scenarios"]
    status=("modeled_recovery_found" if successes else "indeterminate" if
            any(r["status"]=="indeterminate" for r in rows) else "no_recovery_in_searched_options")
    return {"format":"qryptoe-pcde-deadline-recovery/0.1",
            "approval_sha256":analysis["approval_sha256"],"proposal_sha256":analysis["proposal_sha256"],
            "search_sha256":digest(search),"scope_status":analysis["scope_status"],
            "unresolved_review_ids":analysis["unresolved_review_ids"],
            "deferred_review_ids":analysis["deferred_review_ids"],
            "out_of_scope_review_ids":analysis["out_of_scope_review_ids"],
            "deadline":approved["forecast"]["deadline"],"status":status,
            "evaluated_count":len(rows),"skipped_counts":skipped,"portfolios":rows,
            "minimum_option_count_in_successful_portfolios":min((len(r["option_ids"]) for r in successes),default=None),
            "ranking":"known pessimistic overrun ascending; fewer options; greater pessimistic slack; id",
            "limitations":["Only explicitly selected options and declared compatible pairs searched, up to three options.",
                           "Pairwise compatibility is a planner assertion, not proof of joint feasibility.",
                           "Overlapping estimate targets are excluded rather than merged or compounded.",
                           "All portfolio schedules recomputed; independent savings are not added.",
                           "Minimum option count is not minimum cost, effort, or global optimum.",
                           "No approval, baseline mutation, resource constraint or security assessment.",
                           "Modeled explicit scope only; missing inventory and review work may change results."]}

def main():
    p=argparse.ArgumentParser(description="Bounded search for modeled deadline recovery")
    for name in ("bom","evidence","approval","proposal","search"):
        p.add_argument(name,type=Path)
    p.add_argument("--output",type=Path,required=True)
    a=p.parse_args()
    try:
        paths=(a.bom,a.evidence,a.approval,a.proposal,a.search)
        if a.output.is_symlink() or a.output.resolve() in {x.resolve() for x in paths}:
            raise ValueError("Output must be distinct")
        result=recovery(*(read_document(x) for x in paths))
        with open_private_output(a.output) as f:
            json.dump(result,f,indent=2,sort_keys=True,allow_nan=False)
            f.write("\n")
    except (ValueError,OSError,TypeError,KeyError,RecursionError) as exc:
        print("Recovery error: "+type(exc).__name__,file=sys.stderr)
        return 2
    print(json.dumps({"status":result["status"],"evaluated_count":result["evaluated_count"]}))
    return 0
if __name__=="__main__":
    raise SystemExit(main())
