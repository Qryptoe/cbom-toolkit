"""Repeat the exact Phase 16B fixture set and compare unchanged inputs."""
import contextlib
import io
import json
from collections import Counter
from tools import qualify_pcde_schedule as original
from qryptoe_pcde.qm50_schedule import optimize_schedule


def benchmark():
    rows=[]
    def check(label,seq,assum,capacity,rules,horizon):
        old=original.check_case(label,seq,assum,capacity,rules,horizon)
        for baseline in old:
            s=baseline["scenario"]
            result=optimize_schedule(seq,assum,s,capacity,rules,horizon)
            end=result["completion_days"]
            oracle=baseline["oracle_days"]
            if end is not None:
                starts={r["id"]:r["start_offset_days"] for r in result["tasks"]}
                original.require(original.feasible(starts,seq,assum,s,capacity,rules,horizon),label+" invalid optimized schedule")
                _,d,_=original.quantities(seq,assum,s)
                original.require(end==max((starts[i]+d[i] for i in starts),default=0),label+" makespan mismatch")
            original.require(result["baseline_completion_days"]==baseline["heuristic_days"],"baseline changed")
            original.require(end==oracle and (result["optimality_proven"] if oracle is not None else
                             result["infeasibility_proven_within_horizon"]),label+" small oracle mismatch")
            rows.append({**baseline,"optimized_days":end,"days_saved":result["days_saved"],
                         "reduction_percent":result["reduction_percent"],"status":result["status"],
                         "search_attempts":result["attempts"]})
        return old
    with contextlib.redirect_stdout(io.StringIO()):
        original.main(case_checker=check)
    comparable=[r for r in rows if r["heuristic_days"] is not None and r["optimized_days"] is not None]
    total_base=sum(r["heuristic_days"] for r in comparable)
    total_opt=sum(r["optimized_days"] for r in comparable)
    return {"format":"qm50-scheduling-baseline/0.1","seed":20261215,
            "scenario_checks":len(rows),"oracle_agreements":len(rows),
            "both_feasible_count":len(comparable),
            "improved_count":sum(r["days_saved"]>0 for r in comparable),
            "recovered_feasible_count":sum(r["heuristic_days"] is None and r["optimized_days"] is not None for r in rows),
            "reference_infeasible_count":sum(r["oracle_days"] is None for r in rows),
            "paired_sum_baseline_days":total_base,"paired_sum_optimized_days":total_opt,
            "paired_sum_reduction_percent":100*(total_base-total_opt)/total_base,
            "cases_at_least_50_percent":sum(r["reduction_percent"] is not None and r["reduction_percent"]>=50 for r in comparable),
            "statuses":dict(sorted(Counter(r["status"] for r in rows).items())),
            "results":rows,"limitations":"Synthetic small schedule scenarios, not whole-enterprise migration, labor savings, customer data or independent review."}


def main():
    print(json.dumps(benchmark(),indent=2))
    return 0


if __name__=="__main__":
    raise SystemExit(main())
