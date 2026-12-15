"""Larger synthetic resource-order and constrained-window qualification."""
import json
from qryptoe_pcde.qm50_schedule_search import optimize_multi
from tools.qualify_pcde_schedule import task,sequence,estimate,assumptions,feasible
from tools import benchmark_qm50_integrated as integrated


def chain_fixture(groups):
    horizon=groups*10
    tasks=[]
    durations={}
    rules={}
    previous=[]
    for n in range(groups):
        a,b,c=(f"{n:03d}_{x}" for x in "abc")
        for i,p,d,res in ((a,previous,3,"staff"),(b,previous,2,"staff"),(c,[b],3,"other")):
            tasks.append(task(i,p))
            durations[i]=estimate(d,d,d)
            rules[i]=({res:1},[(0,horizon)])
        previous=[a,c]
    return sequence(tasks),assumptions(durations),{"staff":[1]*horizon,"other":[1]*horizon},rules,horizon


def window_fixture(groups):
    horizon=groups*5
    tasks=[]
    durations={}
    rules={}
    for n in range(groups):
        for prefix,d,window in (("a",3,(0,horizon)),("b",2,(n*2,n*2+2))):
            i=f"{prefix}{n:03d}"
            tasks.append(task(i))
            durations[i]=estimate(d,d,d)
            rules[i]=({"staff":1},[window])
    return sequence(tasks),assumptions(durations),{"staff":[1]*horizon},rules,horizon


def run_case(label,args,expected):
    seq,a,capacity,rules,horizon=args
    r=optimize_multi(seq,a,"baseline",capacity,rules,horizon)
    end=r["completion_days"]
    if end!=expected or not feasible({x["id"]:x["start_offset_days"] for x in r["tasks"]},seq,a,"baseline",capacity,rules,horizon):
        raise AssertionError("Expected feasible analytic result")
    return {"case":label,"tasks":len(seq["tasks"]),"baseline_days":r["baseline_completion_days"],
            "optimized_days":end,"reduction_percent":r["reduction_percent"],"strategy":r["selected_strategy"],
            "lower_bound_days":r["lower_bound_days"],"optimality_proven":r["optimality_proven"],
            "strategy_results":r["strategy_results"]}


def benchmark():
    rows=[]
    for n in (5,15,30):
        rows.append(run_case("resource_chain_"+str(n),chain_fixture(n),5*n))
    for n in (10,25,50):
        rows.append(run_case("narrow_windows_"+str(n),window_fixture(n),5*n))
    improved=integrated.benchmark(search_fn=optimize_multi)
    frozen=integrated.benchmark()
    if any(a["selected"]["completion_days"]>b["selected"]["completion_days"] for a,b in zip(improved["results"],frozen["results"],strict=True)):
        raise AssertionError("Integrated incumbent regressed")
    return {"format":"qm50-multi-priority-benchmark/0.1","results":rows,
            "integrated_previous_sum_days":frozen["paired_sum_selected_days"],
            "integrated_new_sum_days":improved["paired_sum_selected_days"],
            "integrated_baseline_sum_days":improved["paired_sum_baseline_days"],
            "integrated_reduction_percent":improved["paired_sum_reduction_percent"],
            "integrated_cases_at_least_50_percent":improved["cases_at_least_50_percent"],
            "integrated_results":[{"case":r["case"],"baseline":r["baseline"],"selected":r["selected"]} for r in improved["results"]],
            "limitations":"Synthetic graphs up to 100 tasks; not enterprise scale, independent review, or field duration."}


if __name__=="__main__":
    print(json.dumps(benchmark(),indent=2))
