"""Synthetic policy-signal exercise for reforecasted migration risk."""
import json
import tempfile
from copy import deepcopy
from pathlib import Path
from tools.check_pcde_reforecast import fixture as progress_fixture
from qryptoe_pcde.readiness import digest
from qryptoe_pcde.early_warning import assess

def fixture(root):
    args=progress_fixture(root)
    policy={"format":"qryptoe-pcde-warning-policy/0.1","approval_sha256":digest(args[2]),
            "requested_by":"Synthetic planner","basis":"Illustrative alert thresholds",
            "minimum_slack_days":3,"baseline_variance_trigger_days":3,"trend_delay_trigger_days":1}
    return (*args,policy)

def main():
    with tempfile.TemporaryDirectory() as tmp:
        args=fixture(Path(tmp))
        prior=deepcopy(args[3])
        prior["as_of"]="2026-12-24"
        delayed=assess(*args,previous=prior)
        extension=deepcopy(args[3])
        extension["deadline_override"]={"deadline":"2027-01-24","source":"Synthetic extension","basis":"Explicit"}
        extended=assess(*args[:3],extension,args[4])
        missing=deepcopy(args[3])
        missing["gates"]["pilot"]["approval"]["remaining_release_offset"]=None
        unknown=assess(*args[:3],missing,args[4])
        cases=[]
        for name,report,severity,required in (
            ("deterioration",delayed,"critical",["current_deadline_overrun","baseline_completion_moved_later"]),
            ("deadline_extension",extended,"warning",["original_deadline_overrun_preserved"]),
            ("missing_gate_estimate",unknown,"warning",["completion_indeterminate"]),
        ):
            codes=[a["code"] for a in report["alerts"]]
            cases.append({"case":name,"severity":report["highest_alert_severity"],"alert_codes":codes,
                          "trend":report["trend"],"passed":report["highest_alert_severity"]==severity and all(x in codes for x in required)})
        passed=all(c["passed"] for c in cases) and delayed["trend"]["completion_movement_days"]["baseline"]==1
        print(json.dumps({"passed":passed,"cases":cases,"limitations":"Synthetic snapshots and policy thresholds only; no alert delivery or continuous monitor."},indent=2))
        return 0 if passed else 1
if __name__=="__main__":
    raise SystemExit(main())
