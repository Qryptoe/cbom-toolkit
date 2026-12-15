"""Synthetic warning-to-recovery exercise using revised remaining estimates."""
import json
import tempfile
from pathlib import Path
from tools.check_pcde_early_warning import fixture as warning_fixture
from tools.check_pcde_intervention import estimate
from qryptoe_pcde.early_warning import assess
from qryptoe_pcde.readiness import digest
from qryptoe_pcde.current_recovery import recover_current

def fixture(root):
    args=warning_fixture(root)
    warning=assess(*args)
    proposal={"format":"qryptoe-pcde-current-recovery-proposal/0.1",
              "approval_sha256":digest(args[2]),"snapshot_sha256":digest(args[3]),
              "warning_sha256":digest(warning),"proposed_by":"Synthetic planner",
              "basis":"Illustrative remaining-work acceleration assumptions only",
              "options":{"format":"qryptoe-interventions/0.1","interventions":[
                  {"id":"earlier_gate","title":"Earlier gate release","gate_release_offsets":{"pilot":{"approval":estimate(5,8,10)}}},
                  {"id":"faster_pilot","title":"Shorter remaining pilot","durations":{"pilot":estimate(3,6,9)}},
                  {"id":"combined","title":"Combined earlier gate and faster pilot","durations":{"pilot":estimate(3,6,9)},"gate_release_offsets":{"pilot":{"approval":estimate(5,8,10)}}},
                  {"id":"higher_acceleration","title":"Alternative higher acceleration","durations":{"pilot":estimate(3,5,8)},"gate_release_offsets":{"pilot":{"approval":estimate(3,5,8)}}}
              ]}}
    return (*args,proposal)

def main():
    with tempfile.TemporaryDirectory() as tmp:
        args=fixture(Path(tmp))
        before=[digest(x) for x in args]
        report=recover_current(*args)
        expected={"earlier_gate":(26,-6),"faster_pilot":(39,-19),"combined":(19,1),"higher_acceleration":(16,4)}
        observed={o["id"]:(o["scenarios"]["pessimistic"]["remaining_days"],o["worst_slack_days"]) for o in report["options"]}
        passed=(observed==expected and report["qualified_option_ids"]==["higher_acceleration"]
                and report["warning_severity"]=="critical" and before==[digest(x) for x in args])
        print(json.dumps({"passed":passed,"warning_severity":report["warning_severity"],
                          "qualified_option_ids":report["qualified_option_ids"],"options":report["options"],
                          "inputs_unchanged":before==[digest(x) for x in args],
                          "limitations":"Synthetic precedence/gate-only recovery; resource feasibility not rescreened."},indent=2))
        return 0 if passed else 1
if __name__=="__main__":
    raise SystemExit(main())
