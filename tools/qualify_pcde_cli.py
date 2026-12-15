"""Qualify serialized CLI handoffs using only synthetic, authorized local input."""
import argparse
from copy import deepcopy
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
import stat
from pathlib import Path
import subprocess
import sys
import tempfile
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa

def digest(value):
    raw=json.dumps(value,sort_keys=True,ensure_ascii=True,separators=(",",":"),allow_nan=False)
    return hashlib.sha256(raw.encode("ascii")).hexdigest()

def est(a,b,c):
    return {"optimistic":a,"baseline":b,"pessimistic":c,"basis":"Synthetic qualification assumption"}

def require(condition,label):
    if not condition:
        raise AssertionError(label)

def run(cli,root,out):
    records=[]
    paths={}
    private_outputs=[]
    def check_private(path):
        if os.name == 'posix':
            require(stat.S_IMODE(path.stat().st_mode) == 0o600, path.name + ' not owner-only')
            private_outputs.append(path.name)
    def save(name,value):
        p=out/(name+".json")
        with p.open("x",encoding="utf-8") as f:
            json.dump(value,f,sort_keys=True,allow_nan=False)
        paths[name]=p
        return p
    def read(p):
        return json.loads(p.read_text(encoding="utf-8"))
    def hashes_of_inputs():
        return {name:hashlib.sha256(p.read_bytes()).hexdigest() for name,p in paths.items()}
    def execute(label,cmd,expected=0):
        before=hashes_of_inputs()
        r=subprocess.run([str(x) for x in cmd],capture_output=True,text=True,timeout=60)
        require(r.returncode==expected,label+" unexpected exit "+str(r.returncode))
        require(before==hashes_of_inputs(),label+" mutated an existing artifact")
        records.append({"check":label,"exit":r.returncode,"passed":True})
    def stage(module,names,name,extra=(),expected=0):
        p=out/(name+".json")
        execute(name,[sys.executable,"-m","qryptoe_pcde."+module,*[paths[n] for n in names],
                       *extra,"--output",p],expected)
        if expected:
            require(not p.exists(),name+" created output on rejection")
            return None
        check_private(p)
        paths[name]=p
        return read(p)

    # Four discovery channels: public objects, textual references, manifests, config.
    (root/"service.py").write_text("RSA TLS X.509\nML-KEM-768\nRSA\n",encoding="utf-8")
    (root/"nginx.conf").write_text("ssl_protocols TLSv1.2 TLSv1.3;",encoding="utf-8")
    (root/"pyproject.toml").write_text('[project]\ndependencies=["cryptography==51.0.1"]\n',encoding="utf-8")
    (root/"package.json").write_text('{"dependencies":{"jose":"6.1.0"}}',encoding="utf-8")
    key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
    when=datetime(2026,1,1,tzinfo=timezone.utc)
    name=x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME,"SYNTHETIC QUALIFICATION ONLY")])
    cert=(x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
          .serial_number(1).not_valid_before(when).not_valid_after(when+timedelta(days=30)).sign(key,hashes.SHA256()))
    (root/"cert.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (root/"key.pub").write_bytes(key.public_key().public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo))
    source_before={p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in root.iterdir()}
    b=out/"bom.json"; e=out/"evidence.json"
    command=[sys.executable,"-m","qryptoe_pcde.export",root,"--workers","1","--include-configuration",
             "--output",b,"--evidence-output",e]
    execute("export",command)
    check_private(b); check_private(e)
    paths.update(bom=b,evidence=e)
    bom=read(b); evidence=read(e)
    require(evidence["cbom_canonical_json_sha256"]==digest(bom),"CBOM digest")
    require(set(evidence["channel_observation_counts"])=={"token","public_object","library","configuration"} and
            all(x>0 for x in evidence["channel_observation_counts"].values()),"all discovery channels")
    require(evidence["dependency_edge_count"]==0 and "SYNTHETIC QUALIFICATION ONLY" not in json.dumps([bom,evidence]),"no inferred edges or certificate subject disclosure")
    execute("official_cyclonedx_validation",[cli,"validate","--input-file",b,"--input-format","json","--input-version","v1_7","--fail-on-errors"])
    execute("export_overwrite_rejected",command,2)
    review=stage("readiness",["bom","evidence"],"review")
    require(review["approved_tasks"]==[] and review["forecast"] is None,"review not approval")
    ref=next(c["bom-ref"] for c in bom["components"] if c["name"]=="RSA (source reference)")
    rid=next(r["id"] for r in review["reviews"] if ref in r["crypto_asset_refs"])
    approval={"format":"qryptoe-pcde-plan-approval/0.1","review_sha256":digest(review),
              "approved_by":"Synthetic planner","approved_on":"2026-12-15","approval_basis":"Qualification only",
              "review_decisions":[{"review_id":rid,"disposition":"linked_to_plan","task_ids":["review","test","pilot"],"basis":"Explicit synthetic scope"}],
              "plan":{"format":"qryptoe-migration-plan/0.1","tasks":[
                  {"id":"review","title":"Confirm role","asset_refs":[ref]},
                  {"id":"test","title":"Compatibility test","asset_refs":[ref],"prerequisites":["review"]},
                  {"id":"pilot","title":"Pilot","asset_refs":[ref],"prerequisites":["test"],"external_blockers":["approval"]}]},
              "assumptions":{"format":"qryptoe-duration-assumptions/0.1","as_of":"2026-12-15","deadline":"2027-01-14",
                             "deadline_source":"Synthetic only",
                             "durations":{"review":est(2,4,7),"test":est(4,8,12),"pilot":est(5,10,16)},
                             "gate_release_offsets":{"pilot":{"approval":est(10,20,35)}}}}
    save("approval",approval)
    base=["bom","evidence","approval"]
    handoff=stage("handoff",base,"handoff")
    require([handoff["forecast"]["scenarios"][s]["completion_days"] for s in ("optimistic","baseline","pessimistic")]==[15,30,51],"baseline arithmetic")
    stale=deepcopy(approval);stale["review_sha256"]="0"*64
    save("stale_approval",stale)
    stage("handoff",["bom","evidence","stale_approval"],"reject_stale_approval",expected=2)
    proposal={"format":"qryptoe-pcde-intervention-proposal/0.1","approval_sha256":digest(approval),
              "proposed_by":"Synthetic planner","proposal_basis":"Qualification only",
              "options":{"format":"qryptoe-interventions/0.1","interventions":[
                  {"id":"approval_expedited","title":"Earlier gate","gate_release_offsets":{"pilot":{"approval":est(8,12,18)}}},
                  {"id":"pilot_faster","title":"Faster pilot","durations":{"pilot":est(3,7,12)}},
                  {"id":"test_faster","title":"Faster test","durations":{"test":est(2,4,6)}}]}}
    save("proposal",proposal)
    analysis=stage("intervention",base+["proposal"],"intervention")
    require(analysis["scope_status"]=="open_review_work","unresolved scope preserved")
    search={"format":"qryptoe-pcde-recovery-search/0.1","proposal_sha256":digest(proposal),
            "requested_by":"Synthetic planner","compatibility_basis":"Explicit synthetic compatibility",
            "eligible_option_ids":["approval_expedited","pilot_faster","test_faster"],
            "compatible_pairs":[["approval_expedited","pilot_faster"],["approval_expedited","test_faster"],["pilot_faster","test_faster"]],
            "max_combination_size":3}
    save("search",search)
    recovery=stage("recovery",base+["proposal","search"],"recovery")
    require(recovery["evaluated_count"]==7 and recovery["minimum_option_count_in_successful_portfolios"]==3,"portfolio recovery")
    resources={"format":"qryptoe-pcde-resource-model/0.1","search_sha256":digest(search),
               "requested_by":"Synthetic planner","basis":"Qualification only","horizon_days":90,
               "resources":{"engineer":{"capacity":1,"blackouts":[]},"change_team":{"capacity":1,"blackouts":[]}},
               "tasks":{"review":{"demand":{"engineer":1},"execution_windows":None},
                        "test":{"demand":{"engineer":1},"execution_windows":None},
                        "pilot":{"demand":{"engineer":1,"change_team":1},"execution_windows":None}},
               "budget":{"currency":"USD","limit_minor":130000,"baseline_remaining_minor":100000,
                         "incremental_option_minor":{"approval_expedited":10000,"pilot_faster":15000,"test_faster":5000}}}
    save("resource_model",resources)
    resource_report=stage("resources",base+["proposal","search","resource_model"],"resources")
    require(resource_report["within_modeled_constraints_count"]==1,"resource screening")
    selection_policy={"format":"qryptoe-pcde-selection-policy/0.1","resource_model_sha256":digest(resources),
                      "requested_by":"Synthetic planner","basis":"Qualification only","minimum_slack_days":0}
    save("selection_policy",selection_policy)
    selected=stage("selection",base+["proposal","search","resource_model","selection_policy"],"selection")
    require(selected["selected"]["cost_minor"]==130000 and selected["selected"]["worst_modeled_slack_days"]==0,"initial selection")
    snapshot={"format":"qryptoe-pcde-progress-snapshot/0.1","approval_sha256":digest(approval),
              "as_of":"2026-12-25","reported_by":"Synthetic planner","basis":"Qualification only","deadline_override":None,
              "tasks":{"review":{"status":"complete","started_on":"2026-12-15","completed_on":"2026-12-20","remaining_duration":None,"basis":"Synthetic"},
                       "test":{"status":"in_progress","started_on":"2026-12-20","completed_on":None,"remaining_duration":est(2,4,8),"basis":"Synthetic"},
                       "pilot":{"status":"not_started","started_on":None,"completed_on":None,"remaining_duration":est(5,10,16),"basis":"Synthetic"}},
              "gates":{"pilot":{"approval":{"status":"pending","released_on":None,"remaining_release_offset":est(8,15,30),"basis":"Synthetic"}}}}
    save("snapshot",snapshot)
    updated=stage("reforecast",base+["snapshot"],"reforecast")
    require(updated["comparisons"]["baseline"]["current_deadline_slack_days"]==-5,"late reforecast")
    policy={"format":"qryptoe-pcde-warning-policy/0.1","approval_sha256":digest(approval),
            "requested_by":"Synthetic planner","basis":"Qualification only","minimum_slack_days":3,
            "baseline_variance_trigger_days":3,"trend_delay_trigger_days":1}
    save("warning_policy",policy)
    prior=deepcopy(snapshot);prior["as_of"]="2026-12-24"
    save("prior",prior)
    previous=["--previous",paths["prior"]]
    current=base+["snapshot","warning_policy"]
    warning=stage("early_warning",current,"warning",previous)
    require(warning["highest_alert_severity"]=="critical" and warning["trend"]["completion_movement_days"]["baseline"]==1,"warning trend")
    current_proposal={"format":"qryptoe-pcde-current-recovery-proposal/0.1","approval_sha256":digest(approval),
                      "snapshot_sha256":digest(snapshot),"warning_sha256":digest(warning),
                      "proposed_by":"Synthetic planner","basis":"Qualification only",
                      "options":{"format":"qryptoe-interventions/0.1","interventions":[
                          {"id":"higher","title":"Higher acceleration","durations":{"pilot":est(3,5,8)},"gate_release_offsets":{"pilot":{"approval":est(3,5,8)}}},
                          {"id":"alternative","title":"Alternative","durations":{"pilot":est(3,5,8)},"gate_release_offsets":{"pilot":{"approval":est(5,7,9)}}}]}}
    save("current_proposal",current_proposal)
    current+=["current_proposal"]
    response=stage("current_recovery",current,"current_recovery",previous)
    require(set(response["qualified_option_ids"])=={"higher","alternative"},"snapshot recovery options")
    model={"format":"qryptoe-pcde-current-resource-model/0.1","recovery_sha256":digest(response),
           "as_of":snapshot["as_of"],"requested_by":"Synthetic planner","basis":"Qualification only",
           "horizon_days":90,"resources":deepcopy(resources["resources"]),
           "tasks":{k:v for k,v in resources["tasks"].items() if k!="review"},
           "budget":{"currency":"USD","limit_minor":135000,"baseline_remaining_minor":100000,
                     "incremental_option_minor":{"higher":30000,"alternative":22000}}}
    save("current_model",model)
    final=stage("current_selection",current+["current_model"],"current_selection",previous)
    require(final["selected"]["option_id"]=="alternative" and final["selected"]["cost_minor"]==122000
            and final["selected"]["worst_slack_days"]==3 and final["scope_status"]=="open_review_work"
            and final["selected"]["authorization"]=="hypothetical_not_approved","final selection")
    again=stage("current_selection",current+["current_model"],"repeat_selection",previous)
    require(again==final and paths["repeat_selection"].read_bytes()==paths["current_selection"].read_bytes(),"byte reproducible selection")
    stale_model=deepcopy(model);stale_model["as_of"]="2026-12-15"
    save("stale_model",stale_model)
    stage("current_selection",current+["stale_model"],"reject_stale_calendar",previous,2)
    invalid=out/"invalid.json";invalid.write_text('{"format":"x","format":"y"}',encoding="utf-8")
    paths["invalid"]=invalid
    stage("readiness",["bom","invalid"],"reject_duplicate_json",expected=2)
    execute("selection_overwrite_rejected",[sys.executable,"-m","qryptoe_pcde.current_selection",
            *[paths[n] for n in current+["current_model"]],*previous,"--output",paths["current_selection"]],2)
    require(source_before=={p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in root.iterdir()},"source unchanged")
    return {"passed":True,"checks":records,"check_count":len(records),"source_unchanged":True,
            "observations":evidence["channel_observation_counts"],"review_count":review["review_count"],
            "initial_selection_cost_minor":selected["selected"]["cost_minor"],"current_selection_cost_minor":final["selected"]["cost_minor"],
            "current_selection_worst_slack_days":final["selected"]["worst_slack_days"],
            "private_output_checks":private_outputs,
            "repeat_selection_byte_identical":True,"scope_status":final["scope_status"],
            "limitations":"Synthetic local CLI qualification only. Independent review, broader coverage and real-world pilot outstanding."}

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--cli",required=True,type=Path)
    a=p.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        root=Path(tmp)/"input";out=Path(tmp)/"private-output"
        root.mkdir();out.mkdir()
        old_umask=os.umask(0o022)
        try:
            print(json.dumps(run(a.cli.resolve(),root,out),indent=2))
        finally:
            os.umask(old_umask)
    return 0
if __name__=="__main__":
    raise SystemExit(main())
