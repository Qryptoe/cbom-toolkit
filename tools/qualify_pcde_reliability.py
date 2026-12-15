"""Qualification-only adversarial-boundary checks using isolated synthetic files.

This is a Linux/local test, not a security audit. Known unsafe behaviors are
reported explicitly; an expected finding is not a passed security control.
"""
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile

SENTINEL="SYNTHETIC_UNRELATED_PAYLOAD_7241"
MAX_BYTES=16*1024*1024

def require(condition,label):
    if not condition:
        raise AssertionError(label)

def load(path):
    return json.loads(path.read_text(encoding="utf-8"))

def main():
    checks=[]
    findings=[]
    with tempfile.TemporaryDirectory() as tmp:
        home=Path(tmp)
        root=home/"source"
        out=home/"out"
        root.mkdir()
        out.mkdir()
        (root/"service.py").write_text("RSA TLS\n"+SENTINEL,encoding="utf-8")
        (root/"bad.py").write_bytes(b"\xff\xfe")
        (root/"large.txt").write_bytes(b"x"*(1024*1024+1))
        (root/"unsupported.dat").write_text("ML-DSA",encoding="utf-8")
        (root/"fake.pem").write_text("-----BEGIN PRIVATE KEY-----\n"+SENTINEL+"\n-----END PRIVATE KEY-----",encoding="utf-8")
        (root/".git").mkdir()
        (root/".git"/"hidden.py").write_text("ML-KEM",encoding="utf-8")
        (home/"outside.py").write_text("Ed448 ML-DSA",encoding="utf-8")
        (root/"alias.py").symlink_to(home/"outside.py")
        (root/"aliasdir").symlink_to(out,target_is_directory=True)
        os.mkfifo(root/"pipe.py")
        regular={p:hashlib.sha256(p.read_bytes()).hexdigest()
                 for p in root.rglob("*") if not p.is_symlink() and p.is_file()}
        def record(label,condition):
            require(condition,label)
            checks.append(label)
        def call(module,args,expected=0,timeout=45):
            r=subprocess.run([sys.executable,"-m","qryptoe_pcde."+module,*map(str,args)],
                             capture_output=True,text=True,timeout=timeout)
            require(r.returncode==expected,module+" unexpected exit "+str(r.returncode))
            require(SENTINEL not in r.stdout+r.stderr,module+" diagnostic disclosed payload")
            return r
        def export(label,workers=1,extra=(),source=root):
            b=out/(label+".bom.json")
            e=out/(label+".evidence.json")
            call("export",[source,"--workers",workers,"--output",b,"--evidence-output",e,*extra])
            return b,e
        b,e=export("serial")
        bom,evidence=load(b),load(e)
        text=json.dumps([bom,evidence])
        record("unrelated_content_not_exported",SENTINEL not in text)
        record("only_expected_token_observations",evidence["channel_observation_counts"]["token"]==2)
        gaps={(g["path"],g["reason"]) for rows in evidence["coverage_gaps"].values() for g in rows}
        for pair in [("bad.py","invalid_utf8"),("large.txt","file_size_limit"),
                     ("alias.py","non_regular_or_symlink"),("pipe.py","non_regular_or_symlink"),
                     ("aliasdir","directory_excluded"),(".git","directory_excluded"),
                     ("fake.pem","private_key_marker_file_excluded")]:
            record("gap_"+pair[0],pair in gaps)
        record("private_marker_not_parsed",evidence["channel_observation_counts"]["public_object"]==0)
        bp,ep=export("parallel",2)
        def semantic(doc):
            return {k:v for k,v in doc.items() if k!="discovery_metrics"}
        record("parallel_semantics_equal",load(bp)==bom and semantic(load(ep))==semantic(evidence))
        cache=out/"cache.json"
        cache.write_text("not JSON",encoding="utf-8")
        bc,ec=export("cache_rebuild",extra=["--cache",cache])
        record("malformed_cache_rebuilt",load(ec)["discovery_metrics"]["cache"]["load_status"]=="unusable"
               and load(bc)==bom and semantic(load(ec))==semantic(evidence))
        bc2,ec2=export("cache_warm",extra=["--cache",cache])
        record("warm_cache_semantics_equal",load(bc2)==bom and semantic(load(ec2))==semantic(evidence)
               and load(ec2)["discovery_metrics"]["cache"]["hits"]>0)
        record("cache_does_not_store_unrelated_payload",SENTINEL not in cache.read_text(encoding="utf-8"))
        def reject_export(label,source=root,output=None,sidecar=None,extra=()):
            target=output or out/(label+".bom.json")
            other=sidecar or out/(label+".evidence.json")
            call("export",[source,"--output",target,"--evidence-output",other,*extra],2)
            record(label,not other.exists() and (output is not None or not target.exists()))
        reject_export("inside_source_rejected",output=root/"new.json")
        record("source_output_absent",not (root/"new.json").exists())
        reject_export("existing_output_rejected",output=b)
        alias=out/"output_link.json"
        alias.symlink_to(home/"outside.py")
        reject_export("output_symlink_rejected",output=alias)
        record("output_symlink_target_unchanged",(home/"outside.py").read_text()=="Ed448 ML-DSA")
        rootlink=home/"rootlink"
        rootlink.symlink_to(root,target_is_directory=True)
        reject_export("symlink_root_rejected",source=rootlink)
        reject_export("cache_inside_source_rejected",extra=["--cache",root/"cache.json"])
        reject_export("worker_limit_rejected",extra=["--workers",9])
        record("source_regular_files_unchanged",regular=={p:hashlib.sha256(p.read_bytes()).hexdigest()
                 for p in root.rglob("*") if not p.is_symlink() and p.is_file()})
        # Malformed and over-limit downstream JSON must be rejected without
        # producing output or exposing raw diagnostic content.
        invalid_cases={
            "invalid_utf8":b"\xff",
            "duplicate_member":b'{"x":1,"x":2}',
            "nonfinite_constant":b'{"x":NaN}',
            "nonfinite_exponent":b'{"x":1e9999}',
            "excess_depth":b"["*65+b"0"+b"]"*65,
            "excess_values":b"["+b"0,"*500000+b"0]",
            "oversize_json":b" "*(MAX_BYTES+1),
            "wrong_shape":b"[]",
        }
        for label,raw in invalid_cases.items():
            bad=out/(label+".json")
            bad.write_bytes(raw)
            dest=out/(label+".review.json")
            call("readiness",[b,bad,"--output",dest],2)
            record("reject_"+label,not dest.exists())
            bad.unlink()
        changed=load(e)
        changed["cbom_canonical_json_sha256"]="0"*64
        bad=out/"mismatch.json"
        bad.write_text(json.dumps(changed),encoding="utf-8")
        dest=out/"mismatch.review.json"
        call("readiness",[b,bad,"--output",dest],2)
        record("reject_mismatched_cbom_binding",not dest.exists())
        # Exact known limitations: direct JSON reading of a FIFO may block,
        # and normal output permission relies on the launching process umask.
        # Neither result counts as a passing security control.
        fifo=out/"artifact.json"
        os.mkfifo(fifo)
        dest=out/"fifo.review.json"
        try:
            r=subprocess.run([sys.executable,"-m","qryptoe_pcde.readiness",str(b),str(fifo),"--output",str(dest)],
                             capture_output=True,text=True,timeout=3)
            fifo_state="rejected" if r.returncode==2 and not dest.exists() else "unexpected_behavior"
        except subprocess.TimeoutExpired:
            fifo_state="blocked_until_external_timeout"
        findings.append({"id":"REL-001","status":fifo_state,
                         "impact":"Downstream JSON inputs do not reliably reject non-regular files before opening.",
                         "disposition":"Require private regular-file inputs and external process timeout; harden before untrusted use."})
        # Establish observed mode under a deliberately explicit test umask.
        env=dict(os.environ)
        r=subprocess.run([sys.executable,"-c","import os,sys;os.umask(0o022);from qryptoe_pcde.readiness import main;sys.exit(main())",
                          str(b),str(e),"--output",str(out/"mode.review.json")],
                         capture_output=True,text=True,timeout=45,env=env)
        require(r.returncode==0,"permission observation setup")
        mode=stat.S_IMODE((out/"mode.review.json").stat().st_mode)
        findings.append({"id":"REL-002","status":"group_or_other_permission_bits_set" if mode&0o077 else "private_mode",
                         "observed_mode":oct(mode),
                         "impact":"Output file confidentiality is not enforced by the CLI itself.",
                         "disposition":"Private directory and restrictive umask mandatory; review secure output defaults."})
    print(json.dumps({"passed":True,"control_checks":len(checks),"checks":checks,
                      "observed_findings":findings,
                      "security_gate":"open",
                      "limitations":"Linux synthetic static-filesystem qualification only; no concurrent mutation, interruption, independent audit or production approval."},indent=2))
    return 0
if __name__=="__main__":
    raise SystemExit(main())
