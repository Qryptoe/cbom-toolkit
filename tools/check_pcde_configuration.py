"""Hand-labeled realistic-shaped synthetic configurations, not production telemetry."""
import json
import tempfile
from pathlib import Path
from qryptoe_pcde.configuration import scan_configuration

CASES=[
 ("modern-nginx","nginx.conf","events {}\nhttp {\n server {\n  listen 443 ssl;\n  ssl_protocols TLSv1.2 TLSv1.3;\n }\n}",[(5,"ssl_protocols",["TLSv1.2","TLSv1.3"],"declared_list")],[]),
 ("legacy-nginx","nginx.conf","# ssl_protocols TLSv1.3;\nhttp {\n ssl_protocols TLSv1 TLSv1.1;\n include conf.d/*.conf;\n}",[(3,"ssl_protocols",["TLSv1","TLSv1.1"],"declared_list")],["nginx_include_not_resolved"]),
 ("default-nginx","nginx.conf","events {}\nhttp { server { listen 443 ssl; } }",[],[]),
 ("quoted-nginx","nginx.conf",'http { set $var "ssl_protocols TLSv1;"; }',[],["unsupported_nginx_lexical_syntax"]),
 ("modern-ssh","sshd_config","Port 22\nKexAlgorithms mlkem768x25519-sha256,curve25519-sha256\nHostKeyAlgorithms ssh-ed25519,rsa-sha2-512",[(2,"KexAlgorithms",["mlkem768x25519-sha256","curve25519-sha256"],"replace_list"),(3,"HostKeyAlgorithms",["ssh-ed25519","rsa-sha2-512"],"replace_list")],[]),
 ("modifier-ssh","sshd_config","Include sshd_config.d/*.conf\nHostKeyAlgorithms -ssh-rsa\n# KexAlgorithms curve25519-sha256",[(2,"HostKeyAlgorithms",["ssh-rsa"],"remove_from_defaults")],["sshd_include_not_resolved"]),
 ("context-ssh","sshd_config","Match User synthetic\nHostKeyAlgorithms ssh-ed25519",[(2,"HostKeyAlgorithms",["ssh-ed25519"],"replace_list")],["sshd_match_not_evaluated"]),
 ("unsupported-ssh","sshd_config","KexAlgorithms -diffie-hellman-*",[],["unsupported_ssh_algorithm_list"]),
 ("default-ssh","sshd_config","Port 22\n# HostKeyAlgorithms ssh-rsa",[],[]),
]

def main():
    with tempfile.TemporaryDirectory() as tmp:
        root=Path(tmp)
        truth={}
        for name,filename,content,rows,gaps in CASES:
            d=root/name
            d.mkdir()
            (d/filename).write_text(content,encoding="utf-8")
            truth[f"{name}/{filename}"]=(rows,gaps)
        report=scan_configuration(root)
        cases=[]
        for path,(expected,expected_gaps) in truth.items():
            actual=[(o["line"],o["directive"],o["recognized_values"],o["operation"]) for o in report["observations"] if o["path"]==path]
            gaps=[g["reason"] for g in report["coverage_gaps"] if g["path"]==path]
            cases.append({"case":path,"expected":len(expected),"observed":len(actual),
                          "gaps":gaps,"passed":actual==expected and gaps==expected_gaps})
        result={"cases":cases,"passed":all(c["passed"] for c in cases),
                "expected_observations":sum(c["expected"] for c in cases),
                "observed":len(report["observations"]),"read_attempts":report["read_attempts"],
                "limitations":"Hand-authored synthetic cases for narrow static declaration grammar; no real-world coverage or effective configuration assurance."}
        print(json.dumps(result,indent=2))
        return 0 if result["passed"] else 1
if __name__=="__main__":
    raise SystemExit(main())
