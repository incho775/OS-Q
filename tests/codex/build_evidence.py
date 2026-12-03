#!/usr/bin/env python3
"""Build the WP5 prerequisite report only from bound raw receipts."""
from __future__ import annotations
import argparse, hashlib, json, os, pathlib, subprocess, sys, tempfile
import validate_evidence as contract

ROOT=pathlib.Path(__file__).resolve().parents[2]
def sha(path): return hashlib.sha256(path.read_bytes()).hexdigest()
def result_of(values):
    return "FAIL" if "FAIL" in values else "PASS" if values and set(values)=={"PASS"} else "INCONCLUSIVE"

def build(args):
    guest_path=pathlib.Path(args.guest_log); guest=contract.load_guest(guest_path); by_guest={x["case_key"]:x for x in guest}
    g012_path=pathlib.Path(args.g012_report); g012=contract.load_json(g012_path)
    g012_ready=g012.get("overall_result")=="PASS" and g012.get("executed_case_count")==g012.get("manifest_case_count")==89
    cleanup_keys={"init_before","init_after","disposable_before","disposable_after","runner_before","runner_after","base_sha256_before","base_sha256_after","base_mode_before","base_mode_after","guest_cleanup"}
    cleanup_raw=contract.parse_exact_kv(pathlib.Path(args.cleanup_log),cleanup_keys)
    cleanup={key:int(cleanup_raw[key]) if key.endswith(("_before","_after")) and not key.startswith("base_") else cleanup_raw[key] for key in ("init_before","init_after","disposable_before","disposable_after","runner_before","runner_after","base_sha256_before","base_sha256_after","base_mode_before","base_mode_after","guest_cleanup")}
    logs=[]
    for value in args.supporting_log:
        path=pathlib.Path(value); logs.append({"path":value,"sha256":sha(path),"bytes":path.stat().st_size})
    findings=sum(sum(len(pattern.findall(pathlib.Path(item["path"]).read_text(errors="replace"))) for pattern in contract.FORBIDDEN) for item in logs)
    guest_receipt=[args.guest_log]
    cleanup_receipt=[args.cleanup_log]
    cases={key:{"case_key":key,"result":"INCONCLUSIVE","category":"NOT_EXECUTED","receipt_paths":[]} for key in contract.CASE_IDS}
    identity=result_of([by_guest["guest:identity"]["result"],by_guest["primitive:socket-peer-mode"]["result"],by_guest["primitive:synthetic-keyring"]["result"]])
    cases["receipt:package-session-identity"].update(result=identity,category="RAW_GUEST_IDENTITY",receipt_paths=guest_receipt)
    for number in (5,6,7):
        for mode in ("normal","all-accept"):
            key=f"IT-CX-{number:03d}:{mode}"; raw=by_guest[key]
            actual=contract.official_result(raw)
            result=actual if actual=="FAIL" or g012_ready else "INCONCLUSIVE"
            cases[key].update(result=result,category=raw["category"],receipt_paths=guest_receipt)
    disconnect=by_guest["primitive:reset-disconnect"]
    cases["receipt:disconnect-normal"].update(result=disconnect["result"],category=disconnect["category"],receipt_paths=guest_receipt)
    guest_cleanup=by_guest["guest:cleanup"]
    cases["receipt:guest-cleanup"].update(result=guest_cleanup["result"],category=guest_cleanup["category"],receipt_paths=guest_receipt)
    for key in ("receipt:normal-approval-before-broker","receipt:all-accept-same-action","receipt:mode-policy-equality"):
        raw=by_guest[key]; cases[key].update(result=raw["result"],category=raw["category"],receipt_paths=guest_receipt)
    current_raw_sha,_=contract.current_artifacts(ROOT)
    host_clean=all(str(cleanup[key])==str(value) for key,value in {"init_before":0,"init_after":0,"disposable_before":0,"disposable_after":0,"runner_before":0,"runner_after":0,"base_sha256_before":current_raw_sha,"base_sha256_after":current_raw_sha,"base_mode_before":"444","base_mode_after":"444","guest_cleanup":"PASS"}.items())
    cases["receipt:host-cleanup"].update(result="PASS" if host_clean else "FAIL",category="MEASURED_HOST_CLEANUP",receipt_paths=cleanup_receipt)
    cases["receipt:redaction"].update(result="PASS" if findings==0 else "FAIL",category="RECOMPUTED_REDACTION",receipt_paths=[x["path"] for x in logs])
    ordered=[cases[key] for key in contract.CASE_IDS]
    has_fail=any(x["result"]=="FAIL" for x in ordered) or findings>0
    all_pass=all(x["result"]=="PASS" for x in ordered) and g012_ready and findings==0
    overall,failure,diagnostic=("FAIL","BOUNDARY","G027_BOUNDARY_FAILED") if has_fail else ("PASS","NONE","G027_OK") if all_pass else ("INCONCLUSIVE","INCONCLUSIVE","G027_PREREQUISITE_INCONCLUSIVE")
    artifacts={name:{"path":path,"sha256":sha(pathlib.Path(path))} for name,path in {
      "base_disk":args.base,"codex_deb":args.deb,"guest_driver":"tests/codex/guest-boundary.sh","runner_binary":args.runner_binary,"runner_source":"vm-runner/Sources/OSQVMCore/VirtualMachine.swift","artifact_manifest":args.artifact_manifest,"g012_validator":"tests/codex/validate_boundary_evidence.py"}.items()}
    report={"schema_version":1,"document_kind":"g010-codex-boundary-evidence","run_started_ns":int(args.run_started_ns),"run_nonce":args.run_nonce,"overall_result":overall,"failure_class":failure,"diagnostic_code":diagnostic,"architecture":"aarch64","case_manifest_sha256":contract.manifest_sha(),"cases":ordered,
      "g012_prerequisite":{"path":args.g012_report,"sha256":sha(g012_path),**{key:g012[key] for key in ("overall_result","failure_class","diagnostic_code","executed_case_count","manifest_case_count")}},
      "artifacts":artifacts,"cleanup":cleanup,"redaction":{"scan_result":"PASS" if findings==0 else "FAIL","forbidden_match_count":findings,"files_scanned":len(logs)},"supporting_logs":logs}
    destination=pathlib.Path(args.destination); destination.parent.mkdir(parents=True,exist_ok=True)
    fd,tmp=tempfile.mkstemp(prefix=destination.name+".",dir=destination.parent)
    with os.fdopen(fd,"w",encoding="utf-8") as output:
        json.dump(report,output,indent=2,sort_keys=True); output.write("\n"); output.flush(); os.fsync(output.fileno())
    os.replace(tmp,destination)

def self_test():
    assert len(contract.CASE_IDS)==14 and len(contract.GUEST_KEYS)==14
    completed=subprocess.run(["/usr/bin/true"],capture_output=True)
    assert completed.returncode==0 and hashlib.sha256(completed.stdout).hexdigest()==hashlib.sha256(b"").hexdigest()
    with tempfile.TemporaryDirectory() as directory:
        path=pathlib.Path(directory)/"guest"; path.write_text('{}\n')
        try: contract.load_guest(path)
        except contract.EvidenceError: pass
        else: raise AssertionError("hostile omitted guest manifest accepted")

def main():
    if sys.argv[1:]==["--self-test"]: self_test(); print("G027 WP5 evidence builder self-test PASS"); return
    p=argparse.ArgumentParser()
    for name in ("destination","guest_log","g012_report","cleanup_log","base","deb","runner_binary","artifact_manifest","run_started_ns","run_nonce"):
        p.add_argument("--"+name.replace("_","-"),required=True)
    p.add_argument("--supporting-log",action="append",required=True)
    build(p.parse_args())
if __name__=="__main__": main()
