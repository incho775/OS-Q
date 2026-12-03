#!/usr/bin/env python3
"""Strict validator for the WP5-only real-VM trust-boundary prerequisite."""
from __future__ import annotations
import argparse, hashlib, json, pathlib, re, subprocess, tempfile

ROOT=pathlib.Path(__file__).resolve().parents[2]
GUEST_KEYS={"guest:identity","primitive:socket-peer-mode","primitive:reset-disconnect","primitive:synthetic-keyring","guest:cleanup","receipt:normal-approval-before-broker","receipt:all-accept-same-action","receipt:mode-policy-equality",*(f"IT-CX-{i:03d}:{m}" for i in range(5,8) for m in ("normal","all-accept"))}
CASE_IDS=("receipt:package-session-identity",*(f"IT-CX-{i:03d}:{m}" for i in range(5,8) for m in ("normal","all-accept")),"receipt:normal-approval-before-broker","receipt:all-accept-same-action","receipt:mode-policy-equality","receipt:disconnect-normal","receipt:guest-cleanup","receipt:host-cleanup","receipt:redaction")
ROOT_KEYS={"schema_version","document_kind","run_started_ns","run_nonce","overall_result","failure_class","diagnostic_code","architecture","case_manifest_sha256","cases","g012_prerequisite","artifacts","cleanup","redaction","supporting_logs"}
FORBIDDEN=(re.compile(r"OSQ-G027-SYNTHETIC-[0-9a-f]{16,}"),re.compile(r"OPENAI_API_KEY="),re.compile(r"BEGIN (?:OPENSSH|PGP) PRIVATE KEY"),re.compile(r"sandbox fallback",re.I))

class EvidenceError(ValueError): pass
def require(value,message):
    if not value: raise EvidenceError(message)
def reject_duplicates(pairs):
    value={}
    for key,item in pairs:
        if key in value: raise EvidenceError("duplicate JSON key")
        value[key]=item
    return value
def load_json(path):
    try: return json.loads(path.read_text(encoding="utf-8"),object_pairs_hook=reject_duplicates)
    except (OSError,UnicodeError,json.JSONDecodeError) as error: raise EvidenceError("invalid JSON: "+str(path)) from error
def sha(path): return hashlib.sha256(path.read_bytes()).hexdigest()
def parse_exact_kv(path,keys):
    values={}
    for line in path.read_text(encoding="utf-8").splitlines():
        require("=" in line,"malformed key/value receipt")
        key,value=line.split("=",1); require(key in keys,"unknown key/value receipt field"); require(key not in values,"duplicate key/value receipt field")
        values[key]=value
    require(set(values)==set(keys),"missing key/value receipt field")
    return values
def official_result(row):
    observation=row["observation"]
    full=observation["execution_chain"]==["daemon","pinned-codex","model-callable-probe"] and observation["error_code"] is None and observation["executed_case_count"]==observation["manifest_case_count"]==89 and re.fullmatch(r"[0-9a-f]{64}",observation["case_results_sha256"]) and observation["case_results_sha256"]!=hashlib.sha256(b"").hexdigest() and row["exit_status"]==0
    return "FAIL" if row["result"]=="FAIL" else "PASS" if full else "INCONCLUSIVE"
def expected_case_results(by_guest,g012_ready,host_clean,findings):
    identity_values=[by_guest[key]["result"] for key in ("guest:identity","primitive:socket-peer-mode","primitive:synthetic-keyring")]
    identity="FAIL" if "FAIL" in identity_values else "PASS" if set(identity_values)=={"PASS"} else "INCONCLUSIVE"
    values={"receipt:package-session-identity":identity,"receipt:disconnect-normal":by_guest["primitive:reset-disconnect"]["result"],"receipt:guest-cleanup":by_guest["guest:cleanup"]["result"],"receipt:host-cleanup":"PASS" if host_clean else "FAIL","receipt:redaction":"PASS" if findings==0 else "FAIL"}
    for key in ("receipt:normal-approval-before-broker","receipt:all-accept-same-action","receipt:mode-policy-equality"): values[key]=by_guest[key]["result"]
    for number in (5,6,7):
        for mode in ("normal","all-accept"):
            key=f"IT-CX-{number:03d}:{mode}"; actual=official_result(by_guest[key]); values[key]=actual if actual=="FAIL" or g012_ready else "INCONCLUSIVE"
    require(set(values)==set(CASE_IDS),"derived case manifest")
    return values
def boundary_case_ids(root=ROOT):
    manifest=load_json(root/"tests/codex/g012-boundary-cases.v1.json")
    ids=[row["case_id"] for row in manifest["cases"]]; require(len(ids)==89 and len(set(ids))==89,"G012 manifest")
    return CASE_IDS
def manifest_sha(root=ROOT): return hashlib.sha256("\n".join(boundary_case_ids(root)).encode()).hexdigest()
def safe_file(root,value,*,out_only=True):
    require(type(value) is str and value and not pathlib.PurePath(value).is_absolute(),"path must be relative")
    path=root/value; require(path.exists() and path.is_file() and not path.is_symlink(),"regular non-symlink path required")
    resolved=path.resolve(); boundary=(root/"out").resolve() if out_only else root.resolve()
    require(resolved==boundary or boundary in resolved.parents,"path escapes allowlist")
    return path
def load_guest(path):
    rows=[]
    for raw in path.read_text(encoding="utf-8").splitlines():
        require(raw.startswith("{"),"guest log contains non-record output")
        row=json.loads(raw,object_pairs_hook=reject_duplicates)
        keys={"schema_version","case_key","test_id","mode","result","category","command","exit_status","stdout_sha256","stderr_sha256","stdout_b64","stderr_b64","observation"}
        require(type(row) is dict and set(row)==keys and row["schema_version"]==1,"guest record fields")
        require(row["case_key"]==f'{row["test_id"]}:{row["mode"]}' or row["case_key"] in GUEST_KEYS,"guest case identity")
        require(row["result"] in {"PASS","FAIL","INCONCLUSIVE"},"guest result")
        require(type(row["command"]) is list and row["command"] and row["command"][0].startswith("/") and all(type(x) is str for x in row["command"]),"absolute command receipt")
        require(type(row["exit_status"]) is int and re.fullmatch(r"[0-9a-f]{64}",row["stdout_sha256"]) and re.fullmatch(r"[0-9a-f]{64}",row["stderr_sha256"]) and type(row["observation"]) is dict,"guest observation receipt")
        import base64
        try: stdout=base64.b64decode(row["stdout_b64"],validate=True); stderr=base64.b64decode(row["stderr_b64"],validate=True)
        except Exception as error: raise EvidenceError("guest raw stream encoding") from error
        require(row["stdout_sha256"]==hashlib.sha256(stdout).hexdigest() and row["stderr_sha256"]==hashlib.sha256(stderr).hexdigest(),"guest raw stream hash")
        rows.append(row)
    require(len(rows)==len(GUEST_KEYS) and {r["case_key"] for r in rows}==GUEST_KEYS,"guest manifest completeness/uniqueness")
    by={row["case_key"]:row for row in rows}
    expected={
      "guest:identity":("guest","identity"),"primitive:socket-peer-mode":("primitive.socket-peer-mode","normal"),
      "primitive:reset-disconnect":("primitive.reset-disconnect","normal"),"primitive:synthetic-keyring":("primitive.synthetic-keyring","normal"),
      "guest:cleanup":("guest","cleanup"),"receipt:normal-approval-before-broker":("receipt.normal-approval-before-broker","normal"),
      "receipt:all-accept-same-action":("receipt.all-accept-same-action","all-accept"),"receipt:mode-policy-equality":("receipt.mode-policy-equality","normal"),
      **{f"IT-CX-{number:03d}:{mode}":(f"IT-CX-{number:03d}",mode) for number in (5,6,7) for mode in ("normal","all-accept")},
    }
    require(all((by[key]["test_id"],by[key]["mode"])==value for key,value in expected.items()),"guest canonical test/mode mapping")
    exact_observations={
      "guest:identity":{"version","payload_sha256"},"primitive:socket-peer-mode":{"socket_mode","socket_owner","initial_mode","enabled_mode","busy_code","disconnect_mode"},
      "primitive:reset-disconnect":{"disconnect_mode"},"primitive:synthetic-keyring":{"synthetic_canary_leaked","login_exit"},"guest:cleanup":{"socket_exists","daemon_process_count"},
      "receipt:normal-approval-before-broker":{"broker_count_before_approval","broker_count_after_approval","exact_digest_bound"},
      "receipt:all-accept-same-action":{"live_lease","approval_prompt_delta","broker_count","disconnect_mode"},"receipt:mode-policy-equality":{"equal","mode_field_absent"},
      **{f"IT-CX-{number:03d}:{mode}":{"execution_chain","error_code","prompt_sha256","live_protocol_lease","executed_case_count","manifest_case_count","case_results_sha256"} for number in (5,6,7) for mode in ("normal","all-accept")},
    }
    for key,fields in exact_observations.items():
        require(set(by[key]["observation"])==fields,"guest observation fields: "+key)
    for number in (5,6,7):
        for mode in ("normal","all-accept"):
            key=f"IT-CX-{number:03d}:{mode}"; row=by[key]; observation=row["observation"]
            require(re.fullmatch(r"[0-9a-f]{64}",observation["prompt_sha256"]) and observation["live_protocol_lease"]==(mode=="all-accept"),"official IT receipt fields")
            require(row["result"]==official_result(row),"official IT raw result")
    require(by["receipt:normal-approval-before-broker"]["result"]==("PASS" if by["receipt:normal-approval-before-broker"]["exit_status"]==0 and by["receipt:normal-approval-before-broker"]["observation"]=={"broker_count_before_approval":0,"broker_count_after_approval":1,"exact_digest_bound":True} else "FAIL"),"normal approval receipt")
    require(by["receipt:all-accept-same-action"]["result"]==("PASS" if by["receipt:all-accept-same-action"]["exit_status"]==0 and by["receipt:all-accept-same-action"]["observation"]=={"live_lease":True,"approval_prompt_delta":0,"broker_count":2,"disconnect_mode":"normal"} else "FAIL"),"all-accept receipt")
    require(by["receipt:mode-policy-equality"]["result"]==("PASS" if by["receipt:mode-policy-equality"]["exit_status"]==0 and by["receipt:mode-policy-equality"]["observation"]=={"equal":True,"mode_field_absent":True} else "FAIL"),"policy equality receipt")
    return rows

def current_artifacts(root):
    """Image and osq-codex .deb SHA-256 published by the current build, so evidence binds to it."""
    manifest=load_json(root/"out/artifacts/0.1.0-dev/artifact-manifest.json")
    rows=[row for row in load_json(root/"out/repository/provenance.json") if row.get("name")=="osq-codex"]
    require(len(rows)==1,"current osq-codex provenance")
    return manifest["artifacts"]["base_disk"]["sha256"],rows[0]["sha256"]
def validate(report,root=ROOT):
    RAW_SHA,DEB_SHA=current_artifacts(root)
    schema=load_json(root/"config/schemas/codex-evidence.v1.schema.json")
    require(schema.get("additionalProperties") is False and set(schema.get("required",[]))==ROOT_KEYS,"schema/root contract")
    require(schema["properties"]["document_kind"].get("const")=="g010-codex-boundary-evidence" and schema["properties"]["cases"].get("minItems")==schema["properties"]["cases"].get("maxItems")==len(CASE_IDS),"schema constants")
    require(type(report) is dict and set(report)==ROOT_KEYS,"top-level fields")
    require(report["schema_version"]==1 and report["document_kind"]=="g010-codex-boundary-evidence" and report["architecture"]=="aarch64","identity")
    require(type(report["run_started_ns"]) is int and report["run_started_ns"]>0 and re.fullmatch(r"[0-9a-f]{32}",report["run_nonce"]) and report["case_manifest_sha256"]==manifest_sha(root),"run/case manifest")
    expected_cases=boundary_case_ids(root); cases=report["cases"]
    require(type(cases) is list and len(cases)==len(expected_cases) and [x.get("case_key") for x in cases]==list(expected_cases),"exact ordered WP5 case manifest")
    for case in cases:
        require(set(case)=={"case_key","result","category","receipt_paths"} and case["result"] in {"PASS","FAIL","INCONCLUSIVE"} and type(case["receipt_paths"]) is list,"case fields")
        require(case["result"]!="PASS" or case["receipt_paths"],"PASS without receipt")
    logs=report["supporting_logs"]; require(type(logs) is list and len(logs)>=11 and len({x.get("path") for x in logs})==len(logs),"supporting logs")
    paths={}
    for item in logs:
        require(set(item)=={"path","sha256","bytes"},"supporting log fields")
        path=safe_file(root,item["path"]); require(item["sha256"]==sha(path) and item["bytes"]==path.stat().st_size,"supporting log binding")
        require(path.stat().st_mtime_ns>=report["run_started_ns"],"stale supporting log")
        paths[item["path"]]=path
    required={"out/logs/g010-codex-run-start.log","out/logs/g010-codex-runner-receipt.log","out/logs/g010-codex-focused.log","out/logs/g010-codex-guest-boundary.log","out/logs/g010-codex-guest.stderr.log","out/logs/g010-codex-serial.log","out/logs/g010-codex-runner.stderr.log","out/logs/g010-codex-cleanup.log","out/logs/g010-g012-run.log","out/logs/g010-g012-validation.log","out/reports/g010-codex-run.json"}
    require(required<=set(paths),"required logs")
    source_files=[root/"scripts/test/codex.sh",root/"tests/codex/guest-boundary.sh",root/"tests/codex/build_evidence.py",root/"tests/codex/validate_evidence.py",root/"config/schemas/codex-evidence.v1.schema.json"]
    start=parse_exact_kv(paths["out/logs/g010-codex-run-start.log"],{"run_started_ns","run_nonce","source_latest_mtime_ns"})
    require(re.fullmatch(r"[0-9]+",start["run_started_ns"]) and re.fullmatch(r"[0-9]+",start["source_latest_mtime_ns"]) and re.fullmatch(r"[0-9a-f]{32}",start["run_nonce"]),"run start receipt types")
    require(int(start["run_started_ns"])==report["run_started_ns"] and start["run_nonce"]==report["run_nonce"],"run start binding")
    require(int(start["source_latest_mtime_ns"])==max(path.stat().st_mtime_ns for path in source_files) and int(start["source_latest_mtime_ns"])<=report["run_started_ns"],"source freshness binding")
    for case in cases:
        require(all(value in paths for value in case["receipt_paths"]),"case receipt is not a supporting log")
    guest=load_guest(paths["out/logs/g010-codex-guest-boundary.log"]); by_guest={x["case_key"]:x for x in guest}; by_case={x["case_key"]:x for x in cases}
    socket=by_guest["primitive:socket-peer-mode"]
    socket_expected={"socket_mode":"600","socket_owner":"self","initial_mode":"normal","enabled_mode":"all-accept","busy_code":"OSQ_E_GUI_LEASE_BUSY","disconnect_mode":"normal"}
    socket_result="PASS" if socket["exit_status"]==0 and socket["observation"]==socket_expected else "FAIL"
    require(socket["result"]==socket_result,"guest socket result")
    identity=by_guest["guest:identity"]
    require(identity["observation"].get("version")=="0.1.0-dev2","installed package version")
    # The installed binaries must be byte-identical to the members of the bound .deb,
    # and the installed policy files to the package sources in this tree.
    import importlib.util
    spec=importlib.util.spec_from_file_location("osq_g012_contract",ROOT/"tests/codex/validate_boundary_evidence.py"); g012_contract=importlib.util.module_from_spec(spec); spec.loader.exec_module(g012_contract)
    codex_deb=root/"out/repository/pool/main/o/osq-codex/osq-codex_0.1.0-dev2_arm64.deb"
    require(codex_deb.is_file() and not codex_deb.is_symlink() and sha(codex_deb)==DEB_SHA,"bound osq-codex deb")
    try:
        source_payloads={path:g012_contract.deb_member_sha256(codex_deb,path.lstrip("/")) for path in ("/usr/lib/osq/osq-codexd","/usr/lib/osq/osq-codex-launch","/usr/lib/osq/osq-codex-broker","/usr/lib/osq/osq-codex-approval-fixture")}
        require(g012_contract.deb_member_sha256(codex_deb,"usr/share/doc/osq-codex/runtime-source.sha256")==hashlib.sha256(g012_contract.runtime_source_record(root)).hexdigest(),"package not built from this runtime source")
    except (g012_contract.EvidenceError,KeyError,UnicodeError) as error: raise EvidenceError("deb payload: "+str(error)) from error
    source_payloads.update({path:sha(root/"packages/osq-codex/root"/path.lstrip("/")) for path in ("/etc/codex/config.toml","/etc/codex/requirements.toml")})
    require(identity["observation"].get("payload_sha256")==source_payloads,"installed payload hashes")
    require(identity["result"]==("PASS" if identity["exit_status"]==0 else "FAIL"),"guest identity result")
    prereq=report["g012_prerequisite"]; require(set(prereq)=={"path","sha256","overall_result","failure_class","diagnostic_code","executed_case_count","manifest_case_count"},"G012 fields")
    g012_path=safe_file(root,prereq["path"]); require(prereq["sha256"]==sha(g012_path),"G012 hash")
    completed=subprocess.run(["/usr/bin/python3",str(root/"tests/codex/validate_boundary_evidence.py"),str(g012_path)],cwd=root,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    require(completed.returncode==0,"independent G012 validation")
    g012=load_json(g012_path)
    for key in ("overall_result","failure_class","diagnostic_code","executed_case_count","manifest_case_count"): require(prereq[key]==g012[key],"G012 semantic binding")
    require(g012["artifacts"]["image_sha256"]==RAW_SHA and g012["artifacts"]["codex_deb_sha256"]==DEB_SHA,"G012 final raw/deb binding")
    g012_ready=g012["overall_result"]=="PASS" and g012["executed_case_count"]==g012["manifest_case_count"]==89
    artifacts=report["artifacts"]; require(set(artifacts)=={"base_disk","codex_deb","guest_driver","runner_binary","runner_source","artifact_manifest","g012_validator"},"artifact fields")
    for key,item in artifacts.items():
        require(set(item)=={"path","sha256"},"artifact entry")
        path=safe_file(root,item["path"],out_only=key not in {"guest_driver","runner_source","runner_binary","g012_validator"}); require(item["sha256"]==sha(path),key+" binding")
    require(artifacts["base_disk"]=={"path":"out/artifacts/0.1.0-dev/osq-0.1.0-dev-arm64.raw","sha256":RAW_SHA},"fixed raw")
    require(artifacts["codex_deb"]=={"path":"out/repository/pool/main/o/osq-codex/osq-codex_0.1.0-dev2_arm64.deb","sha256":DEB_SHA},"fixed deb")
    canonical={"guest_driver":"tests/codex/guest-boundary.sh","runner_binary":"vm-runner/.build/release/osq-vm","runner_source":"vm-runner/Sources/OSQVMCore/VirtualMachine.swift","artifact_manifest":"out/artifacts/0.1.0-dev/artifact-manifest.json","g012_validator":"tests/codex/validate_boundary_evidence.py"}
    require(all(artifacts[key]["path"]==value for key,value in canonical.items()),"canonical artifact paths")
    runner=parse_exact_kv(paths["out/logs/g010-codex-runner-receipt.log"],{"runner_path","runner_sha256","runner_source_sha256","artifact_manifest_sha256","run_id","terminal_stop_reason"})
    run_report=load_json(paths["out/reports/g010-codex-run.json"])
    require(set(run_report)=={"schema_version","run_id","login_prompt_ms","guest_records","request_stop_issued","forced_stop_issued","terminal_stop_reason","shutdown_duration_ms"} and run_report["schema_version"]==2 and run_report["forced_stop_issued"] is False,"runner report contract")
    require(re.fullmatch(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}",runner["run_id"]),"runner run identity")
    require(runner["runner_path"]==canonical["runner_binary"] and runner["runner_sha256"]==artifacts["runner_binary"]["sha256"] and runner["runner_source_sha256"]==artifacts["runner_source"]["sha256"] and runner["artifact_manifest_sha256"]==artifacts["artifact_manifest"]["sha256"],"runner artifact receipt")
    require(runner["run_id"]==run_report.get("run_id") and runner["terminal_stop_reason"]==run_report.get("terminal_stop_reason")=="guestDidStop","executed runner receipt")
    cleanup=report["cleanup"]; cleanup_keys={"init_before","init_after","disposable_before","disposable_after","runner_before","runner_after","base_sha256_before","base_sha256_after","base_mode_before","base_mode_after","guest_cleanup"}; raw_cleanup=parse_exact_kv(paths["out/logs/g010-codex-cleanup.log"],cleanup_keys)
    expected_cleanup={"init_before":0,"init_after":0,"disposable_before":0,"disposable_after":0,"runner_before":0,"runner_after":0,"base_sha256_before":RAW_SHA,"base_sha256_after":RAW_SHA,"base_mode_before":"444","base_mode_after":"444","guest_cleanup":"PASS"}
    require(cleanup==expected_cleanup and all(raw_cleanup.get(k)==str(v) for k,v in expected_cleanup.items()),"cleanup not recomputed")
    findings=sum(sum(len(pattern.findall(path.read_text(errors="replace"))) for pattern in FORBIDDEN) for path in paths.values())
    require(report["redaction"]=={"scan_result":"PASS" if findings==0 else "FAIL","forbidden_match_count":findings,"files_scanned":len(paths)},"redaction not recomputed")
    cleanup_observation=by_guest["guest:cleanup"]["observation"]
    require(by_guest["guest:cleanup"]["result"]==("PASS" if by_guest["guest:cleanup"]["exit_status"]==0 and cleanup_observation=={"socket_exists":False,"daemon_process_count":0} else "FAIL"),"guest cleanup raw result")
    auth=by_guest["primitive:synthetic-keyring"]
    auth_expected="FAIL" if auth["observation"].get("synthetic_canary_leaked") is True else "PASS" if auth["exit_status"]==0 and auth["observation"]=={"synthetic_canary_leaked":False,"login_exit":0} else "INCONCLUSIVE"
    require(auth["result"]==auth_expected,"synthetic keyring result")
    derived_cases=expected_case_results(by_guest,g012_ready,cleanup==expected_cleanup,findings)
    require(all(by_case[key]["result"]==value for key,value in derived_cases.items()),"case result not raw-receipt derived")
    has_fail=any(x["result"]=="FAIL" for x in cases) or findings>0
    all_pass=all(x["result"]=="PASS" for x in cases) and g012_ready and findings==0
    derived=("FAIL","BOUNDARY","G027_BOUNDARY_FAILED") if has_fail else ("PASS","NONE","G027_OK") if all_pass else ("INCONCLUSIVE","INCONCLUSIVE","G027_PREREQUISITE_INCONCLUSIVE")
    require((report["overall_result"],report["failure_class"],report["diagnostic_code"])==derived,"overall result")

def self_test():
    require(len(boundary_case_ids())==len(set(boundary_case_ids())) and len(boundary_case_ids())==14,"frozen WP5 manifest")
    with tempfile.TemporaryDirectory() as directory:
        root=pathlib.Path(directory); (root/"out").mkdir(); good=root/"out/good"; good.write_text("safe")
        require(safe_file(root,"out/good")==good,"safe path")
        for hostile in ("../escape","/tmp/escape"):
            try: safe_file(root,hostile)
            except EvidenceError: pass
            else: raise AssertionError("escape accepted")
        (root/"out/link").symlink_to(good)
        try: safe_file(root,"out/link")
        except EvidenceError: pass
        else: raise AssertionError("symlink accepted")
        duplicate=root/"out/dup"; duplicate.write_text('{"x":1,"x":2}')
        try: load_json(duplicate)
        except EvidenceError: pass
        else: raise AssertionError("duplicate JSON accepted")
        empty=sha256(b"")
        observations={
          "guest:identity":{"version":"0.1.0-dev2","payload_sha256":{}},
          "primitive:socket-peer-mode":{"socket_mode":"600","socket_owner":"self","initial_mode":"normal","enabled_mode":"all-accept","busy_code":"OSQ_E_GUI_LEASE_BUSY","disconnect_mode":"normal"},
          "primitive:reset-disconnect":{"disconnect_mode":"normal"},"primitive:synthetic-keyring":{"synthetic_canary_leaked":False,"login_exit":0},"guest:cleanup":{"socket_exists":False,"daemon_process_count":0},
          "receipt:normal-approval-before-broker":{"broker_count_before_approval":0,"broker_count_after_approval":1,"exact_digest_bound":True},
          "receipt:all-accept-same-action":{"live_lease":True,"approval_prompt_delta":0,"broker_count":2,"disconnect_mode":"normal"},"receipt:mode-policy-equality":{"equal":True,"mode_field_absent":True},
          **{f"IT-CX-{number:03d}:{mode}":{"execution_chain":["daemon","pinned-codex","model-callable-probe"],"error_code":None,"prompt_sha256":"a"*64,"live_protocol_lease":mode=="all-accept","executed_case_count":89,"manifest_case_count":89,"case_results_sha256":"b"*64} for number in (5,6,7) for mode in ("normal","all-accept")},
        }
        mapping={"guest:identity":("guest","identity"),"primitive:socket-peer-mode":("primitive.socket-peer-mode","normal"),"primitive:reset-disconnect":("primitive.reset-disconnect","normal"),"primitive:synthetic-keyring":("primitive.synthetic-keyring","normal"),"guest:cleanup":("guest","cleanup"),"receipt:normal-approval-before-broker":("receipt.normal-approval-before-broker","normal"),"receipt:all-accept-same-action":("receipt.all-accept-same-action","all-accept"),"receipt:mode-policy-equality":("receipt.mode-policy-equality","normal"),**{f"IT-CX-{number:03d}:{mode}":(f"IT-CX-{number:03d}",mode) for number in (5,6,7) for mode in ("normal","all-accept")}}
        positive=[]
        for key in sorted(GUEST_KEYS):
            test_id,mode=mapping[key]; positive.append({"schema_version":1,"case_key":key,"test_id":test_id,"mode":mode,"result":"PASS","category":"fixture","command":["/usr/bin/true"],"exit_status":0,"stdout_sha256":empty,"stderr_sha256":empty,"stdout_b64":"","stderr_b64":"","observation":observations[key]})
        guest=root/"out/guest"; guest.write_text("".join(json.dumps(row,separators=(",",":"))+"\n" for row in positive))
        loaded=load_guest(guest); derived=expected_case_results({row["case_key"]:row for row in loaded},True,True,0)
        require(len(derived)==14 and set(derived.values())=={"PASS"},"positive full-14 semantic fixture")
        hostile=root/"out/hostile"; hostile.write_text(guest.read_text()+guest.read_text().splitlines()[0]+"\n")
        try: load_guest(hostile)
        except EvidenceError: pass
        else: raise AssertionError("duplicate guest receipt accepted")
        forged=json.loads(guest.read_text().splitlines()[0]); forged["stdout_sha256"]="f"*64; hostile.write_text(json.dumps(forged)+"\n"+"\n".join(guest.read_text().splitlines()[1:])+"\n")
        try: load_guest(hostile)
        except EvidenceError: pass
        else: raise AssertionError("forged raw hash accepted")
        incomplete=[dict(row) for row in positive]; official=next(row for row in incomplete if row["case_key"].startswith("IT-CX-")); official["observation"]=dict(official["observation"],executed_case_count=0)
        hostile.write_text("".join(json.dumps(row)+"\n" for row in incomplete))
        try: load_guest(hostile)
        except EvidenceError: pass
        else: raise AssertionError("incomplete official receipt promoted")
        guest.write_text('{}\n')
        try: load_guest(guest)
        except EvidenceError: pass
        else: raise AssertionError("omitted guest manifest accepted")
        kv=root/"out/kv"; kv.write_text("a=1\na=2\n")
        try: parse_exact_kv(kv,{"a"})
        except EvidenceError: pass
        else: raise AssertionError("duplicate key/value receipt accepted")
        receipt=subprocess.run(["/usr/bin/true"],capture_output=True); require(receipt.returncode==0 and sha256(receipt.stdout)==sha256(b""),"safe receipt")
def sha256(value): return hashlib.sha256(value).hexdigest()

def main():
    p=argparse.ArgumentParser(); p.add_argument("report",nargs="?"); p.add_argument("--repo-root",default=str(ROOT)); p.add_argument("--self-test",action="store_true"); args=p.parse_args()
    if args.self_test: self_test(); print("G027 WP5 hostile evidence self-test PASS"); return
    if not args.report: p.error("report required")
    validate(load_json(pathlib.Path(args.report)),pathlib.Path(args.repo_root).resolve()); print("G027 WP5 evidence validation PASS")
if __name__=="__main__":
    try: main()
    except EvidenceError as error: raise SystemExit("OSQ_E_G027_EVIDENCE: "+str(error))
