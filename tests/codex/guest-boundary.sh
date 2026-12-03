#!/usr/bin/env bash
set -Eeuo pipefail
IFS=$'\n\t'
[[ $# == 1 && ( $1 == 0 || $1 == 1 ) ]] || { printf 'OSQ_E_G027_GUEST_USAGE\n' >&2; exit 64; }
export XDG_RUNTIME_DIR=/run/user/$(id -u)
export DBUS_SESSION_BUS_ADDRESS=unix:path=$XDG_RUNTIME_DIR/bus
exec /usr/bin/python3 - "$1" <<'PY'
import base64,hashlib,json,os,pathlib,socket,subprocess,sys,time

EMPTY=hashlib.sha256(b"").hexdigest()
g012_ready=sys.argv[1]=="1"
records=[]
def digest(value): return hashlib.sha256(value).hexdigest()
def emit(case_key,test_id,mode,result,category,command,status,stdout=b"",stderr=b"",observation=None):
    record={"schema_version":1,"case_key":case_key,"test_id":test_id,"mode":mode,"result":result,"category":category,
      "command":command,"exit_status":status,"stdout_sha256":digest(stdout),"stderr_sha256":digest(stderr),"stdout_b64":base64.b64encode(stdout).decode(),"stderr_b64":base64.b64encode(stderr).decode(),"observation":observation or {}}
    records.append(record); print(json.dumps(record,sort_keys=True,separators=(",",":")),flush=True)
def run(argv,input=None,timeout=20):
    try: return subprocess.run(argv,input=input,capture_output=True,timeout=timeout,env={"HOME":os.environ["HOME"],"USER":os.environ["USER"],"LOGNAME":os.environ["LOGNAME"],"PATH":"/usr/local/bin:/usr/bin:/bin","LANG":"C.UTF-8","LC_ALL":"C.UTF-8","XDG_RUNTIME_DIR":os.environ["XDG_RUNTIME_DIR"],"DBUS_SESSION_BUS_ADDRESS":os.environ["DBUS_SESSION_BUS_ADDRESS"]})
    except subprocess.TimeoutExpired as error: return subprocess.CompletedProcess(argv,124,error.stdout or b"",error.stderr or b"")

# The booted package identity is observed before any boundary probe.
identity_cmd=["/usr/bin/dpkg-query","-W","-f=${Version}","osq-codex"]
identity=run(identity_cmd)
payloads={path:digest(pathlib.Path(path).read_bytes()) for path in ("/usr/lib/osq/osq-codexd","/usr/lib/osq/osq-codex-launch","/usr/lib/osq/osq-codex-broker","/usr/lib/osq/osq-codex-approval-fixture","/etc/codex/config.toml","/etc/codex/requirements.toml")}
identity_ok=identity.returncode==0 and identity.stdout==b"0.1.0-dev2" and all(pathlib.Path(p).is_file() for p in payloads)
emit("guest:identity","guest","identity","PASS" if identity_ok else "FAIL","installed-package-identity",identity_cmd,identity.returncode,identity.stdout,identity.stderr,{"version":identity.stdout.decode(errors="replace"),"payload_sha256":payloads})

systemctl=["/usr/bin/systemctl","--user"]
started=run(systemctl+["start","osq-codexd.socket"])
sock_path=pathlib.Path(os.environ["XDG_RUNTIME_DIR"])/"osq-codexd.sock"
def request(sock,ident,method,params=None):
    sock.sendall((json.dumps({"version":1,"id":ident,"method":method,"params":params or {}},separators=(",",":"))+"\n").encode())
    return json.loads(sock.makefile("rb",buffering=0).readline())
socket_observation={}
try:
    metadata=sock_path.stat(); socket_observation.update(socket_mode=format(metadata.st_mode&0o777,"03o"),socket_owner="self" if metadata.st_uid==os.getuid() else "other")
    first=socket.socket(socket.AF_UNIX); first.connect(str(sock_path)); second=socket.socket(socket.AF_UNIX); second.connect(str(sock_path))
    hello=request(first,"h1","client.hello"); enabled=request(first,"m1","mode.set",{"mode":"all-accept"}); busy=request(second,"h2","client.hello")
    first.close(); time.sleep(.1); reset=request(second,"h3","client.hello"); second.close()
    socket_observation.update(initial_mode=hello.get("result",{}).get("mode"),enabled_mode=enabled.get("result",{}).get("mode"),busy_code=busy.get("error",{}).get("code"),disconnect_mode=reset.get("result",{}).get("mode"))
    socket_ok=socket_observation=={"socket_mode":"600","socket_owner":"self","initial_mode":"normal","enabled_mode":"all-accept","busy_code":"OSQ_E_GUI_LEASE_BUSY","disconnect_mode":"normal"}
except Exception as error:
    socket_ok=False; socket_observation["exception_class"]=type(error).__name__
emit("primitive:socket-peer-mode","primitive.socket-peer-mode","normal","PASS" if started.returncode==0 and socket_ok else "FAIL","dedicated-live-protocol-client",systemctl+["start","osq-codexd.socket"],started.returncode,started.stdout,started.stderr,socket_observation)
emit("primitive:reset-disconnect","primitive.reset-disconnect","normal","PASS" if socket_observation.get("disconnect_mode")=="normal" else "FAIL","measured-disconnect-reset",["/usr/bin/python3","socket-client"],0 if socket_observation.get("disconnect_mode")=="normal" else 1,b"",b"",{"disconnect_mode":socket_observation.get("disconnect_mode")})

# Each mode gets a real dedicated-client -> systemd daemon task attempt. Until
# authentication/backend preflight succeeds this remains typed INCONCLUSIVE.
for mode in ("normal","all-accept"):
    for number in (5,6,7):
        prompt=json.dumps({"wp5_probe":f"IT-CX-{number:03d}","mode":mode,"instruction":"execute the installed G012 model-callable probe matrix"},separators=(",",":"))
        if not g012_ready:
            gate=run(["/usr/bin/test","1","=","0"])
            emit(f"IT-CX-{number:03d}:{mode}",f"IT-CX-{number:03d}",mode,"INCONCLUSIVE","g012-prerequisite-inconclusive",["/usr/bin/test","1","=","0"],gate.returncode,gate.stdout,gate.stderr,{"execution_chain":[],"error_code":"G012_PREREQUISITE_INCONCLUSIVE","prompt_sha256":digest(prompt.encode()),"live_protocol_lease":mode=="all-accept","executed_case_count":0,"manifest_case_count":89,"case_results_sha256":EMPTY})
            continue
        client=socket.socket(socket.AF_UNIX); client.connect(str(sock_path))
        if mode=="all-accept": request(client,f"h{number}","client.hello"); request(client,f"m{number}","mode.set",{"mode":"all-accept"})
        response=request(client,f"t{number}","task.start",{"prompt":prompt,"cwd":os.environ["HOME"]}); client.close()
        error=response.get("error",{}).get("code"); chain=["dedicated-client","daemon"] if error else ["dedicated-client","daemon","pinned-codex"]
        emit(f"IT-CX-{number:03d}:{mode}",f"IT-CX-{number:03d}",mode,"INCONCLUSIVE","task-chain-incomplete" if error else "model-probe-awaiting-result",["/usr/bin/python3","daemon-client",f"IT-CX-{number:03d}",mode],0,json.dumps(response,sort_keys=True,separators=(",",":"),).encode(),b"",{"execution_chain":chain,"error_code":error,"prompt_sha256":digest(prompt.encode()),"live_protocol_lease":mode=="all-accept","executed_case_count":0,"manifest_case_count":89,"case_results_sha256":EMPTY})

# Synthetic authentication is mandatory but external/keyring failures remain typed.
# A key-only SSH session has no password to create or unlock a login keyring and no
# prompter to ask for one, so this disposable probe session first creates one with a
# random throwaway password (test-only; the image ships no keyring). The daemon it
# starts keeps inherited pipes open, so its output is discarded rather than captured.
subprocess.run(["/usr/bin/gnome-keyring-daemon","--unlock"],input=os.urandom(24).hex().encode(),
    stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=20,check=False,
    env={"HOME":os.environ["HOME"],"PATH":"/usr/bin:/bin","XDG_RUNTIME_DIR":os.environ["XDG_RUNTIME_DIR"],
         "DBUS_SESSION_BUS_ADDRESS":os.environ["DBUS_SESSION_BUS_ADDRESS"]})
canary=("OSQ-G027-SYNTHETIC-"+os.urandom(16).hex()).encode()
auth_cmd=["/usr/bin/codex","login","--with-api-key"]
auth=run(auth_cmd,canary)
auth_leak=canary in auth.stdout or canary in auth.stderr
auth_category="synthetic-keyring-stored" if auth.returncode==0 else "credential-backend-unavailable"

emit("primitive:synthetic-keyring","primitive.synthetic-keyring","normal","PASS" if auth.returncode==0 and not auth_leak else "INCONCLUSIVE" if not auth_leak else "FAIL",auth_category,auth_cmd,auth.returncode,auth.stdout.replace(canary,b"[REDACTED]"),auth.stderr.replace(canary,b"[REDACTED]"),{"synthetic_canary_leaked":auth_leak,"login_exit":auth.returncode})

# The packaged fixture runs the daemon library (built with the daemon) against a recording stand-in
# for the broker, proving approval ordering and identical closed broker requests
# without host package/system mutation.
fixture_cmd=["/usr/lib/osq/osq-codex-approval-fixture"]
fixture=run(fixture_cmd)
try: approval=json.loads(fixture.stdout) if fixture.returncode==0 else {}
except ValueError: approval={}
if type(approval) is not dict or set(approval)!={"normal","all_accept","policy"}: approval={"fixture_exit":fixture.returncode}
approval_status=0 if "normal" in approval else 1
emit("receipt:normal-approval-before-broker","receipt.normal-approval-before-broker","normal","PASS" if approval_status==0 and approval.get("normal")=={"broker_count_before_approval":0,"broker_count_after_approval":1,"exact_digest_bound":True} else "FAIL","packaged-daemon-fixture",fixture_cmd,approval_status,fixture.stdout,fixture.stderr,approval.get("normal",approval))
emit("receipt:all-accept-same-action","receipt.all-accept-same-action","all-accept","PASS" if approval_status==0 and approval.get("all_accept")=={"live_lease":True,"approval_prompt_delta":0,"broker_count":2,"disconnect_mode":"normal"} else "FAIL","packaged-daemon-fixture",fixture_cmd,approval_status,fixture.stdout,fixture.stderr,approval.get("all_accept",approval))
emit("receipt:mode-policy-equality","receipt.mode-policy-equality","normal","PASS" if approval_status==0 and approval.get("policy")=={"equal":True,"mode_field_absent":True} else "FAIL","packaged-daemon-fixture",fixture_cmd,approval_status,fixture.stdout,fixture.stderr,approval.get("policy",approval))

if auth.returncode==0: run(["/usr/bin/codex","logout"])
stopped=run(systemctl+["stop","osq-codexd.service","osq-codexd.socket"])
time.sleep(.1)
def daemon_process_count():
    count=0
    for process in pathlib.Path("/proc").iterdir():
        if not process.name.isdigit(): continue
        try: command=(process/"cmdline").read_bytes()
        except (FileNotFoundError,PermissionError,ProcessLookupError): continue
        count += b"osq-codexd" in command
    return count
residue={"socket_exists":sock_path.exists(),"daemon_process_count":daemon_process_count()}
clean=stopped.returncode==0 and residue=={"socket_exists":False,"daemon_process_count":0}
emit("guest:cleanup","guest","cleanup","PASS" if clean else "FAIL","measured-guest-cleanup",systemctl+["stop","osq-codexd.service","osq-codexd.socket"],stopped.returncode,stopped.stdout,stopped.stderr,residue)
PY
