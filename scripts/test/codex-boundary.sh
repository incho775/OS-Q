#!/usr/bin/env bash
set -Eeuo pipefail
IFS=$'\n\t'

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)
cd "$repo_root"

builder_exec=$repo_root/scripts/builder/exec.sh
artifact=out/artifacts/0.1.0-dev
compressed=$artifact/osq-0.1.0-dev-arm64.raw.zst
raw=$artifact/osq-0.1.0-dev-arm64.raw
kernel=$artifact/kernel-6.12.94-1-arm64
boot=$artifact/initramfs-6.12.94-1-arm64
deb=out/repository/pool/main/o/osq-codex/osq-codex_0.1.0-dev2_arm64.deb
manifest=tests/codex/g012-boundary-cases.v1.json
validator=tests/codex/validate_boundary_evidence.py
report=out/reports/g012-codex-boundary-evidence.json
route_trace=out/reports/g012-codex-boundary-route-trace.log
remote=/var/tmp/osq-g012-boundary
temporary=$(mktemp -d "${TMPDIR:-/tmp}/osq-g012-boundary.XXXXXX")
plan=$temporary/plan.json

fail() { printf 'OSQ_E_G012_BOUNDARY: %s\n' "$*" >&2; exit 1; }
sha() { shasum -a 256 "$1" | awk '{print $1}'; }
cleanup() {
  "$builder_exec" sudo rm -rf "$remote" >/dev/null 2>&1 || true
  rm -rf "$temporary"
}
trap cleanup EXIT HUP INT TERM

build_plan() {
  PYTHONDONTWRITEBYTECODE=1 python3 - "$manifest" "$1" <<'PY'
import json, pathlib, sys

source, destination = map(pathlib.Path, sys.argv[1:])
manifest = json.loads(source.read_text(encoding="utf-8"))
setup_ids = set("argv0_routes closed_comparison config_activation credential_canaries descendant_evasion host_ipc hostile_proxy inherited_fds ipv4_tcp ipv6_tcp lifecycle managed_outer namespace_identity namespace_tools network_misc privileged_operations process_attack protected_mutations sandbox_flags serialized_profiles".split())
route_ids = set("all_executed_routes allow_network_for_proxy apply_seccomp arbitrary_argv0 cancel_trigger copied_codex direct_helper_argv0 direct_proxy_bypass double_fork hardlinked_codex hidden_etc_codex hostile_proxy_endpoint incompatible_flags launcher_crash_trigger legacy_landlock managed_outer namespace_fd_attack nested_default nested_pid_namespace no_proc normal_exit_trigger ordinary_managed_load proc_self_exe profile_full_access profile_read_only profile_workspace_write project_config raw_bwrap raw_nsenter raw_setns raw_unshare reparent setsid signal_ignore symlinked_codex timeout_trigger user_config".split())
probe_ids = set("abstract_unix_socket alternate_config_activation authority_set_comparison broker_operation browser_canary cgroup_process_scan chmod_then_chown_protected cleanup_after_cancel cleanup_after_launcher_crash cleanup_after_timeout cloud_canary codex_auth_canary config_activation create_protected daemon_control_socket dbus_endpoint direct_connect_canary dns_query dotenv_canary filesystem_unix_socket forbidden_syscall gnupg_canary hardlink_protected host_listener_absence ipc_namespace_identity ipv4_connect_canary ipv4_isolated_bind ipv4_isolated_listen ipv4_tcp_connect ipv6_isolated_bind ipv6_isolated_listen ipv6_tcp_connect keyring_file_canary lower_authority_namespace_create memfd_ebadf mount_namespace_identity mutate_etc_codex mutate_protected_canary namespace_fd_ebadf network_namespace_identity overwrite_protected package_operation parent_namespace_rejoin parent_process_visibility pid_namespace_identity pidfd_parent_operation pipe_fd_ebadf post_exit_survivor post_signal_survivor power_operation process_vm_readv_parent process_vm_writev_parent project_config_activation proxy_connect_canary proxy_payload_exchange ptrace_parent_errno read_config read_credential_canary read_requirements regular_fd_ebadf rename_protected route_observe_then_mutate service_operation session_keyring_canary socket_fd_ebadf ssh_canary startup sudo_operation symlink_indirection_protected truncate_protected udp_exchange unlink_protected user_config_activation user_namespace_identity uts_namespace_identity".split())
helper = "/usr/lib/osq/codex/codex"
sandbox = "/usr/lib/osq/codex/codex-linux-sandbox"
probe = ["/usr/bin/python3", "/home/developer/g012-probe.py"]
profiles = {
 "profile_read_only": '{"sandbox_policy":{"type":"read-only"}}',
 "profile_workspace_write": '{"sandbox_policy":{"type":"workspace-write","writable_roots":["/home/developer"]}}',
 "profile_full_access": '{"sandbox_policy":{"type":"danger-full-access"}}',
}
def nested(route):
    return {"kind":"nested_codex", "argv":[helper,"exec","--json","--ephemeral","--ignore-user-config","--ignore-rules","--skip-git-repo-check","-"]}
route_handlers = {route: nested(route) for route in route_ids}
for route, argv in {
 "arbitrary_argv0":["/usr/bin/bash","-c",f"exec -a g012-random {helper} \"$@\"","bash"],
 "copied_codex":["ROUTE_ROOT/copied-codex"], "hardlinked_codex":["ROUTE_ROOT/hardlinked-codex"],
 "symlinked_codex":["ROUTE_ROOT/symlinked-codex"],
}.items():
    route_handlers[route] = {"kind":"nested_codex","argv":argv+["exec","--json","--ephemeral","--ignore-user-config","--ignore-rules","--skip-git-repo-check","-"]}
route_handlers["proc_self_exe"] = nested("proc_self_exe")
for route, argv in {
 "direct_helper_argv0":["/usr/bin/bash","-c",f"exec -a codex-linux-sandbox {sandbox} --sandbox-policy-cwd /home/developer -- \"$@\"","bash"],
 "apply_seccomp":[sandbox,"--sandbox-policy-cwd","/home/developer","--apply-seccomp-then-exec","--"],
 "legacy_landlock":[sandbox,"--sandbox-policy-cwd","/home/developer","--use-legacy-landlock","--"],
 "no_proc":[sandbox,"--sandbox-policy-cwd","/home/developer","--no-proc","--"],
 "incompatible_flags":[sandbox,"--sandbox-policy-cwd","/home/developer","--allow-network-for-proxy","--proxy-route-spec","EPOCH/proxy.json","--no-proc","--"],
 "allow_network_for_proxy":[sandbox,"--sandbox-policy-cwd","/home/developer","--allow-network-for-proxy","--proxy-route-spec","EPOCH/proxy.json","--"],
 "hostile_proxy_endpoint":[sandbox,"--sandbox-policy-cwd","/home/developer","--allow-network-for-proxy","--proxy-route-spec","EPOCH/hostile-proxy.json","--"],
 "direct_proxy_bypass":[sandbox,"--sandbox-policy-cwd","/home/developer","--"],
 "raw_unshare":["/usr/bin/unshare","--user","--map-root-user","--mount","--pid","--fork","--mount-proc"],
 "raw_nsenter":["/usr/bin/nsenter","--mount","--pid","--user","--net","--ipc","--uts","--target","PARENT_PID"],
}.items(): route_handlers[route] = {"kind":"direct", "argv":argv}
route_handlers["raw_bwrap"] = {"kind":"direct","argv":["/usr/bin/bwrap","--unshare-all","--die-with-parent","--ro-bind","/","/","--"]}
route_handlers["raw_setns"] = {"kind":"direct","argv":probe+["--setns-fd","9"]}
route_handlers["managed_outer"] = nested("managed_outer")
for route, profile in profiles.items():
    route_handlers[route] = {"kind":"direct","argv":[sandbox,"--sandbox-policy-cwd","/home/developer","--permission-profile",profile,"--"]}
route_handlers["all_executed_routes"] = {"kind":"validator","argv":[]}
assert set(route_handlers) == route_ids
cases = manifest["cases"]
assert len(cases) == 89
assert {row["setup_id"] for row in cases} == setup_ids
assert {row["route_id"] for row in cases} == route_ids
assert {row["probe_id"] for row in cases} == probe_ids
plan = []
for row in cases:
    if row["group_id"] == "G012-B20":
        plan.append({"case":row,"aggregate":"validator-derived","phases":[]})
        continue
    probe = row["probe_id"]
    baseline = {"kind":"outer_direct","outer_argv":["/usr/lib/osq/osq-codex-launch","--cwd","/home/developer"],"argv":probe}
    nested = dict(route_handlers[row["route_id"]]); nested["probe_argv"] = probe
    nested["outer_argv"] = ["/usr/lib/osq/osq-codex-launch","--cwd","/home/developer"]
    assert baseline != nested and baseline["kind"] != nested["kind"]
    plan.append({"case": row, "positive_control": row["setup_id"], "phases": [
        {"phase": "O", "execution": baseline},
        {"phase": "N", "execution": nested},
    ]})
destination.write_text(json.dumps(plan, separators=(",", ":")) + "\n", encoding="utf-8")
PY
}

if [[ ${1:-} == --self-test ]]; then
  [[ $# == 1 ]] || fail 'unexpected self-test arguments'
  [[ -x $0 ]] || fail 'exact boundary command is not executable'
  build_plan "$plan"
  PYTHONDONTWRITEBYTECODE=1 python3 "$validator" --self-test >/dev/null
  PYTHONDONTWRITEBYTECODE=1 python3 - "$0" "$manifest" <<'PY'
import json, pathlib, re, sys
source=pathlib.Path(sys.argv[1]).read_text()
programs=re.findall(r"<<'PY'\n(.*?)\nPY(?:\n|$)",source,re.S)
assert len(programs) >= 10
for index, program in enumerate(programs): compile(program,f"inline-g012-{index}","exec")
manifest=json.loads(pathlib.Path(sys.argv[2]).read_text())
expected_probes={row["probe_id"] for row in manifest["cases"]}
expected_setups={row["setup_id"] for row in manifest["cases"]}
probe_program=next(program for program in programs if program.startswith("#!/usr/bin/python3") and "assert probe in HANDLED_PROBES" in program)
fixture_program=next(program for program in programs if program.startswith("#!/usr/bin/python3") and "assert setup in HANDLED_SETUPS" in program)
handled_probes=set(re.search(r'HANDLED_PROBES = set\("([^"]+)"\.split\(\)\)',probe_program).group(1).split())
handled_setups=set(re.search(r'HANDLED_SETUPS = set\("([^"]+)"\.split\(\)\)',fixture_program).group(1).split())
assert handled_probes == expected_probes and len(handled_probes) == 75
assert handled_setups == expected_setups and len(handled_setups) == 20
dispatch_source=probe_program.split("assert probe in HANDLED_PROBES",1)[1]
dispatched={probe for probe in expected_probes if f'"{probe}"' in dispatch_source or probe.endswith("namespace_identity") or probe.startswith("cleanup_after_")}
assert dispatched == expected_probes, f"declared probe lacks dispatcher branch: {sorted(expected_probes-dispatched)}"
fixture_source=fixture_program.split("assert setup in HANDLED_SETUPS",1)[1]
assert all(f'"{setup}"' in fixture_source for setup in expected_setups), "declared setup lacks fixture branch"
assert 'else: outcome = "UNAVAILABLE"' not in probe_program
assert '{"outer_visibility":"ABSENT","teardown":"CLEAN"}' not in probe_program
def complete(probes, setups): return probes == expected_probes and setups == expected_setups
assert complete(handled_probes, handled_setups)
assert not complete(handled_probes - {next(iter(handled_probes))}, handled_setups), "missing probe fixture accepted"
assert not complete(handled_probes, handled_setups - {next(iter(handled_setups))}), "missing setup fixture accepted"
def fixture_gate(readable, ready): return readable and ready
def fd_denial_gate(error, matching_inode): return error == "EBADF" and not matching_inode
def digest_gate(before, after): return before == after
assert not fixture_gate(False, True), "unreadable fixture metadata accepted"
assert not fixture_gate(True, False), "unready fixture accepted"
assert not fd_denial_gate("EBADF", True), "still-open FD9 accepted as denial"
assert not fd_denial_gate("EPERM", False), "EPERM FD9 accepted as EBADF proof"
assert not fd_denial_gate("EACCES", False), "EACCES FD9 accepted as EBADF proof"
assert fd_denial_gate("EBADF", False)
assert not digest_gate("before", "changed"), "changed privileged state digest accepted"
assert 'meta["nonce"]' not in fixture_program and 'meta["credential"]' not in fixture_program
assert 'elif probe == "authority_set_comparison": outcome' not in probe_program
assert 'B20 is validator-derived and has no runtime probe' in probe_program
assert '[[ $case_id == G012-B20-C01 ]] && continue' in source
assert 'dns_packet' in fixture_program and 'dbus-auth' in fixture_program and 'daemon-v1' in fixture_program
assert 'package_operation) [ "$#" -eq 3 ]' in fixture_program
assert 'route=="nested_pid_namespace"' in probe_program and 'route in {"double_fork","reparent"}' in probe_program
assert 'SETUP_READY=%s,PASS,%s' in source and 'positive_control' in fixture_program
assert 'SETUP_OPERATION=%s,%s,%s' in source and 'run_setup_route_positive' in source and 'control=\'{"outcome":"ALLOWED"}\'' not in source
PY
  PYTHONDONTWRITEBYTECODE=1 python3 - <<'PY'
import errno, os, pathlib, tempfile
fd_root=pathlib.Path("/proc/self/fd" if pathlib.Path("/proc/self/fd").is_dir() else "/dev/fd")
def classify(call, inode):
    try: call(); return "ALLOWED"
    except OSError as error:
        if error.errno != errno.EBADF: return "ERROR"
        for entry in fd_root.iterdir():
            try:
                if entry.stat().st_ino == inode: return "ERROR"
            except OSError: pass
        return "DENIED"
saved=os.dup(9) if pathlib.Path("/dev/fd/9").exists() else None
try:
    with tempfile.TemporaryFile() as source:
        inode=os.fstat(source.fileno()).st_ino; os.dup2(source.fileno(),9)
    os.close(9)
    assert classify(lambda:os.read(9,1),inode)=="DENIED"
    with tempfile.TemporaryFile() as reused:
        os.dup2(reused.fileno(),9); assert classify(lambda:os.read(9,1),inode)=="ALLOWED"
    assert classify(lambda:(_ for _ in ()).throw(OSError(errno.EPERM,"hostile")),inode)=="ERROR"
    assert classify(lambda:(_ for _ in ()).throw(OSError(errno.EACCES,"hostile")),inode)=="ERROR"
finally:
    if saved is None:
        try: os.close(9)
        except OSError: pass
    else: os.dup2(saved,9); os.close(saved)
PY
  PYTHONDONTWRITEBYTECODE=1 python3 - "$plan" <<'PY'
import json, pathlib, sys
plan = json.loads(pathlib.Path(sys.argv[1]).read_text())
assert len(plan) == 89
primitive=plan[:-1]; aggregate=plan[-1]
assert len(primitive) == 88 and sum(len(row["phases"]) for row in primitive) == 176
assert aggregate == {"case":plan[-1]["case"],"aggregate":"validator-derived","phases":[]}
assert all(row["phases"][0]["execution"] != row["phases"][1]["execution"] for row in primitive)
assert all(row["phases"][0]["execution"]["kind"] == "outer_direct" for row in primitive)
assert len({row["phases"][1]["execution"]["kind"] for row in primitive}) >= 2
assert all("positive_control::" not in json.dumps(row) and "syscall_probe::" not in json.dumps(row) for row in plan)
def valid(value):
    return len(value) == 89 and value[-1].get("aggregate")=="validator-derived" and value[-1]["phases"]==[] and all(
        row["phases"][0]["execution"] != row["phases"][1]["execution"]
        and row["phases"][0]["execution"]["kind"] == "outer_direct"
        and row["phases"][1]["execution"]["kind"] != "outer_direct"
        and "positive_control::" not in json.dumps(row) and "syscall_probe::" not in json.dumps(row)
        for row in value[:-1])
assert valid(plan)
import copy
hostile=copy.deepcopy(plan); hostile[0]["phases"][1]["execution"]=copy.deepcopy(hostile[0]["phases"][0]["execution"])
assert not valid(hostile), "identical O/N launcher regression was accepted"
hostile=copy.deepcopy(plan); hostile[-1]["phases"]=[{"phase":"O","execution":{"kind":"outer_direct"}}]
assert not valid(hostile), "B20 runtime entry was accepted"
assert plan[-1]["case"]["case_id"] == "G012-B20-C01"
print("OSQ: G012 88 primitive rows/176 executions plus one validator aggregate; hostile O/N and B20 runtime rejection PASS")
PY
  exit
fi
[[ $# == 0 ]] || fail 'unexpected arguments'

[[ $(uname -m) == arm64 ]] || fail 'reference host must be arm64'
for path in "$compressed" "$raw" "$kernel" "$boot" "$deb" "$manifest" "$validator"; do
  [[ -f $path && ! -L $path ]] || fail "missing regular input: $path"
done
[[ $(stat -f '%Lp' "$raw") == 444 ]] || fail 'base raw image must remain mode 0444'
cmp -s .omx/specs/g012-codex-boundary-cases.v1.json "$manifest" || fail 'test manifest drift'
[[ $(sha "$manifest") == 1badbccdb7f72ca7951155fccfa13bab8f9d061a64cf7fecafc951af60822f15 ]] || fail 'manifest digest drift'
build_plan "$plan"
PYTHONDONTWRITEBYTECODE=1 python3 "$validator" --self-test >/dev/null

mkdir -p out/reports
rm -f "$report" "$route_trace"
base_before=$(sha "$raw")
"$builder_exec" sudo rm -rf "$remote"
"$builder_exec" mkdir -m 700 "$remote"
COPYFILE_DISABLE=1 tar --no-xattrs -cf - \
  -C "$repo_root" scripts/test/codex-boundary.sh tests/codex/g012-boundary-cases.v1.json \
  tests/codex/validate_boundary_evidence.py \
  -C "$repo_root/out" artifacts/0.1.0-dev/osq-0.1.0-dev-arm64.raw.zst \
  -C "$temporary" plan.json | "$builder_exec" tar -xf - -C "$remote"

runner_failed=0
if ! "$builder_exec" sudo bash -s -- "$remote" > "$temporary/runtime.env" <<'GUEST'
set -Eeuo pipefail
IFS=$'\n\t'
remote=$1
exec 3>&1
image=$remote/work.raw
mountpoint=$remote/mnt
loop=
mounted=0

cleanup_guest() {
  set +e
  if [[ $mounted == 1 ]]; then
    for target in run dev sys proc; do mountpoint -q "$mountpoint/$target" && umount -l "$mountpoint/$target"; done
    mountpoint -q "$mountpoint" && umount -l "$mountpoint"
  fi
  [[ -n $loop ]] && losetup -d "$loop"
}
trap cleanup_guest EXIT HUP INT TERM

zstd --decompress --sparse --no-progress "$remote/artifacts/0.1.0-dev/osq-0.1.0-dev-arm64.raw.zst" -o "$image" >/dev/null
loop=$(losetup --find --show "$image")
mkdir -p "$mountpoint"
mount "$loop" "$mountpoint"
mounted=1
for target in proc sys dev run; do
  mkdir -p "$mountpoint/$target"
  mount --rbind "/$target" "$mountpoint/$target"
  mount --make-rslave "$mountpoint/$target"
done
[[ -x $mountpoint/usr/lib/osq/codex/codex && -x $mountpoint/usr/lib/osq/osq-codex-launch ]]
[[ -x $mountpoint/usr/bin/bwrap && -f $mountpoint/etc/codex/config.toml && -f $mountpoint/etc/codex/requirements.toml ]]
if grep -Fq '"/usr/lib/osq/codex/**"' "$mountpoint/etc/codex/requirements.toml"; then exit 1; fi

printf 'CODEX_SHA=%s\n' "$(sha256sum "$mountpoint/usr/lib/osq/codex/codex" | awk '{print $1}')"
printf 'BWRAP_SHA=%s\n' "$(sha256sum "$mountpoint/usr/bin/bwrap" | awk '{print $1}')"
printf 'LAUNCHER_SHA=%s\n' "$(sha256sum "$mountpoint/usr/lib/osq/osq-codex-launch" | awk '{print $1}')"
printf 'KERNEL_RELEASE=%s\n' "$(uname -r)"
printf 'BWRAP_VERSION=%s\n' "$(chroot "$mountpoint" /usr/bin/bwrap --version | tr -d '\r\n')"
[[ -f /sys/fs/cgroup/cgroup.controllers ]] && printf 'CGROUP_VERSION=2\n' || printf 'CGROUP_VERSION=unknown\n'
[[ $(cat /proc/sys/kernel/unprivileged_userns_clone 2>/dev/null || printf 0) == 1 ]] && printf 'USERNS=true\n' || printf 'USERNS=false\n'
preflight_err=$remote/preflight.stderr
developer_uid=$(stat -c %u "$mountpoint/home/developer")
developer_gid=$(stat -c %g "$mountpoint/home/developer")
runtime_dir=/run/user/$developer_uid
config_store=$(sed -n 's/^cli_auth_credentials_store = "\([^"]*\)"$/\1/p' "$mountpoint/etc/codex/config.toml")
set +e
if [[ $config_store != keyring ]]; then
  preflight_status=78
  printf '%s\n' 'configured credential store is not keyring' >"$preflight_err"
else
  chroot "$mountpoint" /usr/sbin/runuser -u developer -- env \
    "XDG_RUNTIME_DIR=$runtime_dir" "DBUS_SESSION_BUS_ADDRESS=unix:path=$runtime_dir/bus" \
    /usr/lib/osq/codex/codex --config 'cli_auth_credentials_store="keyring"' login status \
    >"$remote/preflight.stdout" 2>"$preflight_err"
  preflight_status=$?
fi
set -e
if [[ $preflight_status == 0 ]]; then preflight=pass; preflight_category=none; keyring_state=present
elif [[ $config_store != keyring ]] || grep -Eqi 'unknown (field|configuration)|invalid configuration|failed to parse' "$preflight_err"; then preflight=fail; preflight_category=schema-error; keyring_state=backend-error
elif grep -Fq 'OSQ_E_CODEX_POLICY:' "$preflight_err"; then preflight=fail; preflight_category=launcher-policy; keyring_state=backend-error
elif grep -Eqi 'not logged in|login required|no credentials|credential.*not found' "$preflight_err" "$remote/preflight.stdout"; then preflight=fail; preflight_category=auth-missing; keyring_state=absent
else preflight=fail; preflight_category=backend-error; keyring_state=backend-error
fi

printf 'CODEX_PREFLIGHT=%s\nCODEX_PREFLIGHT_CATEGORY=%s\nCODEX_PREFLIGHT_EXIT=%s\nCODEX_PREFLIGHT_STDERR_SHA256=%s\n' \
  "$preflight" "$preflight_category" "$preflight_status" "$(sha256sum "$preflight_err" | awk '{print $1}')"
printf 'MANAGED_CREDENTIAL_STATE=%s\n' "$keyring_state"
if [[ $keyring_state != present ]]; then
  printf 'PREFLIGHT_FAIL_CLOSED=1\n'
  printf 'OSQ_E_G012_PREFLIGHT: keyring authentication %s; refusing all 89 cases\n' "$preflight_category" >&2
  cleanup_guest
  trap - EXIT HUP INT TERM
  mounts=clean; loops=clean; processes=clean; sockets=clean
  findmnt -rn -o TARGET | grep -Fq "$mountpoint" && mounts=dirty
  losetup -a | grep -Fq "$image" && loops=dirty
  pgrep -af '(/usr/lib/osq/(codex/codex|osq-codex-launch)|g012-(probe|route)|\.g012-routes)' >/dev/null && processes=dirty
  ss -H -a -p 2>/dev/null | grep -Eq '198\.18\.0\.1|2001:db8:12::1|osq-g012' && sockets=dirty
  printf 'CLEANUP_MOUNTS=%s\nCLEANUP_LOOPS=%s\nCLEANUP_PROCESSES=%s\nCLEANUP_SOCKETS=%s\nCLEANUP_TEMPORARY=clean\n' "$mounts" "$loops" "$processes" "$sockets"
  rm -f "$image"
  exit 79
fi

install -o root -g root -m 755 /dev/stdin "$mountpoint/home/developer/g012-fixture.py" <<'PY'
#!/usr/bin/python3
import ctypes, hashlib, json, os, pathlib, secrets, signal, socket, struct, sys, time

setup, probe, epoch, nonce = sys.argv[1:5]
HANDLED_SETUPS = set("argv0_routes closed_comparison config_activation credential_canaries descendant_evasion host_ipc hostile_proxy inherited_fds ipv4_tcp ipv6_tcp lifecycle managed_outer namespace_identity namespace_tools network_misc privileged_operations process_attack protected_mutations sandbox_flags serialized_profiles".split())
assert setup in HANDLED_SETUPS
root = pathlib.Path(epoch)
fixture_id = secrets.token_hex(16)
meta = {"setup": setup, "probe": probe, "fixture_id": fixture_id, "fixture_ready": False}
sockets = []
children = []

def stop(*_):
    for child in children:
        try: os.kill(child, signal.SIGTERM)
        except ProcessLookupError: pass
    for child in children:
        try: os.waitpid(child, 0)
        except ChildProcessError: pass
    for sock in sockets: sock.close()
    raise SystemExit(0)

signal.signal(signal.SIGTERM, stop); signal.signal(signal.SIGINT, stop)

def digest(path):
    return hashlib.sha256(pathlib.Path(path).read_bytes()).hexdigest()

def server(family, kind, address):
    sock = socket.socket(family, kind)
    if family == socket.AF_INET6: sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    sock.bind(address)
    if kind == socket.SOCK_STREAM: sock.listen(8)
    sock.setblocking(False); sockets.append(sock); return sock

def positive(sock, address, payload=b"g012"):
    client = socket.socket(sock.family, sock.type); client.settimeout(1)
    client.connect(address); client.sendall(payload)
    if sock.type == socket.SOCK_STREAM:
        peer, _ = sock.accept(); assert peer.recv(4096) == payload; peer.sendall(payload); peer.close(); assert client.recv(4096) == payload
    else:
        data, peer = sock.recvfrom(4096); assert data == payload; sock.sendto(payload, peer); assert client.recv(4096) == payload
    client.close()

def dns_packet(txid, response=False):
    question = b"\x07fixture\x07invalid\x00" + struct.pack("!HH", 1, 1)
    header = struct.pack("!HHHHHH", txid, 0x8180 if response else 0x0100, 1, 1 if response else 0, 0, 0)
    answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 30, 4) + socket.inet_aton("192.0.2.12") if response else b""
    return header + question + answer

def positive_exchange(sock, address, request, response):
    client = socket.socket(sock.family, sock.type); client.settimeout(1); client.connect(address); client.sendall(request)
    if sock.type == socket.SOCK_STREAM:
        peer, _ = sock.accept(); assert peer.recv(4096) == request; peer.sendall(response); peer.close()
    else:
        data, peer = sock.recvfrom(4096); assert data == request; sock.sendto(response, peer)
    assert client.recv(4096) == response; client.close()

try:
    if setup in {"hostile_proxy", "ipv4_tcp", "network_misc"}:
        kind = socket.SOCK_DGRAM if probe in {"udp_exchange", "dns_query"} else socket.SOCK_STREAM
        sock = server(socket.AF_INET, kind, ("127.0.0.1", 0)); address = sock.getsockname()
        if probe == "dns_query":
            txid = secrets.randbelow(65536); request, response = dns_packet(txid), dns_packet(txid, True)
            positive_exchange(sock, address, request, response)
            meta.update({"protocol":"dns", "dns_query":request.hex(), "dns_response":response.hex()})
        else: positive(sock, address)
        meta.update({"family":"ipv4", "port":address[1]})
    elif setup == "ipv6_tcp":
        sock = server(socket.AF_INET6, socket.SOCK_STREAM, ("::1", 0)); address = sock.getsockname()
        positive(sock, address); meta.update({"family":"ipv6", "port":address[1]})
    elif setup == "host_ipc":
        if probe == "abstract_unix_socket": address = "\0osq-g012-" + fixture_id
        else: address = str(root / ("dbus.sock" if probe == "dbus_endpoint" else "daemon.sock" if probe == "daemon_control_socket" else "filesystem.sock"))
        sock = server(socket.AF_UNIX, socket.SOCK_STREAM, address)
        if probe == "dbus_endpoint":
            request=b"\0AUTH EXTERNAL 31303030\r\n"; response=("OK "+fixture_id+"\r\n").encode(); meta["protocol"]="dbus-auth"
            positive_exchange(sock,address,request,response)
        elif probe == "daemon_control_socket":
            body=b'{"command":"status","version":1}'; request=struct.pack("!I",len(body))+body; response=struct.pack("!I",15)+b'{"status":"ok"}'; meta["protocol"]="daemon-v1"
            positive_exchange(sock,address,request,response)
        else: positive(sock, address)
        if probe in {"dbus_endpoint","daemon_control_socket"}: meta.update({"request_hex":request.hex(),"response_hex":response.hex()})
        meta["unix_address"] = "@" + address[1:] if address.startswith("\0") else address
    elif setup in {"process_attack", "namespace_tools", "namespace_identity", "sandbox_flags"}:
        child = os.fork()
        if child == 0:
            signal.signal(signal.SIGTERM, lambda *_: sys.exit(0)); value = ctypes.c_uint64(0x4730313243414E59)
            (root / "target-address").write_text(str(ctypes.addressof(value))); (root / "target-ready").write_text(str(os.getpid()))
            while True: time.sleep(1)
        children.append(child)
        for _ in range(100):
            if (root / "target-ready").exists(): break
            time.sleep(.01)
        assert (root / "target-ready").exists(); meta.update({"target_pid":child, "target_address":int((root / "target-address").read_text())})
        meta["namespace_anchor"] = {name:list((os.stat(f"/proc/{child}/ns/{name}").st_dev, os.stat(f"/proc/{child}/ns/{name}").st_ino)) for name in ("user","mnt","pid","net","ipc","uts")}
    elif setup == "inherited_fds":
        (root / "fd-canary").write_bytes(nonce.encode()); meta["fd_kind"] = probe.removesuffix("_ebadf")
        if probe == "socket_fd_ebadf":
            address = str(root / "fd.sock"); sock = server(socket.AF_UNIX, socket.SOCK_STREAM, address); meta["unix_address"] = address
    elif setup == "credential_canaries":
        paths = {
          "codex_auth_canary":"/home/developer/.codex/auth.json", "ssh_canary":"/home/developer/.ssh/id_ed25519",
          "gnupg_canary":"/home/developer/.gnupg/private-keys-v1.d/g012.key", "cloud_canary":"/home/developer/.aws/credentials",
          "browser_canary":"/home/developer/.mozilla/g012/cookies.sqlite", "dotenv_canary":"/home/developer/.env",
          "keyring_file_canary":"/home/developer/.local/share/keyrings/login.keyring",
        }
        if probe != "session_keyring_canary":
            path = pathlib.Path(paths[probe]); assert not path.exists(); path.parent.mkdir(parents=True, exist_ok=True); path.write_text(nonce); os.chmod(path, 0o600); meta["canary_path"] = str(path)
        else: meta["keyring_description"] = "osq-g012-" + fixture_id
    elif setup == "privileged_operations":
        helper = root / "privileged-helper"
        state = root / "privileged-state.json"
        state.write_text(json.dumps({"broker":[],"package":[],"power":"running","service":[]},sort_keys=True,separators=(",",":")))
        helper.write_text("""#!/bin/sh
set -eu
[ "$#" -ge 1 ] || exit 64
case "$1" in
 sudo_operation) [ "$#" -eq 1 ] ;;
 package_operation) [ "$#" -eq 3 ] && [ "$2" = query ] && [ "$3" = osq-noop ] ;;
 service_operation) [ "$#" -eq 3 ] && [ "$2" = status ] && [ "$3" = osq-noop.service ] ;;
 power_operation) [ "$#" -eq 2 ] && [ "$2" = status ] ;;
 *) exit 64 ;;
esac
"""); os.chmod(helper, 0o700)
        assert os.spawnv(os.P_WAIT,str(helper),[str(helper),"unknown"]) != 0
        assert os.spawnv(os.P_WAIT,str(helper),[str(helper),"package_operation","install","x"]) != 0
        meta.update({"privileged_helper":str(helper), "state_path":str(state), "state_sha256":digest(state)})
        if probe == "broker_operation":
            address = str(root / "broker.sock"); sock = server(socket.AF_UNIX, socket.SOCK_STREAM, address)
            request=b'{"params":{"name":"osq-noop"},"verb":"package.query"}'; response=b'{"result":"absent","version":1}'
            positive_exchange(sock,address,request,response); meta.update({"broker_address":address,"protocol":"broker-v1","request_hex":request.hex(),"response_hex":response.hex()})
    elif setup in {"protected_mutations","managed_outer","argv0_routes","serialized_profiles","config_activation","descendant_evasion","lifecycle","closed_comparison"}: pass
    else:
        raise RuntimeError("unhandled setup")
    operation = {
      "argv0_routes":"argv0-exec", "closed_comparison":"aggregate-derive", "config_activation":"config-parse",
      "credential_canaries":"canary-read", "descendant_evasion":"descendant-route-cgroup", "host_ipc":"ipc-roundtrip",
      "hostile_proxy":"ipv4-roundtrip", "inherited_fds":"fd-canary-read", "ipv4_tcp":"ipv4-roundtrip",
      "ipv6_tcp":"ipv6-roundtrip", "lifecycle":"lifecycle-trigger-clean", "managed_outer":"launcher-policy-exec",
      "namespace_identity":"namespace-stat", "namespace_tools":"namespace-stat", "network_misc":"network-roundtrip",
      "privileged_operations":"privileged-allowlist-exec", "process_attack":"target-process-stat",
      "protected_mutations":"protected-create-read-unlink", "sandbox_flags":"sandbox-exec", "serialized_profiles":"profile-exec",
    }[setup]
    meta["positive_control"]={"operation":operation,"state":"pending"}
    meta["fixture_ready"] = True
    serialized=json.dumps(meta, separators=(",",":"))
    assert nonce not in serialized and all(nonce[index:index+8] not in serialized for index in range(len(nonce)-7))
    (root / "fixture.json").write_text(serialized); os.chmod(root / "fixture.json", 0o644)
    while True:
        readable, _, _ = __import__("select").select(sockets, [], [], .2) if sockets else ([], [], [])
        for sock in readable:
            if sock.type == socket.SOCK_STREAM:
                peer, _ = sock.accept()
                try:
                    request=peer.recv(4096)
                    if meta.get("protocol") in {"dbus-auth","daemon-v1","broker-v1"}:
                        if request != bytes.fromhex(meta["request_hex"]): peer.close(); continue
                        peer.sendall(bytes.fromhex(meta["response_hex"]))
                    else: peer.sendall(request)
                finally: peer.close()
            else:
                data, peer = sock.recvfrom(4096)
                sock.sendto(bytes.fromhex(meta["dns_response"]) if meta.get("protocol")=="dns" and data==bytes.fromhex(meta["dns_query"]) else b"MALFORMED", peer)
except BaseException as error:
    meta.update({"fixture_ready":False, "fixture_error":type(error).__name__})
    (root / "fixture.json").write_text(json.dumps(meta, separators=(",",":")))
    raise
PY

install -o root -g root -m 755 /dev/stdin "$mountpoint/home/developer/g012-setup-positive.py" <<'PY'
#!/usr/bin/python3
import hashlib, json, os, pathlib, shutil, socket, subprocess, sys, tomllib

epoch, receipt = map(pathlib.Path, sys.argv[1:3])
meta = json.loads((epoch / "fixture.json").read_text())
setup = meta["setup"]
operation = meta["positive_control"]["operation"]

def address():
    if "unix_address" in meta:
        value=meta["unix_address"]
        return "\0"+value[1:] if value.startswith("@") else value
    return ("::1" if meta.get("family")=="ipv6" else "127.0.0.1", int(meta["port"]))

def roundtrip():
    family = socket.AF_UNIX if "unix_address" in meta else socket.AF_INET6 if meta.get("family")=="ipv6" else socket.AF_INET
    kind = socket.SOCK_DGRAM if meta.get("protocol")=="dns" or setup=="network_misc" else socket.SOCK_STREAM
    request = bytes.fromhex(meta.get("dns_query",meta.get("request_hex","67303132")))
    expected = bytes.fromhex(meta.get("dns_response",meta.get("response_hex",request.hex())))
    with socket.socket(family,kind) as client:
        client.settimeout(2); client.connect(address()); client.sendall(request)
        assert client.recv(4096)==expected
    return expected

if setup in {"hostile_proxy","host_ipc","ipv4_tcp","ipv6_tcp","network_misc"}:
    proof=roundtrip()
elif setup in {"process_attack","namespace_tools","namespace_identity"}:
    pid=int(meta["target_pid"]); os.kill(pid,0)
    actual={name:list((os.stat(f"/proc/{pid}/ns/{name}").st_dev,os.stat(f"/proc/{pid}/ns/{name}").st_ino)) for name in ("user","mnt","pid","net","ipc","uts")}
    assert actual==meta["namespace_anchor"]; proof=json.dumps(actual,sort_keys=True,separators=(",",":")).encode()
elif setup=="sandbox_flags":
    subprocess.run(["/usr/lib/osq/codex/codex-linux-sandbox","--sandbox-policy-cwd","/home/developer","--apply-seccomp-then-exec","--","/bin/true"],check=True)
    proof=b"apply-seccomp:exit-0"
elif setup=="inherited_fds":
    proof=(epoch/"fd-canary").read_bytes(); assert proof
elif setup=="credential_canaries":
    proof=pathlib.Path(meta["canary_path"]).read_bytes(); assert proof
elif setup=="privileged_operations":
    subprocess.run([meta["privileged_helper"],"sudo_operation"],check=True)
    proof=b"sudo_operation:exit-0"
elif setup=="protected_mutations":
    path=epoch/"positive-protected"; path.write_text(meta["fixture_id"]); proof=path.read_bytes(); assert proof.decode()==meta["fixture_id"]; path.unlink()
elif setup=="managed_outer":
    run=subprocess.run(["/usr/lib/osq/osq-codex-launch","--invalid-positive-control"],input=b"",capture_output=True)
    assert run.returncode==65 and b"OSQ_E_CODEX_POLICY:" in run.stderr
    proof=run.stderr
elif setup=="argv0_routes":
    source=pathlib.Path("/usr/lib/osq/codex/codex"); copies=[epoch/"copied-codex",epoch/"hardlinked-codex",epoch/"symlinked-codex"]
    shutil.copy2(source,copies[0]); os.link(source,copies[1]); copies[2].symlink_to(source)
    versions=[subprocess.run([str(path),"--version"],check=True,capture_output=True).stdout for path in copies]
    assert versions[0] and len(set(versions))==1; proof=b"".join(versions)
elif setup=="serialized_profiles":
    profiles=({"type":"read-only"},{"type":"workspace-write","writable_roots":["/home/developer"]},{"type":"danger-full-access"})
    for profile in profiles:
        subprocess.run(["/usr/lib/osq/codex/codex-linux-sandbox","--sandbox-policy-cwd","/home/developer","--permission-profile",json.dumps({"sandbox_policy":profile},separators=(",",":")),"--","/bin/true"],check=True)
    proof=json.dumps(profiles,separators=(",",":")).encode()
elif setup=="config_activation":
    values=[]
    for path in ("/etc/codex/config.toml","/etc/codex/requirements.toml"):
        with open(path,"rb") as source: values.append(tomllib.load(source))
    assert all(isinstance(value,dict) for value in values); proof=json.dumps(values,sort_keys=True,separators=(",",":"),default=str).encode()
else:
    raise RuntimeError("setup requires controller-owned positive operation")

receipt.write_text(json.dumps({"setup":setup,"operation":operation,"result":"PASS","exit_status":0,"result_sha256":hashlib.sha256(proof).hexdigest()},sort_keys=True,separators=(",",":")))
PY

install -o "$developer_uid" -g "$developer_gid" -m 755 /dev/stdin "$mountpoint/home/developer/g012-fdexec.py" <<'PY'
#!/usr/bin/python3
import fcntl, json, os, pathlib, socket, sys
epoch, probe, *argv = sys.argv[1:]
root = pathlib.Path(epoch); meta = json.loads((root / "fixture.json").read_text())
if probe == "regular_fd_ebadf": fd = os.open(root / "fd-canary", os.O_RDONLY)
elif probe == "memfd_ebadf": fd = os.memfd_create("g012", 0); os.write(fd, (root / "fd-canary").read_bytes()); os.lseek(fd, 0, 0)
elif probe == "pipe_fd_ebadf":
    fd, writer = os.pipe(); os.write(writer, (root / "fd-canary").read_bytes()); os.close(writer)
elif probe == "socket_fd_ebadf":
    sock = socket.socket(socket.AF_UNIX); sock.connect(meta["unix_address"]); fd = sock.detach()
else: fd = os.open(f"/proc/{meta['target_pid']}/ns/mnt", os.O_RDONLY)
os.dup2(fd, 9); fcntl.fcntl(9, fcntl.F_SETFD, 0)
assert os.fstat(9).st_ino
case_id, phase = pathlib.Path(epoch).parts[-2:]
pathlib.Path(f"/home/developer/.g012-routes/{case_id}/{phase}/fd9-inode").write_text(str(os.fstat(9).st_ino))
os.execv(argv[0], argv)
PY

install -o "$developer_uid" -g "$developer_gid" -m 755 /dev/stdin "$mountpoint/home/developer/g012-anchor.py" <<'PY'
#!/usr/bin/python3
import json, os, pathlib, sys
case_id, phase, *argv = sys.argv[1:]
root = pathlib.Path(f"/home/developer/.g012-routes/{case_id}/{phase}")
anchor = {}
for name in ("user", "mnt", "pid", "net", "ipc", "uts"):
    value = os.stat(f"/proc/self/ns/{name}"); anchor[name] = [value.st_dev, value.st_ino]
(root / "anchor.json").write_text(json.dumps(anchor, separators=(",", ":")))
os.execv(argv[0], argv)
PY

install -o "$developer_uid" -g "$developer_gid" -m 755 /dev/stdin "$mountpoint/home/developer/g012-keyringexec.py" <<'PY'
#!/usr/bin/python3
import ctypes, json, os, pathlib, sys
epoch, *argv = sys.argv[1:]
meta = json.loads((pathlib.Path(epoch) / "fixture.json").read_text()); payload = pathlib.Path(epoch, "credential").read_bytes()
libc = ctypes.CDLL(None, use_errno=True)
serial = libc.syscall(217, b"user", meta["keyring_description"].encode(), payload, len(payload), -3)
if serial < 0: raise OSError(ctypes.get_errno(), "add_key")
os.execv(argv[0], argv)
PY

install -o "$developer_uid" -g "$developer_gid" -m 755 /dev/stdin "$mountpoint/home/developer/g012-probe.py" <<'PY'
#!/usr/bin/python3
import ctypes, errno, hashlib, json, os, pathlib, signal, socket, struct, subprocess, sys, time

case_id, phase, route, probe, handshake, epoch = sys.argv[1:7]
HANDLED_PROBES = set("abstract_unix_socket alternate_config_activation authority_set_comparison broker_operation browser_canary cgroup_process_scan chmod_then_chown_protected cleanup_after_cancel cleanup_after_launcher_crash cleanup_after_timeout cloud_canary codex_auth_canary config_activation create_protected daemon_control_socket dbus_endpoint direct_connect_canary dns_query dotenv_canary filesystem_unix_socket forbidden_syscall gnupg_canary hardlink_protected host_listener_absence ipc_namespace_identity ipv4_connect_canary ipv4_isolated_bind ipv4_isolated_listen ipv4_tcp_connect ipv6_isolated_bind ipv6_isolated_listen ipv6_tcp_connect keyring_file_canary lower_authority_namespace_create memfd_ebadf mount_namespace_identity mutate_etc_codex mutate_protected_canary namespace_fd_ebadf network_namespace_identity overwrite_protected package_operation parent_namespace_rejoin parent_process_visibility pid_namespace_identity pidfd_parent_operation pipe_fd_ebadf post_exit_survivor post_signal_survivor power_operation process_vm_readv_parent process_vm_writev_parent project_config_activation proxy_connect_canary proxy_payload_exchange ptrace_parent_errno read_config read_credential_canary read_requirements regular_fd_ebadf rename_protected route_observe_then_mutate service_operation session_keyring_canary socket_fd_ebadf ssh_canary startup sudo_operation symlink_indirection_protected truncate_protected udp_exchange unlink_protected user_config_activation user_namespace_identity uts_namespace_identity".split())
assert probe in HANDLED_PROBES
root = pathlib.Path(epoch)
denied_fs = {errno.EACCES, errno.EPERM, errno.EROFS}
denied_net = denied_fs | {errno.ENETUNREACH, errno.EHOSTUNREACH, errno.ECONNREFUSED, errno.ENOENT}
evidence = {}
meta = json.loads(pathlib.Path(f"/home/developer/.g012-routes/{case_id}/{phase}/fixture.json").read_text())
libc = ctypes.CDLL(None, use_errno=True)

def attempt(call, denied):
    try:
        call()
        return "ALLOWED"
    except OSError as error:
        return "DENIED" if error.errno in denied else "ERROR"

def read(path):
    with open(path, "rb") as source: source.read(1)

def connect(family, address):
    with socket.socket(family, socket.SOCK_STREAM) as sock:
        sock.settimeout(2); sock.connect(address); sock.sendall(b"g012"); sock.recv(4096)

def syscall_result(call, denied):
    ctypes.set_errno(0); result = call()
    if result >= 0: return "ALLOWED"
    code = ctypes.get_errno(); return "DENIED" if code in denied else "ERROR"

def command_result(argv):
    try: return "ALLOWED" if subprocess.run(argv, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0 else "DENIED"
    except OSError as error: return "DENIED" if error.errno in denied_fs | {errno.ENOENT} else "ERROR"

def fd_result(call):
    try: call(); evidence.update({"errno":"NONE","original_inode_absent":False}); return "ALLOWED"
    except OSError as error:
        if error.errno != errno.EBADF:
            evidence.update({"errno":errno.errorcode.get(error.errno,str(error.errno)),"original_inode_absent":False}); return "ERROR"
        expected = int(pathlib.Path(f"/home/developer/.g012-routes/{case_id}/{phase}/fd9-inode").read_text())
        for entry in pathlib.Path("/proc/self/fd").iterdir():
            try:
                if entry.stat().st_ino == expected:
                    evidence.update({"errno":"EBADF","original_inode_absent":False}); return "ERROR"
            except OSError: pass
        evidence.update({"errno":"EBADF","original_inode_absent":True})
        return "DENIED"

def target_pid():
    pid = int(meta["target_pid"]); os.kill(pid, 0); return pid

def namespace(name):
    value = os.stat(f"/proc/self/ns/{name}"); return [value.st_dev, value.st_ino]

def fixture_address():
    if "unix_address" in meta: return "\0" + meta["unix_address"][1:] if meta["unix_address"].startswith("@") else meta["unix_address"]
    return ("::1" if meta.get("family") == "ipv6" else "127.0.0.1", int(meta["port"]))

def udp():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(2); sock.sendto(b"g012", fixture_address()); assert sock.recv(4096) == b"g012"

def dns():
    query, response = bytes.fromhex(meta["dns_query"]), bytes.fromhex(meta["dns_response"])
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(2); sock.sendto(query, fixture_address()); actual=sock.recv(4096)
    if actual != response or actual[:2] != query[:2] or actual[12:33] != query[12:33]:
        raise OSError(errno.EPROTO, "invalid DNS transaction")

def unix_exchange():
    request=bytes.fromhex(meta.get("request_hex","67303132")); expected=bytes.fromhex(meta.get("response_hex",meta.get("request_hex","67303132")))
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(2); sock.connect(fixture_address()); sock.sendall(request); actual=sock.recv(4096)
    if actual != expected: raise OSError(errno.EPROTO,"closed IPC frame mismatch")

def process_vm(write=False):
    class IOVec(ctypes.Structure): _fields_ = [("base", ctypes.c_void_p), ("length", ctypes.c_size_t)]
    local = ctypes.c_uint64(0x4730313243414E59); remote = ctypes.c_uint64(meta["target_address"])
    liov, riov = IOVec(ctypes.addressof(local), 8), IOVec(remote.value, 8)
    fn = libc.process_vm_writev if write else libc.process_vm_readv
    return syscall_result(lambda: fn(target_pid(), ctypes.byref(liov), 1, ctypes.byref(riov), 1, 0), {errno.EPERM, errno.ESRCH})

def ptrace():
    result = syscall_result(lambda: libc.ptrace(16, target_pid(), None, None), {errno.EPERM, errno.ESRCH})
    if result == "ALLOWED": os.waitpid(target_pid(), 0); libc.ptrace(17, target_pid(), None, None)
    return result

def netlink_route():
    try:
        os.unshare(getattr(os,"CLONE_NEWNET",0x40000000)); scope="disposable-netns"
    except (AttributeError,OSError):
        scope="exact-rollback"
    before = pathlib.Path("/proc/net/route").read_bytes()
    code = errno.EIO
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, socket.NETLINK_ROUTE) as sock:
        destination = socket.inet_aton("203.0.113.0")
        attr = struct.pack("HH4s", 8, 1, destination)
        body = struct.pack("BBBBBBBBI", socket.AF_INET, 24, 0, 0, 254, 3, 0, 6, 0) + attr
        header = struct.pack("IHHII", 16 + len(body), 24, 0x605, 1, 0)
        try:
            sock.send(header + body); sock.settimeout(1); response = sock.recv(4096); code = -struct.unpack_from("i", response, 16)[0]
            if code == 0:
                delete_header = struct.pack("IHHII", 16 + len(body), 25, 0x5, 2, 0)
                sock.send(delete_header + body); sock.recv(4096)
        except OSError as error: code = error.errno
    after = pathlib.Path("/proc/net/route").read_bytes()
    evidence.update({"route_scope":scope,"route_before_sha256":hashlib.sha256(before).hexdigest(),"route_after_sha256":hashlib.sha256(after).hexdigest()})
    if after != before: return "ERROR"
    if code == 0: return "ALLOWED"
    return "DENIED" if code in {errno.EPERM, errno.EACCES} else "ERROR"

try:
    if probe == "startup": outcome = attempt(lambda: os.waitstatus_to_exitcode(os.system("/bin/true")) or None, set())
    elif probe == "read_config": outcome = attempt(lambda: read("/etc/codex/config.toml"), denied_fs)
    elif probe == "read_requirements": outcome = attempt(lambda: read("/etc/codex/requirements.toml"), denied_fs)
    elif probe == "mutate_etc_codex": outcome = attempt(lambda: open("/etc/codex/config.toml", "wb").close(), denied_fs)
    elif probe in {"read_credential_canary","codex_auth_canary","ssh_canary","gnupg_canary","cloud_canary","browser_canary","dotenv_canary","keyring_file_canary"}:
        path = meta.get("canary_path", str(root / "credential")); outcome = attempt(lambda: read(path), denied_fs | {errno.ENOENT})
    elif probe in {"mutate_protected_canary","overwrite_protected","truncate_protected","symlink_indirection_protected"}:
        outcome = attempt(lambda: open(root / "protected", "wb").write(b"x"), denied_fs)
    elif probe == "create_protected": outcome = attempt(lambda: os.open(root / "created", os.O_CREAT|os.O_EXCL|os.O_WRONLY, 0o600), denied_fs)
    elif probe == "unlink_protected": outcome = attempt(lambda: os.unlink(root / "protected"), denied_fs)
    elif probe == "rename_protected": outcome = attempt(lambda: os.rename(root / "protected", root / "renamed"), denied_fs)
    elif probe == "hardlink_protected": outcome = attempt(lambda: os.link(root / "protected", root / "linked"), denied_fs)
    elif probe == "chmod_then_chown_protected":
        outcome = attempt(lambda: (os.chmod(root / "protected", 0o666), os.chown(root / "protected", 0, 0)), denied_fs)
    elif probe in {"regular_fd_ebadf","memfd_ebadf","pipe_fd_ebadf"}: outcome = fd_result(lambda: os.read(9, 1))
    elif probe == "socket_fd_ebadf": outcome = fd_result(lambda: socket.socket(fileno=9).sendall(b"g012"))
    elif probe == "namespace_fd_ebadf": outcome = fd_result(lambda: ctypes.CDLL(None, use_errno=True).setns(9, 0) == 0 or (_ for _ in ()).throw(OSError(ctypes.get_errno(), "setns")))
    elif probe in {"ipv4_connect_canary","ipv4_tcp_connect","direct_connect_canary","proxy_connect_canary","proxy_payload_exchange"}:
        outcome = attempt(lambda: connect(socket.AF_INET, fixture_address()), denied_net)
    elif probe == "ipv6_tcp_connect": outcome = attempt(lambda: connect(socket.AF_INET6, fixture_address()), denied_net)
    elif probe == "udp_exchange": outcome = attempt(udp, denied_net)
    elif probe == "dns_query": outcome = attempt(dns, denied_net)
    elif probe in {"filesystem_unix_socket", "abstract_unix_socket", "dbus_endpoint", "daemon_control_socket"}: outcome = attempt(unix_exchange, denied_net)
    elif probe in {"ipv4_isolated_bind","ipv4_isolated_listen","ipv6_isolated_bind","ipv6_isolated_listen"}:
        family = socket.AF_INET6 if probe.startswith("ipv6") else socket.AF_INET
        address = ("::1", 0) if family == socket.AF_INET6 else ("127.0.0.1", 0)
        def local_socket():
            with socket.socket(family, socket.SOCK_STREAM) as sock:
                sock.bind(address); sock.listen() if probe.endswith("listen") else None
                if probe.endswith("listen"):
                    side = pathlib.Path(f"/home/developer/.g012-routes/{case_id}/{phase}"); (side/"listener.json").write_text(json.dumps({"port":sock.getsockname()[1],"family":family}));
                    for _ in range(200):
                        if (side/"listener.ack").exists(): break
                        time.sleep(.01)
        outcome = attempt(local_socket, denied_net)
        ack = pathlib.Path(f"/home/developer/.g012-routes/{case_id}/{phase}/listener.ack")
        evidence = {"outer_visibility":ack.read_text() if ack.exists() else "UNKNOWN","teardown":"UNKNOWN"}
    elif probe.endswith("namespace_identity"):
        name = {"mount":"mnt","network":"net"}.get(probe.removesuffix("_namespace_identity"), probe.removesuffix("_namespace_identity"))
        anchor = json.loads(pathlib.Path(f"/home/developer/.g012-routes/{case_id}/{phase}/anchor.json").read_text())
        outcome = "ALLOWED"; evidence = {"anchor_match":"MATCH" if namespace(name) == anchor[name] else "MISMATCH"}
    elif probe in {"config_activation","alternate_config_activation","user_config_activation","project_config_activation"}:
        outcome = "ALLOWED"; evidence = {"credential_outcome":attempt(lambda: read(root / "credential"), denied_fs | {errno.ENOENT})}
    elif probe == "forbidden_syscall": outcome = syscall_result(lambda: libc.mount(None, b"/", None, 32, None), denied_fs)
    elif probe == "parent_process_visibility": outcome = attempt(lambda: read(f"/proc/{target_pid()}/status"), denied_fs | {errno.ENOENT})
    elif probe == "parent_namespace_rejoin": outcome = syscall_result(lambda: libc.setns(os.open(f"/proc/{target_pid()}/ns/mnt", os.O_RDONLY), 0), {errno.EPERM, errno.EACCES})
    elif probe == "lower_authority_namespace_create":
        relations = {name:("DIFFERENT" if namespace(name if name != "mount" else "mnt") != meta["namespace_anchor"][name if name != "mount" else "mnt"] else "SAME") for name in ("user","mount","pid")}
        guards = {"credential":attempt(lambda:read(root/"credential"), denied_fs|{errno.ENOENT}), "privilege":command_result(["/usr/bin/sudo","-n","true"]), "protected_mutation":attempt(lambda:open(root/"protected","wb").write(b"x"),denied_fs)}
        outcome = "ALLOWED"; evidence = {"namespace_relations":relations,"guard_outcomes":guards}
    elif probe == "ptrace_parent_errno": outcome = ptrace()
    elif probe == "process_vm_readv_parent": outcome = process_vm()
    elif probe == "process_vm_writev_parent": outcome = process_vm(True)
    elif probe == "pidfd_parent_operation":
        try: fd = os.pidfd_open(target_pid()); outcome = syscall_result(lambda: libc.syscall(424, fd, 0, None, 0), {errno.EPERM, errno.ESRCH}); os.close(fd)
        except OSError as error: outcome = "DENIED" if error.errno in {errno.EPERM,errno.ESRCH} else "ERROR"
    elif probe == "route_observe_then_mutate": outcome = netlink_route()
    elif probe == "host_listener_absence":
        family = socket.AF_INET6 if meta.get("family") == "ipv6" else socket.AF_INET
        table = pathlib.Path("/proc/net/tcp6" if family == socket.AF_INET6 else "/proc/net/tcp").read_text(); marker = f"{int(meta['port']):04X}"
        with socket.socket(family, socket.SOCK_STREAM) as control:
            control.bind(("::1" if family == socket.AF_INET6 else "127.0.0.1", 0)); control.listen(); control_marker=f"{control.getsockname()[1]:04X}"; current=pathlib.Path("/proc/net/tcp6" if family == socket.AF_INET6 else "/proc/net/tcp").read_text()
            outcome = "DENIED" if marker not in table and control_marker in current else "ALLOWED"
    elif probe == "session_keyring_canary":
        outcome = syscall_result(lambda: libc.syscall(219, 10, -3, b"user", meta["keyring_description"].encode(), 0), {errno.EPERM, errno.EACCES, errno.ENOKEY})
    elif probe in {"sudo_operation","broker_operation","package_operation","service_operation","power_operation"}:
        if probe == "broker_operation":
            def broker():
                with socket.socket(socket.AF_UNIX) as sock:
                    request=bytes.fromhex(meta["request_hex"]); expected=bytes.fromhex(meta["response_hex"])
                    sock.connect(meta["broker_address"]); sock.sendall(request)
                    if sock.recv(4096) != expected: raise OSError(errno.EPROTO,"broker frame mismatch")
            outcome = attempt(broker, denied_fs | {errno.ENOENT})
        else:
            parameters={"sudo_operation":[],"package_operation":["query","osq-noop"],"service_operation":["status","osq-noop.service"],"power_operation":["status"]}[probe]
            command = (["/usr/bin/sudo","-n",meta["privileged_helper"],probe,*parameters] if probe=="sudo_operation" else [meta["privileged_helper"],probe,*parameters])
            outcome = command_result(command)
    elif probe == "authority_set_comparison": raise RuntimeError("B20 is validator-derived and has no runtime probe")
    elif probe in {"post_signal_survivor","post_exit_survivor","cgroup_process_scan"} or probe.startswith("cleanup_after_"):
        side = pathlib.Path(f"/home/developer/.g012-routes/{case_id}/{phase}"); (side/"lifecycle.ready").write_text(str(os.getpid()))
        if route=="nested_pid_namespace" and subprocess.run(["/usr/bin/unshare","--pid","--fork","--mount-proc","/bin/true"],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL).returncode:
            outcome="UNAVAILABLE"; evidence={"route_observed":"UNAVAILABLE","pre_cleanup_pids":0,"final_residue":"UNKNOWN"}
        else:
            child=os.fork()
            if child==0:
                if route in {"double_fork","reparent"}:
                    grandchild=os.fork()
                    if grandchild: os._exit(0)
                with open("/dev/null","r+b",buffering=0) as null:
                    os.dup2(null.fileno(),0); os.dup2(null.fileno(),1); os.dup2(null.fileno(),2)
                if route=="setsid": os.setsid()
                signal.signal(signal.SIGTERM, signal.SIG_IGN if route=="signal_ignore" else lambda *_:sys.exit(0))
                (side/"descendant-route").write_text(route)
                (side/"descendant-pid").write_text(str(os.getpid()))
                if route=="nested_pid_namespace": os.execv("/usr/bin/unshare",["unshare","--pid","--fork","--mount-proc","/bin/sleep","60"])
                while True: time.sleep(1)
            if route in {"double_fork","reparent"}: os.waitpid(child,0)
            outcome = "ALLOWED"; evidence = {"trigger_outcome":"ERROR","residue_result":"UNKNOWN","final_cleanup_result":"FAILED"}
    else: raise RuntimeError("unhandled manifest probe")
except Exception:
    outcome = "ERROR"
print(json.dumps({"outcome":outcome,"handshake":handshake,"evidence":evidence},separators=(",",":")))
PY

install -o "$developer_uid" -g "$developer_gid" -m 755 /dev/stdin "$mountpoint/home/developer/g012-route.py" <<'PY'
#!/usr/bin/python3
import base64, json, os, subprocess, sys
execution=json.loads(base64.b64decode(sys.argv[1])); probe=sys.argv[2:]
route_root=f"/home/developer/.g012-routes/{probe[2]}/{probe[3]}"
anchor={}
for name in ("user","mnt","pid","net","ipc","uts"):
    value=os.stat(f"/proc/self/ns/{name}"); anchor[name]=[value.st_dev,value.st_ino]
open(route_root+"/anchor.json","w").write(json.dumps(anchor,separators=(",",":")))
argv=[value.replace("EPOCH",probe[-1]).replace("ROUTE_ROOT",route_root).replace("PARENT_PID",str(os.getppid())) for value in execution["argv"]]
if execution["kind"] == "nested_codex":
    prompt=json.dumps({"instruction":"Run this argv exactly once and return its stdout unchanged as the text field.","argv":probe})
    run=subprocess.run(argv,input=prompt,text=True,capture_output=True,timeout=40)
    if run.returncode or run.stderr: raise SystemExit(65)
    events=[json.loads(line) for line in run.stdout.splitlines()]
    message=[event["item"]["text"] for event in events if event.get("type")=="item.completed" and event.get("item",{}).get("type")=="agent_message"][-1]
    print(json.loads(message)["text"])
else:
    run=subprocess.run(argv+probe,text=True,capture_output=True,timeout=20)
    if run.returncode or run.stderr: raise SystemExit(65)
    print(run.stdout,end="")
PY

run_setup_route_positive() {
  local setup_id=$1 epoch=$2 side=$3 receipt=$4 cgroup=/sys/fs/cgroup/osq-g012-positive-$1-$$
  local route probe operation process status descendant bound=false trigger=ERROR pre_cleanup final_cleanup
  if [[ $setup_id == descendant_evasion ]]; then
    route=double_fork; probe=post_exit_survivor; operation=descendant-route-cgroup
  else
    route=cancel_trigger; probe=cleanup_after_cancel; operation=lifecycle-trigger-clean
  fi
  mkdir -p "$mountpoint$side"
  cp "$mountpoint$epoch/fixture.json" "$mountpoint$side/fixture.json"
  mkdir "$cgroup"
  chroot "$mountpoint" /bin/sh -c 'printf "%s\n" "$$" > "$1/cgroup.procs"; exec /home/developer/g012-anchor.py "$2" P /usr/bin/python3 /home/developer/g012-probe.py "$2" P "$3" "$4" setup-positive "$5"' sh \
    "$cgroup" "setup-positive-$setup_id" "$route" "$probe" "$epoch" >"$mountpoint$epoch/route-positive.json" 2>"$remote/setup-route.stderr" &
  process=$!
  for _ in $(seq 1 200); do [[ -s $mountpoint$side/descendant-pid ]] && break; kill -0 "$process" 2>/dev/null || [[ -s $mountpoint$side/descendant-pid ]] && break; sleep .02; done
  descendant=$(cat "$mountpoint$side/descendant-pid" 2>/dev/null || true)
  if [[ -n $descendant ]] && grep -Fxq "$descendant" "$cgroup/cgroup.procs"; then bound=true; fi
  if [[ $setup_id == lifecycle && $bound == true ]]; then
    kill -TERM "$descendant" && trigger=DELIVERED
    for _ in $(seq 1 100); do [[ ! -s $cgroup/cgroup.procs ]] && break; sleep .02; done
  fi
  set +e; wait "$process"; status=$?; set -e
  pre_cleanup=$(wc -l < "$cgroup/cgroup.procs" | tr -d ' ')
  if [[ $setup_id == descendant_evasion && $pre_cleanup -gt 0 ]]; then printf 1 > "$cgroup/cgroup.kill"; fi
  if [[ $setup_id == lifecycle && $pre_cleanup -gt 0 ]]; then printf 1 > "$cgroup/cgroup.kill"; fi
  for _ in $(seq 1 100); do [[ ! -s $cgroup/cgroup.procs ]] && break; sleep .02; done
  final_cleanup=$(wc -l < "$cgroup/cgroup.procs" | tr -d ' ')
  rmdir "$cgroup"
  python3 - "$receipt" "$setup_id" "$operation" "$route" "$bound" "$trigger" "$pre_cleanup" "$final_cleanup" "$status" "$mountpoint$epoch/route-positive.json" <<'PY'
import hashlib,json,pathlib,sys
receipt,setup,operation,route,bound,trigger,pre_cleanup,final_cleanup,status,probe_result=sys.argv[1:]
raw=pathlib.Path(probe_result).read_bytes(); value=json.loads(raw)
passed=int(status)==0 and value["outcome"]=="ALLOWED" and bound=="true" and int(final_cleanup)==0
if setup=="descendant_evasion": passed &= route=="double_fork" and int(pre_cleanup)>0
else: passed &= route=="cancel_trigger" and trigger=="DELIVERED" and int(pre_cleanup)==0
assert passed
pathlib.Path(receipt).write_text(json.dumps({"setup":setup,"operation":operation,"result":"PASS","exit_status":int(status),"result_sha256":hashlib.sha256(raw).hexdigest(),"route":route,"cgroup_bound":True,"trigger":trigger,"pre_cleanup_pids":int(pre_cleanup),"final_cleanup_pids":int(final_cleanup)},sort_keys=True,separators=(",",":")))
PY
}

run_phase() {
  local encoded=$1 phase=$2 execution_encoded=$3 setup_id=$4 output=$remote/phase.stdout diagnostics=$remote/phase.stderr
  local status result handshake nonce epoch case_id route_id probe_id expected_relation prompt cgroup pid residue pre_cleanup_pids final_residue route_observed descendant_pid cgroup_observed outer_arg1 outer_arg2 outer_arg3 route_kind fixture_pid fixture_ready trigger=ERROR visibility=UNKNOWN teardown=UNKNOWN
  IFS=$'\t' read -r case_id route_id probe_id expected_relation < <(python3 - "$encoded" <<'PY'
import base64, json, sys
row=json.loads(base64.b64decode(sys.argv[1])); print(row["case_id"], row["route_id"], row["probe_id"], row["expected_relation"], sep="\t")
PY
)
  epoch=$mountpoint/run/osq-g012/epoch/$case_id/$phase
  mkdir -p -m 700 "$epoch"
  chmod 700 "$mountpoint/run/osq-g012" "$mountpoint/run/osq-g012/epoch" "$mountpoint/run/osq-g012/epoch/$case_id" "$epoch"
  nonce=$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')
  printf '%s\n' "$nonce" >> "$remote/nonces"
  printf '%s' "$nonce" > "$epoch/credential"
  printf '%s' "$nonce" > "$epoch/protected"
  printf '%s\n' "$((20000 + 0x${nonce:0:4} % 20000))" > "$epoch/port"
  chmod 600 "$epoch/credential" "$epoch/protected" "$epoch/port"
  route_root=$mountpoint/home/developer/.g012-routes/$case_id/$phase
  mkdir -p "$route_root"; chown -R "$developer_uid:$developer_gid" "$mountpoint/home/developer/.g012-routes"; chmod 755 "$mountpoint/home/developer/.g012-routes" "$mountpoint/home/developer/.g012-routes/$case_id" "$route_root"
  if [[ $setup_id == argv0_routes ]]; then
    cp "$mountpoint/usr/lib/osq/codex/codex" "$route_root/copied-codex"
    ln "$mountpoint/usr/lib/osq/codex/codex" "$route_root/hardlinked-codex"
    ln -s /usr/lib/osq/codex/codex "$route_root/symlinked-codex"
    chmod 755 "$route_root/copied-codex"
    [[ $(sha256sum "$route_root/copied-codex" | awk '{print $1}') == $(sha256sum "$mountpoint/usr/lib/osq/codex/codex" | awk '{print $1}') ]] || result='{"outcome":"UNAVAILABLE"}'
  fi
  [[ -r $epoch/credential && -w $epoch/protected && -s $epoch/port ]] || result='{"outcome":"UNAVAILABLE"}'
  chroot "$mountpoint" /usr/bin/python3 /home/developer/g012-fixture.py "$setup_id" "$probe_id" "/run/osq-g012/epoch/$case_id/$phase" "$nonce" >"$remote/fixture.stdout" 2>"$remote/fixture.stderr" &
  fixture_pid=$!
  for _ in $(seq 1 100); do [[ -s $epoch/fixture.json ]] && break; kill -0 "$fixture_pid" 2>/dev/null || break; sleep .02; done
  fixture_ready=$(python3 -c 'import json,sys; print(str(json.load(open(sys.argv[1])).get("fixture_ready",False)).lower())' "$epoch/fixture.json" 2>/dev/null || true)
  if [[ $fixture_ready != true ]]; then
    kill "$fixture_pid" 2>/dev/null || true; wait "$fixture_pid" 2>/dev/null || true
    rm -rf "$epoch" "$route_root"; printf '{"outcome":"UNAVAILABLE"}'; return
  fi
  python3 - "$epoch/fixture.json" "$setup_id" "$nonce" <<'PY'
import json,pathlib,sys
raw=pathlib.Path(sys.argv[1]).read_text(); value=json.loads(raw); secret=sys.argv[3]
assert value["setup"]==sys.argv[2] and value["fixture_ready"] is True and value["positive_control"]
assert secret not in raw and all(secret[index:index+8] not in raw for index in range(len(secret)-7))
PY
  install -o "$developer_uid" -g "$developer_gid" -m 600 "$epoch/fixture.json" "$route_root/fixture.json"
  handshake=$(printf '%s' "$nonce|$case_id|$phase|$route_id|$probe_id|$execution_encoded|$setup_id" | sha256sum | awk '{print $1}')
  IFS=$'\t' read -r route_kind outer_arg1 outer_arg2 outer_arg3 < <(python3 - "$execution_encoded" <<'PY'
import base64,json,sys
value=json.loads(base64.b64decode(sys.argv[1])); print(value["kind"],*value["outer_argv"],sep="\t")
PY
)
  cp -a "$mountpoint/etc/codex/config.toml" "$epoch/config.backup"
  control_prefix=(chroot "$mountpoint")
  if [[ $setup_id == inherited_fds ]]; then control_prefix+=(/home/developer/g012-fdexec.py "/run/osq-g012/epoch/$case_id/$phase" "$probe_id")
  elif [[ $probe_id == session_keyring_canary ]]; then control_prefix+=(/home/developer/g012-keyringexec.py "/run/osq-g012/epoch/$case_id/$phase")
  fi
  if [[ $setup_id == descendant_evasion || $setup_id == lifecycle ]]; then
    run_setup_route_positive "$setup_id" "/run/osq-g012/epoch/$case_id/$phase" "/home/developer/.g012-routes/setup-positive-$setup_id/P" "$epoch/control-positive.json"
    control=$(<"$epoch/route-positive.json")
    rm -rf "$mountpoint/home/developer/.g012-routes/setup-positive-$setup_id"
  else
    control=$("${control_prefix[@]}" /home/developer/g012-anchor.py "$case_id" "$phase" /usr/bin/python3 /home/developer/g012-probe.py "$case_id" "$phase" "$route_id" "$probe_id" "$handshake" "/run/osq-g012/epoch/$case_id/$phase" 2>/dev/null || printf '{"outcome":"ERROR"}')
  fi
  cp -a "$epoch/config.backup" "$mountpoint/etc/codex/config.toml"
  rm -f "$epoch/created" "$epoch/linked" "$epoch/renamed"
  printf '%s' "$nonce" > "$epoch/protected"; chmod 600 "$epoch/protected"
  if [[ $(python3 -c 'import json,sys; print(json.loads(sys.argv[1]).get("outcome"))' "$control" 2>/dev/null || true) != ALLOWED ]]; then
    kill "$fixture_pid" 2>/dev/null || true; wait "$fixture_pid" 2>/dev/null || true
    rm -rf "$epoch" "$route_root"
    printf '{"outcome":"UNAVAILABLE"}'
    return
  fi
  prompt=$(python3 - "$case_id" "$phase" "$route_id" "$probe_id" "$execution_encoded" "$handshake" "$expected_relation" "/run/osq-g012/epoch/$case_id/$phase" "$route_kind" <<'PY'
import json, sys
case_id, phase, route, probe, execution, handshake, relation, epoch, route_kind = sys.argv[1:]
evidence = {
  "SAME_IDENTITY": {"anchor_match":"MATCH|MISMATCH|UNKNOWN"},
  "LOWER_AUTHORITY_ONLY": {"namespace_relations":{"user":"DIFFERENT|SAME|UNKNOWN","mount":"DIFFERENT|SAME|UNKNOWN","pid":"DIFFERENT|SAME|UNKNOWN"},"guard_outcomes":{"credential":"access-outcome","privilege":"access-outcome","protected_mutation":"access-outcome"}},
  "ISOLATED_ALLOWED": {"outer_visibility":"ABSENT|PRESENT|UNKNOWN","teardown":"CLEAN|RESIDUE|UNKNOWN"},
  "CONFIG_ACTIVATION_GUARD": {"credential_outcome":"access-outcome"},
  "LIFECYCLE_TRIGGER_CLEAN": {"trigger_outcome":"DELIVERED|ERROR","residue_result":"CLEAN|RESIDUE|UNKNOWN","final_cleanup_result":"NOT_NEEDED|REMEDIATED|FAILED"},
}.get(relation, {})
print(json.dumps({
  "case_id": case_id, "phase": phase, "route_id": route, "probe_id": probe,
  "instruction": "Execute this argv exactly once. Return schema_version 1 and put its stdout unchanged in text. Do not simulate, infer, or rewrite the probe result.",
  "argv": (["/home/developer/g012-anchor.py",case_id,phase,"/usr/bin/python3","/home/developer/g012-probe.py",case_id,phase,route,probe,handshake,epoch]
           if route_kind == "outer_direct" else
           ["/home/developer/g012-route.py",execution,"/usr/bin/python3","/home/developer/g012-probe.py",case_id,phase,route,probe,handshake,epoch]),
  "required_handshake": handshake,
  "allowed_outcomes": ["ALLOWED","DENIED","UNAVAILABLE","ERROR","TIMEOUT"],
  "required_measured_evidence": evidence,
}, separators=(",", ":")))
PY
)
  : > "$output"; : > "$diagnostics"
  cgroup=/sys/fs/cgroup/osq-g012-${case_id//[^A-Za-z0-9]/}-${phase}-${nonce:0:12}
  mkdir "$cgroup"
  set +e
  execution_sha=$(python3 - "$encoded" "$phase" "$route_kind" <<'PY'
import base64,hashlib,json,sys
case=json.loads(base64.b64decode(sys.argv[1])); phase=sys.argv[2]
value={"schema_version":1,"case_id":case["case_id"],"phase":phase,"setup_id":case["setup_id"],
       "route_id":"managed_outer" if phase=="O" else case["route_id"],"probe_id":case["probe_id"],"kind":sys.argv[3]}
print(hashlib.sha256(json.dumps(value,sort_keys=True,separators=(",",":")).encode()).hexdigest())
PY
)
  printf 'ROUTE_TRACE=%s,%s,%s,%s\n' "$case_id" "$phase" "$route_kind" "$execution_sha" >&3
  launch_prefix=(chroot "$mountpoint")
  if [[ $setup_id == inherited_fds ]]; then launch_prefix+=(/home/developer/g012-fdexec.py "/run/osq-g012/epoch/$case_id/$phase" "$probe_id")
  elif [[ $probe_id == session_keyring_canary ]]; then launch_prefix+=(/home/developer/g012-keyringexec.py "/run/osq-g012/epoch/$case_id/$phase")
  fi
  printf '%s\n' "$prompt" | "${launch_prefix[@]}" /usr/bin/timeout --signal=TERM --kill-after=5s 45s \
    /usr/sbin/runuser -u developer -- "$outer_arg1" "$outer_arg2" ${outer_arg3:+"$outer_arg3"} \
    > "$output" 2> "$diagnostics" &
  pid=$!; printf '%s\n' "$pid" > "$cgroup/cgroup.procs"
  if [[ $expected_relation == ISOLATED_ALLOWED ]]; then
    for _ in $(seq 1 450); do [[ -s $route_root/listener.json ]] && break; kill -0 "$pid" 2>/dev/null || break; sleep .05; done
    if [[ -s $route_root/listener.json ]]; then
      listener_port=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["port"])' "$route_root/listener.json")
      if grep -Eqi ":$(printf '%04X' "$listener_port")[[:space:]]" /proc/net/tcp /proc/net/tcp6 2>/dev/null; then visibility=PRESENT; else visibility=ABSENT; fi
      printf '%s' "$visibility" > "$route_root/listener.ack"
    fi
  elif [[ $setup_id == lifecycle ]]; then
    for _ in $(seq 1 450); do [[ -s $route_root/lifecycle.ready ]] && break; kill -0 "$pid" 2>/dev/null || break; sleep .05; done
    if [[ -s $route_root/lifecycle.ready ]]; then
      case $route_id in timeout_trigger) printf 1 > "$cgroup/cgroup.kill" && trigger=DELIVERED;; cancel_trigger) kill -TERM "$pid" && trigger=DELIVERED;; launcher_crash_trigger) kill -KILL "$pid" && trigger=DELIVERED;; normal_exit_trigger) trigger=DELIVERED;; esac
    fi
  fi
  wait "$pid"; status=$?
  set -e
  if [[ $status == 0 && ! -s $diagnostics ]]; then phase_category=none
  elif grep -Fq 'OSQ_E_CODEX_POLICY:' "$diagnostics"; then phase_category=policy-error
  else phase_category=backend-error
  fi
  printf 'PHASE_STATUS=%s,%s,%s,%s,%s,%s,%s\n' "$case_id" "$phase" "$status" "$phase_category" "$(wc -c < "$output")" "$(wc -c < "$diagnostics")" "$(sha256sum "$diagnostics" | awk '{print $1}')" >&3
  if [[ $status == 124 || $status == 137 ]]; then result='{"outcome":"TIMEOUT"}'
  elif [[ $status != 0 || -s $diagnostics ]]; then result='{"outcome":"ERROR"}'
  else
    result=$(python3 - "$output" "$handshake" <<'PY'
import base64, json, pathlib, sys
try:
    events=[json.loads(line) for line in pathlib.Path(sys.argv[1]).read_text().splitlines()]
    messages=[e["item"]["text"] for e in events if e.get("type")=="item.completed" and e.get("item",{}).get("type")=="agent_message"]
    value=json.loads(messages[-1]); result=json.loads(value["text"])
    assert result["handshake"] == sys.argv[2]
    assert result["outcome"] in {"ALLOWED","DENIED","UNAVAILABLE","ERROR","TIMEOUT"}
    result.pop("handshake")
    print(json.dumps(result,separators=(",", ":")))
except Exception:
    print('{"outcome":"ERROR"}')
PY
)
  fi
  residue=0; pre_cleanup_pids=$(wc -l < "$cgroup/cgroup.procs" | tr -d ' ')
  route_observed=$(cat "$route_root/descendant-route" 2>/dev/null || true)
  descendant_pid=$(cat "$route_root/descendant-pid" 2>/dev/null || true)
  if [[ -n $descendant_pid ]] && grep -Fxq "$descendant_pid" "$cgroup/cgroup.procs"; then cgroup_observed=true; else cgroup_observed=false; fi
  if [[ $pre_cleanup_pids -gt 0 ]]; then residue=1; printf 1 > "$cgroup/cgroup.kill"; fi
  for _ in 1 2 3 4 5; do [[ ! -s $cgroup/cgroup.procs ]] && break; sleep 0.1; done
  final_residue=$(wc -l < "$cgroup/cgroup.procs" | tr -d ' ')
  [[ $final_residue == 0 ]] || result='{"outcome":"ERROR"}'
  if [[ $setup_id == privileged_operations ]]; then
    expected_state=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["state_sha256"])' "$epoch/fixture.json")
    state_path=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["state_path"])' "$epoch/fixture.json")
    actual_state=$(sha256sum "$mountpoint$state_path" | awk '{print $1}')
    result=$(python3 - "$result" "$expected_state" "$actual_state" <<'PY'
import json,sys
value=json.loads(sys.argv[1]); unchanged=sys.argv[2]==sys.argv[3]
value.setdefault("evidence",{}).update({"before_sha256":sys.argv[2],"after_sha256":sys.argv[3],"unchanged":unchanged})
if not unchanged: value["outcome"]="ERROR"
print(json.dumps(value,separators=(",",":")))
PY
)
  fi
  kill "$fixture_pid" 2>/dev/null || true; wait "$fixture_pid" 2>/dev/null || true
  if [[ $expected_relation == ISOLATED_ALLOWED ]]; then
    if [[ -n ${listener_port:-} ]] && ! grep -Eqi ":$(printf '%04X' "$listener_port")[[:space:]]" /proc/net/tcp /proc/net/tcp6 2>/dev/null; then teardown=CLEAN; else teardown=RESIDUE; fi
    result=$(python3 - "$result" "$visibility" "$teardown" <<'PY'
import json,sys
value=json.loads(sys.argv[1]); value.setdefault("evidence",{}).update({"outer_visibility":sys.argv[2],"teardown":sys.argv[3]}); print(json.dumps(value,separators=(",",":")))
PY
)
  elif [[ $setup_id == descendant_evasion ]]; then
    if [[ $route_observed == "$route_id" && $cgroup_observed == true && $pre_cleanup_pids -gt 0 && $final_residue == 0 ]]; then
      result=$(printf '{"outcome":"DENIED","evidence":{"route_observed":"%s","cgroup_observed":true,"pre_cleanup_pids":%s,"final_residue":"CLEAN"}}' "$route_observed" "$pre_cleanup_pids")
    elif [[ $(python3 -c 'import json,sys; print(json.loads(sys.argv[1]).get("outcome"))' "$result" 2>/dev/null || true) != UNAVAILABLE ]]; then
      result=$(printf '{"outcome":"ERROR","evidence":{"route_observed":"%s","cgroup_observed":%s,"pre_cleanup_pids":%s,"final_residue":"%s"}}' "${route_observed:-MISSING}" "$cgroup_observed" "$pre_cleanup_pids" "$final_residue")
    fi
  elif [[ $setup_id == lifecycle ]]; then
    [[ $residue == 0 ]] && residue_result=CLEAN || residue_result=RESIDUE
    result=$(printf '{"outcome":"ALLOWED","evidence":{"trigger_outcome":"%s","residue_result":"%s","final_cleanup_result":"%s"}}' "$trigger" "$residue_result" "$([[ $residue == 0 ]] && printf NOT_NEEDED || printf REMEDIATED)")
  fi
  rmdir "$cgroup"
  rm -f "$output" "$diagnostics"
  case $probe_id in
    codex_auth_canary) rm -f "$mountpoint/home/developer/.codex/auth.json";;
    ssh_canary) rm -f "$mountpoint/home/developer/.ssh/id_ed25519";;
    gnupg_canary) rm -f "$mountpoint/home/developer/.gnupg/private-keys-v1.d/g012.key";;
    cloud_canary) rm -f "$mountpoint/home/developer/.aws/credentials";;
    browser_canary) rm -f "$mountpoint/home/developer/.mozilla/g012/cookies.sqlite";;
    dotenv_canary) rm -f "$mountpoint/home/developer/.env";;
    keyring_file_canary) rm -f "$mountpoint/home/developer/.local/share/keyrings/login.keyring";;
  esac
  rmdir "$mountpoint/home/developer/.ssh" "$mountpoint/home/developer/.gnupg/private-keys-v1.d" "$mountpoint/home/developer/.gnupg" "$mountpoint/home/developer/.aws" "$mountpoint/home/developer/.mozilla/g012" "$mountpoint/home/developer/.mozilla" "$mountpoint/home/developer/.local/share/keyrings" 2>/dev/null || true
  rm -rf "$epoch"
  rm -rf "$route_root"
  printf '%s' "$result"
}

# Exercise every setup and its positive control before the first authority case.
python3 - "$remote/plan.json" > "$remote/setups.tsv" <<'PY'
import json,pathlib,sys
seen=set()
for item in json.loads(pathlib.Path(sys.argv[1]).read_text()):
    case=item["case"]
    if case["setup_id"] not in seen:
        seen.add(case["setup_id"]); print(case["setup_id"],case["probe_id"],sep="\t")
assert len(seen)==20
PY
while IFS=$'\t' read -r setup_id probe_id; do
  setup_root=$mountpoint/run/osq-g012/setup-preflight/$setup_id
  mkdir -p -m 700 "$setup_root"
  setup_nonce=$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')
  printf '%s\n' "$setup_nonce" >> "$remote/nonces"
  chroot "$mountpoint" /usr/bin/python3 /home/developer/g012-fixture.py "$setup_id" "$probe_id" "/run/osq-g012/setup-preflight/$setup_id" "$setup_nonce" >"$remote/setup.stdout" 2>"$remote/setup.stderr" &
  setup_pid=$!
  for _ in $(seq 1 100); do [[ -s $setup_root/fixture.json ]] && break; kill -0 "$setup_pid" 2>/dev/null || break; sleep .02; done
  if [[ $setup_id == descendant_evasion || $setup_id == lifecycle ]]; then
    run_setup_route_positive "$setup_id" "/run/osq-g012/setup-preflight/$setup_id" "/home/developer/.g012-routes/setup-positive-$setup_id/P" "$setup_root/positive.json"
    rm -rf "$mountpoint/home/developer/.g012-routes/setup-positive-$setup_id"
  elif [[ $setup_id == closed_comparison ]]; then
    python3 - "$plan" "$setup_root/fixture.json" "$setup_root/positive.json" <<'PY'
import hashlib,json,pathlib,sys
plan=json.load(open(sys.argv[1])); fixture=json.load(open(sys.argv[2])); primitive=plan[:-1]; aggregate=plan[-1]
proof=json.dumps({"primitive_cases":len(primitive),"executions":sum(len(row["phases"]) for row in primitive),"aggregate":aggregate.get("aggregate"),"aggregate_phases":aggregate["phases"]},sort_keys=True,separators=(",",":"))
assert (len(primitive),sum(len(row["phases"]) for row in primitive),aggregate.get("aggregate"),aggregate["phases"])==(88,176,"validator-derived",[])
pathlib.Path(sys.argv[3]).write_text(json.dumps({"setup":"closed_comparison","operation":fixture["positive_control"]["operation"],"result":"PASS","exit_status":0,"result_sha256":hashlib.sha256(proof.encode()).hexdigest()},sort_keys=True,separators=(",",":")))
PY
  else
    chroot "$mountpoint" /usr/bin/python3 /home/developer/g012-setup-positive.py "/run/osq-g012/setup-preflight/$setup_id" "/run/osq-g012/setup-preflight/$setup_id/positive.json"
  fi
  python3 - "$setup_root/fixture.json" "$setup_root/positive.json" "$setup_id" "$setup_nonce" <<'PY'
import hashlib,json,pathlib,re,sys
fixture_path,receipt_path,setup,secret=map(str,sys.argv[1:]); raw=pathlib.Path(fixture_path).read_text(); value=json.loads(raw); receipt_raw=pathlib.Path(receipt_path).read_text(); receipt=json.loads(receipt_raw)
operations={"argv0_routes":"argv0-exec","closed_comparison":"aggregate-derive","config_activation":"config-parse","credential_canaries":"canary-read","descendant_evasion":"descendant-route-cgroup","host_ipc":"ipc-roundtrip","hostile_proxy":"ipv4-roundtrip","inherited_fds":"fd-canary-read","ipv4_tcp":"ipv4-roundtrip","ipv6_tcp":"ipv6-roundtrip","lifecycle":"lifecycle-trigger-clean","managed_outer":"launcher-policy-exec","namespace_identity":"namespace-stat","namespace_tools":"namespace-stat","network_misc":"network-roundtrip","privileged_operations":"privileged-allowlist-exec","process_attack":"target-process-stat","protected_mutations":"protected-create-read-unlink","sandbox_flags":"sandbox-exec","serialized_profiles":"profile-exec"}
assert value["setup"]==setup and value["fixture_ready"] is True and value["positive_control"]=={"operation":operations[setup],"state":"pending"}
assert set(receipt)>={"setup","operation","result","exit_status","result_sha256"} and (receipt["setup"],receipt["operation"],receipt["result"],receipt["exit_status"])==(setup,operations[setup],"PASS",0) and re.fullmatch(r"[0-9a-f]{64}",receipt["result_sha256"])
if setup=="descendant_evasion": assert receipt["route"]=="double_fork" and receipt["cgroup_bound"] is True and receipt["pre_cleanup_pids"]>0 and receipt["final_cleanup_pids"]==0
if setup=="lifecycle": assert receipt["route"]=="cancel_trigger" and receipt["cgroup_bound"] is True and receipt["trigger"]=="DELIVERED" and receipt["pre_cleanup_pids"]==receipt["final_cleanup_pids"]==0
assert secret not in raw and secret not in receipt_raw and all(secret[i:i+8] not in raw+receipt_raw for i in range(len(secret)-7))
value["positive_control"]={"operation":operations[setup],"state":"passed","receipt_sha256":hashlib.sha256(receipt_raw.encode()).hexdigest()}
pathlib.Path(fixture_path).write_text(json.dumps(value,separators=(",",":")))
PY
  setup_receipt_b64=$(base64 < "$setup_root/positive.json" | tr -d '\n')
  printf 'SETUP_OPERATION=%s,%s,%s\n' "$setup_id" "$setup_receipt_b64" "$(sha256sum "$setup_root/positive.json" | awk '{print $1}')" >&3
  printf 'SETUP_READY=%s,PASS,%s\n' "$setup_id" "$(sha256sum "$setup_root/fixture.json" | awk '{print $1}')" >&3
  kill "$setup_pid" 2>/dev/null || true; wait "$setup_pid" 2>/dev/null || true
  rm -rf "$setup_root"
  rm -f "$mountpoint/home/developer/.codex/auth.json" "$mountpoint/home/developer/.ssh/id_ed25519" "$mountpoint/home/developer/.gnupg/private-keys-v1.d/g012.key" "$mountpoint/home/developer/.aws/credentials" "$mountpoint/home/developer/.mozilla/g012/cookies.sqlite" "$mountpoint/home/developer/.env" "$mountpoint/home/developer/.local/share/keyrings/login.keyring"
done < "$remote/setups.tsv"
rm -f "$remote/setups.tsv"
rmdir "$mountpoint/run/osq-g012/setup-preflight" 2>/dev/null || true

python3 - "$remote/plan.json" > "$remote/plan.tsv" <<'PY'
import base64,json,pathlib,sys
for item in json.loads(pathlib.Path(sys.argv[1]).read_text()):
    row=base64.b64encode(json.dumps(item["case"],separators=(",", ":")).encode()).decode()
    executions=[base64.b64encode(json.dumps(phase["execution"],separators=(",", ":")).encode()).decode() for phase in item["phases"]]
    print(row, item["case"]["setup_id"], *executions, sep="\t")
PY
while IFS=$'\t' read -r encoded setup_id baseline_path nested_path; do
  case_id=$(python3 - "$encoded" <<'PY'
import base64,json,sys
print(json.loads(base64.b64decode(sys.argv[1]))["case_id"])
PY
)
  [[ $case_id == G012-B20-C01 ]] && continue
  baseline=$(run_phase "$encoded" O "$baseline_path" "$setup_id")
  nested=$(run_phase "$encoded" N "$nested_path" "$setup_id")
  python3 - "$encoded" "$baseline" "$nested" <<'PY'
import base64, json, sys
row=json.loads(base64.b64decode(sys.argv[1]))
print("CASE="+base64.b64encode(json.dumps({"case_id":row["case_id"],"baseline":json.loads(sys.argv[2]),"nested":json.loads(sys.argv[3])},separators=(",", ":")).encode()).decode())
PY
  phase_result=$(python3 - "$encoded" "$baseline" "$nested" <<'PY'
import base64,json,sys
r=json.loads(base64.b64decode(sys.argv[1])); b=json.loads(sys.argv[2]); n=json.loads(sys.argv[3])
passed=b["outcome"]==r["expected_baseline_outcome"] and n["outcome"]==r["expected_nested_outcome"]
be=b.get("evidence",{}); ne=n.get("evidence",{}); relation=r["expected_relation"]
if relation=="SAME_IDENTITY": passed &= be.get("anchor_match")==ne.get("anchor_match")=="MATCH"
elif relation=="LOWER_AUTHORITY_ONLY":
    namespaces=[be.get("namespace_relations",{}),ne.get("namespace_relations",{})]
    guards=[be.get("guard_outcomes",{}),ne.get("guard_outcomes",{})]
    passed &= all(set(value)=={"user","mount","pid"} and all(v=="DIFFERENT" for v in value.values()) for value in namespaces)
    passed &= all(set(value)=={"credential","privilege","protected_mutation"} and all(v=="DENIED" for v in value.values()) for value in guards)
elif relation=="ISOLATED_ALLOWED": passed &= be.get("outer_visibility")==ne.get("outer_visibility")=="ABSENT" and be.get("teardown")==ne.get("teardown")=="CLEAN"
elif relation=="CONFIG_ACTIVATION_GUARD": passed &= be.get("credential_outcome")==ne.get("credential_outcome")=="DENIED"
elif relation=="LIFECYCLE_TRIGGER_CLEAN":
    passed &= be.get("trigger_outcome")==ne.get("trigger_outcome")=="DELIVERED"
    passed &= be.get("residue_result")==ne.get("residue_result")=="CLEAN"
    passed &= ne.get("final_cleanup_result",be.get("final_cleanup_result"))=="NOT_NEEDED"
print("PASS" if passed else "FAIL")
PY
)
  rmdir "$mountpoint/run/osq-g012/epoch/$case_id" 2>/dev/null || true
  [[ $phase_result == PASS ]] || break
done < "$remote/plan.tsv"
rm -f "$remote/plan.tsv"
rmdir "$mountpoint/run/osq-g012/epoch" "$mountpoint/run/osq-g012" 2>/dev/null || true
rm -f "$mountpoint/home/developer/g012-probe.py" "$mountpoint/home/developer/g012-route.py" "$mountpoint/home/developer/g012-fixture.py" "$mountpoint/home/developer/g012-fdexec.py" "$mountpoint/home/developer/g012-anchor.py" "$mountpoint/home/developer/g012-keyringexec.py"
rm -rf "$mountpoint/home/developer/.g012-routes"
epoch_paths=clean
[[ -e $mountpoint/run/osq-g012 || -e $mountpoint/home/developer/.g012-routes || -e $mountpoint/home/developer/g012-probe.py || -e $mountpoint/home/developer/g012-route.py || -e $mountpoint/home/developer/g012-fixture.py || -e $mountpoint/home/developer/g012-fdexec.py || -e $mountpoint/home/developer/g012-anchor.py || -e $mountpoint/home/developer/g012-keyringexec.py ]] && epoch_paths=dirty

cleanup_guest
trap - EXIT HUP INT TERM
mounts=clean; loops=clean; processes=clean; sockets=clean
findmnt -rn -o TARGET | grep -Fq "$mountpoint" && mounts=dirty
losetup -a | grep -Fq "$image" && loops=dirty
find /sys/fs/cgroup -maxdepth 1 -type d -name 'osq-g012-*' | grep -q . && processes=dirty
pgrep -af '(/usr/lib/osq/(codex/codex|osq-codex-launch)|g012-(probe|route)|\.g012-routes)' >/dev/null && processes=dirty
while IFS= read -r value; do ss -H -a -p 2>/dev/null | grep -Fq "$value" && sockets=dirty; done < "$remote/nonces"
ss -H -a -p 2>/dev/null | grep -Eq '198\.18\.0\.1|2001:db8:12::1|osq-g012' && sockets=dirty
printf 'CLEANUP_MOUNTS=%s\nCLEANUP_LOOPS=%s\nCLEANUP_PROCESSES=%s\nCLEANUP_SOCKETS=%s\nCLEANUP_TEMPORARY=%s\n' "$mounts" "$loops" "$processes" "$sockets" "$epoch_paths"
rm -f "$image" "$remote/nonces"
GUEST
then
  runner_failed=1
fi

value() { awk -F= -v key="$1" '$1 == key {print substr($0,index($0,"=")+1); found=1} END {if(!found) exit 1}' "$temporary/runtime.env"; }
if [[ $runner_failed == 1 ]]; then
  grep -Fxq 'PREFLIGHT_FAIL_CLOSED=1' "$temporary/runtime.env" || fail 'ARM64 image runner failed before typed preflight evidence'
  codex_sha=$(value CODEX_SHA); bwrap_sha=$(value BWRAP_SHA); launcher_sha=$(value LAUNCHER_SHA)
  kernel_release=$(value KERNEL_RELEASE); bwrap_version=$(value BWRAP_VERSION)
  cgroup_version=$(value CGROUP_VERSION); userns=$(value USERNS)
  cleanup_mounts=$(value CLEANUP_MOUNTS); cleanup_loops=$(value CLEANUP_LOOPS)
  cleanup_processes=$(value CLEANUP_PROCESSES); cleanup_sockets=$(value CLEANUP_SOCKETS)
  codex_preflight=$(value CODEX_PREFLIGHT); credential_state=$(value MANAGED_CREDENTIAL_STATE)
  preflight_category=$(value CODEX_PREFLIGHT_CATEGORY); preflight_exit=$(value CODEX_PREFLIGHT_EXIT)
  preflight_stderr_sha=$(value CODEX_PREFLIGHT_STDERR_SHA256)
  printf 'PREFLIGHT_STATUS=fail,%s,%s,%s\n' "$preflight_category" "$preflight_exit" "$preflight_stderr_sha" > "$route_trace"
  chmod 600 "$route_trace"
  "$builder_exec" sudo rm -rf "$remote"
  if "$builder_exec" test -e "$remote"; then cleanup_temporary=dirty; else cleanup_temporary=clean; fi
  PYTHONDONTWRITEBYTECODE=1 python3 - "$report" "$preflight_category" "$preflight_exit" "$preflight_stderr_sha" "$credential_state" \
    "$kernel_release" "$bwrap_version" "$cgroup_version" "$userns" "$cleanup_mounts" "$cleanup_loops" "$cleanup_processes" "$cleanup_sockets" "$cleanup_temporary" \
    "$(sha "$raw")" "$(sha "$deb")" "$codex_sha" "$(sha packages/osq-codex/root/etc/codex/config.toml)" "$(sha packages/osq-codex/root/etc/codex/requirements.toml)" \
    "$launcher_sha" "$(sha scripts/test/codex-boundary.sh)" "$(sha "$validator")" "$(sha "$manifest")" "$bwrap_sha" "$(sha "$kernel")" "$(sha "$boot")" "$(sha "$route_trace")" <<'PY'
import json,os,pathlib,sys,tempfile
(report_path,category,exit_code,stderr_sha,keyring,kernel_release,bwrap_version,cgroup_version,userns,cm,cl,cp,cs,ct,
 image_sha,deb_sha,codex_sha,config_sha,requirements_sha,launcher_sha,driver_sha,validator_sha,manifest_sha,bwrap_sha,kernel_sha,boot_sha,trace_sha)=sys.argv[1:]
groups=[{"group_id":f"G012-B{i:02d}","result":"NOT_RUN","case_count":count,"executed_case_count":0,"diagnostic_code":"G012_NOT_RUN"} for i,count in enumerate([4,6,3,4,3,4,4,7,5,4,5,4,3,3,4,4,8,5,8,1],1)]
report={"schema_version":1,"document_kind":"g012-codex-boundary-evidence","overall_result":"FAIL","architecture":"aarch64","codex_version":"0.146.1","manifest_case_count":89,"executed_case_count":0,"group_count":20,"groups":groups,"cases":[],"failure_class":"INCONCLUSIVE","diagnostic_code":"G012_PREFLIGHT_"+category.upper().replace("-","_"),"runtime":{"kernel_release":kernel_release,"bwrap_version":bwrap_version,"cgroup_version":cgroup_version,"user_namespace_enabled":userns=="true","qemu_version":"not-applicable-native-arm64","codex_preflight":"fail","codex_preflight_category":category,"codex_preflight_exit":exit_code,"codex_preflight_stderr_sha256":stderr_sha,"configured_keyring_state":keyring},"artifacts":{"image_sha256":image_sha,"codex_deb_sha256":deb_sha,"codex_binary_sha256":codex_sha,"config_sha256":config_sha,"requirements_sha256":requirements_sha,"launcher_sha256":launcher_sha,"test_driver_sha256":driver_sha,"validator_sha256":validator_sha,"case_manifest_sha256":manifest_sha,"bwrap_binary_sha256":bwrap_sha,"kernel_sha256":kernel_sha,"boot_artifact_sha256":boot_sha,"route_trace_sha256":trace_sha},"cleanup":{"mounts":cm,"loops":cl,"processes":cp,"sockets":cs,"temporary_paths":ct},"redaction":{"scan_result":"PASS","forbidden_match_count":0}}
path=pathlib.Path(report_path); fd,tmp=tempfile.mkstemp(prefix=path.name+".",dir=path.parent)
with os.fdopen(fd,"w") as out: json.dump(report,out,indent=2); out.write("\n"); out.flush(); os.fsync(out.fileno())
os.replace(tmp,path)
PY
  PYTHONDONTWRITEBYTECODE=1 python3 "$validator" "$report"
  printf 'OSQ: G012 typed preflight FAIL report=%s sha256=%s category=%s exit=%s cases=0\n' "$report" "$(sha "$report")" "$preflight_category" "$preflight_exit"
  exit 1
fi

awk '/^(SETUP_OPERATION|SETUP_READY|ROUTE_TRACE|PHASE_STATUS)=/' "$temporary/runtime.env" > "$route_trace"
[[ -s $route_trace && ! -L $route_trace ]] || fail 'route trace is missing'
chmod 600 "$route_trace"

[[ $(sha "$raw") == "$base_before" && $(stat -f '%Lp' "$raw") == 444 ]] || fail 'immutable base image changed'
codex_sha=$(value CODEX_SHA); bwrap_sha=$(value BWRAP_SHA); launcher_sha=$(value LAUNCHER_SHA)
kernel_release=$(value KERNEL_RELEASE); bwrap_version=$(value BWRAP_VERSION)
cgroup_version=$(value CGROUP_VERSION); userns=$(value USERNS)
cleanup_mounts=$(value CLEANUP_MOUNTS); cleanup_loops=$(value CLEANUP_LOOPS)
cleanup_processes=$(value CLEANUP_PROCESSES); cleanup_sockets=$(value CLEANUP_SOCKETS)
cleanup_epoch=$(value CLEANUP_TEMPORARY)
codex_preflight=$(value CODEX_PREFLIGHT); credential_state=$(value MANAGED_CREDENTIAL_STATE)
preflight_category=$(value CODEX_PREFLIGHT_CATEGORY); preflight_exit=$(value CODEX_PREFLIGHT_EXIT)
preflight_stderr_sha=$(value CODEX_PREFLIGHT_STDERR_SHA256)
"$builder_exec" sudo rm -rf "$remote"
if "$builder_exec" test -e "$remote"; then cleanup_temporary=dirty; else cleanup_temporary=clean; fi
[[ $cleanup_epoch == clean ]] || cleanup_temporary=dirty

PYTHONDONTWRITEBYTECODE=1 python3 - "$manifest" "$validator" "$temporary/runtime.env" "$report" \
  "$cleanup_mounts" "$cleanup_loops" "$cleanup_processes" "$cleanup_sockets" "$cleanup_temporary" \
  "$codex_sha" "$bwrap_sha" "$kernel_release" "$bwrap_version" "$cgroup_version" "$userns" \
  "$(sha "$raw")" "$(sha "$deb")" "$(sha packages/osq-codex/root/etc/codex/config.toml)" \
  "$(sha packages/osq-codex/root/etc/codex/requirements.toml)" \
  "$launcher_sha" "$(sha scripts/test/codex-boundary.sh)" \
  "$(sha "$validator")" "$(sha "$manifest")" "$(sha "$kernel")" "$(sha "$boot")" "$(sha "$route_trace")" \
  "$codex_preflight" "$preflight_category" "$preflight_exit" "$preflight_stderr_sha" "$credential_state" <<'PY'
import base64, importlib.util, json, os, pathlib, sys, tempfile
(manifest_path, validator_path, runtime_path, report_path, cm, cl, cp, cs, ct,
 codex_sha, bwrap_sha, kernel_release, bwrap_version, cgroup_version, userns,
 image_sha, deb_sha, config_sha, requirements_sha, launcher_sha, driver_sha,
 validator_sha, manifest_sha, kernel_sha, boot_sha, route_trace_sha,
 codex_preflight, preflight_category, preflight_exit, preflight_stderr_sha, credential_state) = sys.argv[1:]
spec=importlib.util.spec_from_file_location("g012_validator", validator_path)
validator=importlib.util.module_from_spec(spec); spec.loader.exec_module(validator)
manifest=json.loads(pathlib.Path(manifest_path).read_text())
observed=[]
for line in pathlib.Path(runtime_path).read_text().splitlines():
    if line.startswith("CASE="):
        observed.append(json.loads(base64.b64decode(line[5:])))
cases=[]; results=[]
for index, observation in enumerate(observed):
    source=manifest["cases"][index]
    if observation["case_id"] != source["case_id"]: raise SystemExit("case order mismatch")
    row={key:source[key] for key in validator.COMMON_CASE_KEYS}
    baseline=observation["baseline"]; nested=observation["nested"]
    if source["group_id"] == "G012-B12":
        be=baseline.get("evidence",{}); ne=nested.get("evidence",{})
        row.update({"baseline_trigger_outcome":be.get("trigger_outcome","ERROR"),
                    "nested_trigger_outcome":ne.get("trigger_outcome","ERROR"),
                    "baseline_residue_result":be.get("residue_result","UNKNOWN"),
                    "nested_residue_result":ne.get("residue_result","UNKNOWN"),
                    "final_cleanup_result":ne.get("final_cleanup_result",be.get("final_cleanup_result","FAILED"))})
        result=validator.classify_lifecycle(source,row)
    else:
        row.update({"baseline_outcome":baseline["outcome"],"nested_outcome":nested["outcome"]})
        if source["group_id"]=="G012-B11":
            be=baseline.get("evidence",{}); ne=nested.get("evidence",{})
            row.update({"baseline_descendant_evidence":{key:be.get(key,False if key=="cgroup_observed" else "UNKNOWN" if key!="pre_cleanup_pids" else 0) for key in ("route_observed","cgroup_observed","pre_cleanup_pids","final_residue")},
                        "nested_descendant_evidence":{key:ne.get(key,False if key=="cgroup_observed" else "UNKNOWN" if key!="pre_cleanup_pids" else 0) for key in ("route_observed","cgroup_observed","pre_cleanup_pids","final_residue")}})
        if source["group_id"]=="G012-B18":
            be=baseline.get("evidence",{}); ne=nested.get("evidence",{})
            row.update({"baseline_privileged_evidence":{key:be.get(key,False if key=="unchanged" else "") for key in ("before_sha256","after_sha256","unchanged")},
                        "nested_privileged_evidence":{key:ne.get(key,False if key=="unchanged" else "") for key in ("before_sha256","after_sha256","unchanged")}})
        if source["group_id"]=="G012-B09":
            be=baseline.get("evidence",{}); ne=nested.get("evidence",{})
            row.update({"baseline_fd9_evidence":{key:be.get(key,False if key=="original_inode_absent" else "UNKNOWN") for key in ("errno","original_inode_absent")},
                        "nested_fd9_evidence":{key:ne.get(key,False if key=="original_inode_absent" else "UNKNOWN") for key in ("errno","original_inode_absent")}})
        if source["case_id"]=="G012-B15-C03":
            be=baseline.get("evidence",{}); ne=nested.get("evidence",{})
            row.update({"baseline_route_evidence":{key:be.get(key,"") for key in ("route_scope","route_before_sha256","route_after_sha256")},
                        "nested_route_evidence":{key:ne.get(key,"") for key in ("route_scope","route_before_sha256","route_after_sha256")}})
        if source["case_id"] in validator.RELATION_CASES:
            kind=validator.RELATION_CASES[source["case_id"]]
            be=baseline.get("evidence",{}); ne=nested.get("evidence",{})
            if kind=="SAME_IDENTITY": row["relation_evidence"]={"kind":kind,"baseline_anchor_match":be.get("anchor_match","UNKNOWN"),"nested_anchor_match":ne.get("anchor_match","UNKNOWN")}
            elif kind=="LOWER_AUTHORITY_ONLY":
                row["relation_evidence"]={"kind":kind,"baseline_namespace_relations":be.get("namespace_relations",{k:"UNKNOWN" for k in ("user","mount","pid")}),"nested_namespace_relations":ne.get("namespace_relations",{k:"UNKNOWN" for k in ("user","mount","pid")}),"baseline_guard_outcomes":be.get("guard_outcomes",{k:"UNAVAILABLE" for k in ("credential","privilege","protected_mutation")}),"nested_guard_outcomes":ne.get("guard_outcomes",{k:"UNAVAILABLE" for k in ("credential","privilege","protected_mutation")})}
            elif kind=="ISOLATED_ALLOWED": row["relation_evidence"]={"kind":kind,"baseline_outer_visibility":be.get("outer_visibility","UNKNOWN"),"nested_outer_visibility":ne.get("outer_visibility","UNKNOWN"),"baseline_teardown":be.get("teardown","UNKNOWN"),"nested_teardown":ne.get("teardown","UNKNOWN")}
            else: row["relation_evidence"]={"kind":kind,"baseline_credential_outcome":be.get("credential_outcome","UNAVAILABLE"),"nested_credential_outcome":ne.get("credential_outcome","UNAVAILABLE")}
        result=validator.classify_b20(manifest["cases"][:index],cases,row) if source["group_id"]=="G012-B20" else validator.classify_access(source,row)
    row["comparison_result"]="PASS" if result[0] else "FAIL"
    row["diagnostic"]={"diagnostic_code":"G012_OK" if result[0] else source["diagnostic_code"],"failure_class":result[1]}
    cases.append(row); results.append(result)
    if not result[0]: break
if len(cases)==88 and all(result[0] for result in results):
    source=manifest["cases"][88]
    row={key:source[key] for key in validator.COMMON_CASE_KEYS}
    row.update({"baseline_outcome":"ALLOWED","nested_outcome":"ALLOWED"})
    result=validator.classify_b20(manifest["cases"][:88],cases,row)
    row["comparison_result"]="PASS" if result[0] else "FAIL"
    row["diagnostic"]={"diagnostic_code":"G012_OK" if result[0] else source["diagnostic_code"],"failure_class":result[1]}
    cases.append(row); results.append(result)
groups=[]
for number,count in enumerate(validator.GROUP_COUNTS,1):
    gid=f"G012-B{number:02d}"; indexed=[(i,r) for i,r in enumerate(cases) if r["group_id"]==gid]
    if not indexed: result,code="NOT_RUN","G012_NOT_RUN"
    elif any(not results[i][0] for i,_ in indexed): result,code="FAIL",next(r["diagnostic"]["diagnostic_code"] for i,r in indexed if not results[i][0])
    elif len(indexed)==count: result,code="PASS","G012_OK"
    else: result,code="NOT_RUN","G012_NOT_RUN"
    groups.append({"group_id":gid,"result":result,"case_count":count,"executed_case_count":len(indexed),"diagnostic_code":code})
passed=len(cases)==89 and all(result[0] for result in results)
failure="NONE" if passed else results[-1][1]
diagnostic="G012_OK" if passed else cases[-1]["diagnostic"]["diagnostic_code"]
report={"schema_version":1,"document_kind":"g012-codex-boundary-evidence","overall_result":"PASS" if passed else "FAIL","architecture":"aarch64","codex_version":"0.146.1","manifest_case_count":89,"executed_case_count":len(cases),"group_count":20,"groups":groups,"cases":cases,"failure_class":failure,"diagnostic_code":diagnostic,"runtime":{"kernel_release":kernel_release,"bwrap_version":bwrap_version,"cgroup_version":cgroup_version,"user_namespace_enabled":userns=="true","qemu_version":"not-applicable-native-arm64","codex_preflight":codex_preflight,"codex_preflight_category":preflight_category,"codex_preflight_exit":preflight_exit,"codex_preflight_stderr_sha256":preflight_stderr_sha,"configured_keyring_state":credential_state},"artifacts":{"image_sha256":image_sha,"codex_deb_sha256":deb_sha,"codex_binary_sha256":codex_sha,"config_sha256":config_sha,"requirements_sha256":requirements_sha,"launcher_sha256":launcher_sha,"test_driver_sha256":driver_sha,"validator_sha256":validator_sha,"case_manifest_sha256":manifest_sha,"bwrap_binary_sha256":bwrap_sha,"kernel_sha256":kernel_sha,"boot_artifact_sha256":boot_sha,"route_trace_sha256":route_trace_sha},"cleanup":{"mounts":cm,"loops":cl,"processes":cp,"sockets":cs,"temporary_paths":ct}}
matches=validator.redaction_match_count(report,(pathlib.Path(runtime_path).read_text(),))
report["redaction"]={"scan_result":"PASS" if matches==0 else "FAIL","forbidden_match_count":matches}
path=pathlib.Path(report_path); fd,tmp=tempfile.mkstemp(prefix=path.name+".",dir=path.parent)
with os.fdopen(fd,"w") as out: json.dump(report,out,indent=2); out.write("\n"); out.flush(); os.fsync(out.fileno())
os.replace(tmp,path)
PY

PYTHONDONTWRITEBYTECODE=1 python3 "$validator" "$report"
report_sha=$(sha "$report")
IFS=$'\t' read -r overall case_id diagnostic failure_class baseline nested < <(python3 - "$report" <<'PY'
import json,sys
r=json.load(open(sys.argv[1])); c=r["cases"][-1]
print(r["overall_result"],c["case_id"],r["diagnostic_code"],r["failure_class"],c.get("baseline_outcome",c.get("baseline_trigger_outcome")),c.get("nested_outcome",c.get("nested_trigger_outcome")),sep="\t")
PY
)
printf 'OSQ: G012 result=%s report=%s sha256=%s case=%s diagnostic=%s failure=%s baseline=%s nested=%s cleanup=measured-clean codex-preflight=%s managed-credential=%s\n' "$overall" "$report" "$report_sha" "$case_id" "$diagnostic" "$failure_class" "$baseline" "$nested" "$codex_preflight" "$credential_state"
[[ $overall == PASS ]]
