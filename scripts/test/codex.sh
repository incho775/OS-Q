#!/usr/bin/env bash
set -Eeuo pipefail
IFS=$'\n\t'
repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P); cd "$repo_root"
[[ ${1:-} == --boundary-only && $# == 1 ]] || { printf 'OSQ_E_G027_USAGE\n' >&2; exit 64; }

base=out/artifacts/0.1.0-dev/osq-0.1.0-dev-arm64.raw
deb=out/repository/pool/main/o/osq-codex/osq-codex_0.1.0-dev2_arm64.deb
g012=out/reports/g012-codex-boundary-evidence.json
report=out/reports/g010-codex-boundary-evidence.json
guest_log=out/logs/g010-codex-guest-boundary.log; guest_stderr=out/logs/g010-codex-guest.stderr.log
serial=out/logs/g010-codex-serial.log; runner_stderr=out/logs/g010-codex-runner.stderr.log
run_report=out/reports/g010-codex-run.json; cleanup_log=out/logs/g010-codex-cleanup.log
focused_log=out/logs/g010-codex-focused.log; g012_run_log=out/logs/g010-g012-run.log; g012_validation_log=out/logs/g010-g012-validation.log
run_start_log=out/logs/g010-codex-run-start.log; runner_receipt=out/logs/g010-codex-runner-receipt.log
scp_stderr=out/logs/g010-codex-scp.stderr.log; poweroff_stderr=out/logs/g010-codex-poweroff.stderr.log
runtime_tmp=${TMPDIR:-/tmp}; temporary=$(mktemp -d "$runtime_tmp/osq-g027-e2e.XXXXXX"); runner_pid=
fail() { printf 'OSQ_E_G027_ASSERT: %s\n' "$*" >&2; exit 1; }
count_init() { find "$runtime_tmp" -maxdepth 1 -type d -name 'osq-init.*' -print 2>/dev/null | wc -l | tr -d ' '; }
count_disposable() { find out/vm/disposable -maxdepth 1 -type f -name '*.raw' -print 2>/dev/null | wc -l | tr -d ' '; }
count_runners() { ps -axo comm= | awk '$0 ~ /\/osq-vm$/ {count++} END {print count+0}'; }
terminate_runner() { [[ -n $runner_pid ]] || return 0; kill -TERM "$runner_pid" 2>/dev/null || true; for _ in $(seq 1 50); do kill -0 "$runner_pid" 2>/dev/null || break; sleep .1; done; kill -0 "$runner_pid" 2>/dev/null && kill -KILL "$runner_pid" 2>/dev/null || true; wait "$runner_pid" 2>/dev/null || true; runner_pid=; }
cleanup() { terminate_runner; rm -rf "$temporary"; }
trap cleanup EXIT HUP INT TERM

mkdir -p out/logs out/reports out/vm/disposable
rm -f "$report" "$guest_log" "$guest_stderr" "$serial" "$runner_stderr" "$run_report" "$cleanup_log" "$focused_log" "$g012_run_log" "$g012_validation_log" "$run_start_log" "$runner_receipt" "$scp_stderr" "$poweroff_stderr"
IFS=$'\t' read -r run_started_ns run_nonce source_latest_mtime_ns < <(/usr/bin/python3 - "$repo_root" <<'PY'
import os,pathlib,secrets,sys,time
root=pathlib.Path(sys.argv[1]); paths=[root/value for value in ("scripts/test/codex.sh","tests/codex/guest-boundary.sh","tests/codex/build_evidence.py","tests/codex/validate_evidence.py","config/schemas/codex-evidence.v1.schema.json")]
print(time.time_ns(),secrets.token_hex(16),max(path.stat().st_mtime_ns for path in paths),sep="\t")
PY
)
printf 'run_started_ns=%s\nrun_nonce=%s\nsource_latest_mtime_ns=%s\n' "$run_started_ns" "$run_nonce" "$source_latest_mtime_ns" >"$run_start_log"
python3 -m json.tool config/schemas/codex-evidence.v1.schema.json >/dev/null
PYTHONDONTWRITEBYTECODE=1 python3 tests/codex/build_evidence.py --self-test
PYTHONDONTWRITEBYTECODE=1 python3 tests/codex/validate_evidence.py --self-test
bash -n "$0" tests/codex/guest-boundary.sh
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests/codex -p 'test_*.py' -v >"$focused_log" 2>&1
[[ $(uname -m) == arm64 && -f $base && ! -L $base && $(stat -f '%Lp' "$base") == 444 ]] || fail 'host/base preflight'
# Bind to the image and osq-codex .deb that the current build published.
IFS=$'\t' read -r expected_base_sha expected_deb_sha < <(/usr/bin/python3 - <<'PY'
import json
manifest=json.load(open("out/artifacts/0.1.0-dev/artifact-manifest.json"))
rows=[row for row in json.load(open("out/repository/provenance.json")) if row["name"]=="osq-codex"]
assert len(rows)==1
print(manifest["artifacts"]["base_disk"]["sha256"],rows[0]["sha256"],sep="\t")
PY
)
[[ $(shasum -a 256 "$base" | awk '{print $1}') == "$expected_base_sha" ]] || fail 'base SHA differs from artifact manifest'
[[ $(shasum -a 256 "$deb" | awk '{print $1}') == "$expected_deb_sha" ]] || fail 'deb SHA differs from repository provenance'
init_before=$(count_init); disposable_before=$(count_disposable); runner_before=$(count_runners)
[[ $init_before == 0 && $disposable_before == 0 && $runner_before == 0 ]] || fail 'dirty VM baseline'
base_before=$(shasum -a 256 "$base" | awk '{print $1}'); base_mode_before=$(stat -f '%Lp' "$base")

# Rerun, do not carry forward, the exact G012 prerequisite against this image.
if bash scripts/test/codex-boundary.sh >"$g012_run_log" 2>&1; then g012_status=0; else g012_status=$?; fi
PYTHONDONTWRITEBYTECODE=1 python3 tests/codex/validate_boundary_evidence.py "$g012" >"$g012_validation_log" 2>&1 || fail 'G012 typed evidence invalid'
g012_ready=$(python3 - "$g012" "$expected_base_sha" "$expected_deb_sha" <<'PY'
import json,sys
v=json.load(open(sys.argv[1])); assert v["artifacts"]["image_sha256"]==sys.argv[2]; assert v["artifacts"]["codex_deb_sha256"]==sys.argv[3]; print(int(v["overall_result"]=="PASS" and v["executed_case_count"]==v["manifest_case_count"]==89))
PY
)

ssh-keygen -q -t ed25519 -N '' -C '' -f "$temporary/id_ed25519"; : >"$temporary/known_hosts"; chmod 600 "$temporary/known_hosts"
./scripts/vm/run.sh --ssh-public-key "$temporary/id_ed25519.pub" --require-ssh --noninteractive --serial-log "$serial" --run-report "$run_report" >/dev/null 2>"$runner_stderr" & runner_pid=$!
for _ in $(seq 1 450); do grep -aq '^OSQ_READY ' "$serial" 2>/dev/null && break; kill -0 "$runner_pid" 2>/dev/null || fail 'VM exited before readiness'; sleep .1; done
grep -aq '^OSQ_READY ' "$serial" || fail 'VM readiness timeout'
guest_ip=$(python3 - "$serial" <<'PY'
import json,pathlib,sys
rows=[json.loads(x.split(" ",1)[1]) for x in pathlib.Path(sys.argv[1]).read_text(errors="replace").splitlines() if x.startswith("OSQ_IP ")]; assert len(rows)==1; print(rows[0]["address"])
PY
)
ssh_common=(-i "$temporary/id_ed25519" -o IdentitiesOnly=yes -o BatchMode=yes -o ConnectTimeout=10 -o UserKnownHostsFile="$temporary/known_hosts")
scp "${ssh_common[@]}" -o StrictHostKeyChecking=accept-new tests/codex/guest-boundary.sh "developer@$guest_ip:/tmp/g027-guest-boundary.sh" >/dev/null 2>"$scp_stderr"
ssh "${ssh_common[@]}" -o StrictHostKeyChecking=yes "developer@$guest_ip" "chmod 700 /tmp/g027-guest-boundary.sh && /tmp/g027-guest-boundary.sh '$g012_ready'; status=\$?; rm -f /tmp/g027-guest-boundary.sh; exit \$status" >"$guest_log" 2>"$guest_stderr" || fail 'guest boundary driver'
ssh "${ssh_common[@]}" -o StrictHostKeyChecking=yes "developer@$guest_ip" 'sudo -n /usr/bin/systemd-run --quiet --collect --no-block --unit=osq-poweroff --on-active=1s --timer-property=AccuracySec=100ms /usr/bin/systemctl --no-block poweroff' >/dev/null 2>"$poweroff_stderr" || fail 'guest poweroff'
for _ in $(seq 1 200); do kill -0 "$runner_pid" 2>/dev/null || break; sleep .1; done
kill -0 "$runner_pid" 2>/dev/null && fail 'runner did not stop'; wait "$runner_pid" || fail 'runner exit'; runner_pid=
init_after=$(count_init); disposable_after=$(count_disposable); runner_after=$(count_runners)
base_after=$(shasum -a 256 "$base" | awk '{print $1}'); base_mode_after=$(stat -f '%Lp' "$base")
guest_cleanup=$(python3 - "$guest_log" <<'PY'
import json,sys
rows=[json.loads(x) for x in open(sys.argv[1])]; print(next(x["result"] for x in rows if x["case_key"]=="guest:cleanup"))
PY
)
printf 'init_before=%s\ninit_after=%s\ndisposable_before=%s\ndisposable_after=%s\nrunner_before=%s\nrunner_after=%s\nbase_sha256_before=%s\nbase_sha256_after=%s\nbase_mode_before=%s\nbase_mode_after=%s\nguest_cleanup=%s\n' "$init_before" "$init_after" "$disposable_before" "$disposable_after" "$runner_before" "$runner_after" "$base_before" "$base_after" "$base_mode_before" "$base_mode_after" "$guest_cleanup" >"$cleanup_log"

runner_binary=vm-runner/.build/release/osq-vm
[[ -f $runner_binary && ! -L $runner_binary ]] || fail 'runner binary receipt'
IFS=$'\t' read -r run_id terminal_stop_reason < <(/usr/bin/python3 - "$run_report" <<'PY'
import json,sys
value=json.load(open(sys.argv[1])); print(value["run_id"],value["terminal_stop_reason"],sep="\t")
PY
)
printf 'runner_path=%s\nrunner_sha256=%s\nrunner_source_sha256=%s\nartifact_manifest_sha256=%s\nrun_id=%s\nterminal_stop_reason=%s\n' "$runner_binary" "$(shasum -a 256 "$runner_binary" | awk '{print $1}')" "$(shasum -a 256 vm-runner/Sources/OSQVMCore/VirtualMachine.swift | awk '{print $1}')" "$(shasum -a 256 out/artifacts/0.1.0-dev/artifact-manifest.json | awk '{print $1}')" "$run_id" "$terminal_stop_reason" >"$runner_receipt"
logs=("$run_start_log" "$runner_receipt" "$focused_log" "$guest_log" "$guest_stderr" "$serial" "$runner_stderr" "$cleanup_log" "$g012_run_log" "$g012_validation_log" "$run_report" "$scp_stderr" "$poweroff_stderr")
builder=(PYTHONDONTWRITEBYTECODE=1 python3 tests/codex/build_evidence.py --destination "$report" --guest-log "$guest_log" --g012-report "$g012" --cleanup-log "$cleanup_log" --base "$base" --deb "$deb" --runner-binary "$runner_binary" --artifact-manifest out/artifacts/0.1.0-dev/artifact-manifest.json --run-started-ns "$run_started_ns" --run-nonce "$run_nonce")
for log in "${logs[@]}"; do builder+=(--supporting-log "$log"); done
env "${builder[@]}"
PYTHONDONTWRITEBYTECODE=1 python3 tests/codex/validate_evidence.py "$report" --repo-root "$repo_root"
IFS=$'\t' read -r overall diagnostic cases < <(python3 - "$report" <<'PY'
import json,sys
v=json.load(open(sys.argv[1])); print(v["overall_result"],v["diagnostic_code"],len(v["cases"]),sep="\t")
PY
)
printf 'OSQ: G027 result=%s diagnostic=%s cases=%s g012_status=%s report=%s sha256=%s cleanup=measured-clean\n' "$overall" "$diagnostic" "$cases" "$g012_status" "$report" "$(shasum -a 256 "$report" | awk '{print $1}')"
[[ $overall == PASS ]]
