#!/usr/bin/env bash
set -Eeuo pipefail
IFS=$'\n\t'

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)
cd "$repo_root"

artifact=out/artifacts/0.1.0-dev
manifest=$artifact/artifact-manifest.json
base=$artifact/osq-0.1.0-dev-arm64.raw
inrelease=out/repository/dists/osq/InRelease
serial=out/logs/g007-compatibility-serial.log
runner_stderr=out/logs/g007-compatibility-runner.stderr.log
run_report=out/reports/g007-compatibility-run.json
native_log=out/logs/g007-compatibility-native.log
native_stderr=out/logs/g007-compatibility-native.stderr.log
rosetta_log=out/logs/g007-compatibility-rosetta.log
rosetta_stderr=out/logs/g007-compatibility-rosetta.stderr.log
ng_log=out/logs/g007-compatibility-ng008.log
ui_log=out/logs/g007-ui-test.log
fsd_log=out/logs/g007-fsd-isolation.log
integrity_log=out/logs/g007-build-input-integrity.log
install_api_log=out/logs/g007-rosetta-install-api.log
secret_log=out/logs/g007-secret-scan.log
cleanup_log=out/logs/g007-cleanup.log
poweroff_stdout=out/logs/g007-poweroff.stdout.log
poweroff_stderr=out/logs/g007-poweroff.stderr.log
evidence=out/reports/g007-compatibility-evidence.json
harness_error=out/logs/g007-debug-harness-error.log
secret_scanner=$repo_root/scripts/test/private-key-scan.sh
runtime_tmp=${TMPDIR:-/tmp}
temporary=$(mktemp -d "$runtime_tmp/osq-g007-e2e.XXXXXX")
remote=/tmp/osq-g007-compatibility
runner_pid=
guest_ip=

fail() {
  printf 'OSQ_E_G007_ASSERT: %s\n' "$*" >&2
  exit 1
}

log_value() {
  local path=$1 key=$2
  awk -F= -v key="$key" '$1 == key { print substr($0, index($0, "=") + 1); found=1 } END { if (!found) exit 1 }' "$path"
}

finding_count() {
  awk 'NF { count += 1 } END { print count + 0 }'
}

monotonic_ns() {
  /usr/bin/perl -MTime::HiRes=clock_gettime,CLOCK_MONOTONIC \
    -e 'printf "%.0f", clock_gettime(CLOCK_MONOTONIC) * 1000000000'
}

record_error() {
  local status=$?
  printf 'status=%s line=%s command=%q stack=%s\n' \
    "$status" "${BASH_LINENO[0]:-$LINENO}" "$BASH_COMMAND" "${FUNCNAME[*]}" >> "$harness_error" || true
  return "$status"
}
trap record_error ERR

if ( [ 1 -eq 2 ] || fail 'assertion self-test sentinel' ) >/dev/null 2>&1; then
  fail 'assertion self-test accepted a false condition'
fi

terminate_runner() {
  if [ -z "$runner_pid" ]; then return 0; fi
  if kill -0 "$runner_pid" 2>/dev/null; then
    kill -TERM "$runner_pid" 2>/dev/null || true
    for _ in $(seq 1 50); do
      if ! kill -0 "$runner_pid" 2>/dev/null; then break; fi
      sleep 0.1
    done
    if kill -0 "$runner_pid" 2>/dev/null; then kill -KILL "$runner_pid" 2>/dev/null || true; fi
  fi
  wait "$runner_pid" 2>/dev/null || true
  runner_pid=
}

cleanup() {
  terminate_runner
  rm -rf "$temporary"
}
trap cleanup EXIT HUP INT TERM

snapshot_init() {
  find "$runtime_tmp" -maxdepth 1 -type d -name 'osq-init.*' -print 2>/dev/null | LC_ALL=C sort > "$1"
}

snapshot_disposable() {
  find out/vm/disposable -maxdepth 1 -type f -name '*.raw' -print 2>/dev/null | LC_ALL=C sort > "$1"
}

snapshot_runners() {
  ps -axo pid=,comm= | awk '$2 ~ /\/osq-vm$/ { print $1 ":" $2 }' | LC_ALL=C sort > "$1"
}

snapshot_all() {
  local prefix=$1
  snapshot_init "$prefix.init"
  snapshot_disposable "$prefix.disposable"
  snapshot_runners "$prefix.runners"
}

assert_snapshot_equal() {
  local before=$1 after=$2 label=$3
  cmp "$before.init" "$after.init" >/dev/null || fail "$label init-share residue"
  cmp "$before.disposable" "$after.disposable" >/dev/null || fail "$label disposable-disk residue"
  cmp "$before.runners" "$after.runners" >/dev/null || fail "$label runner-process residue"
}

start_runner() {
  local rosetta=$1
  rm -f "$serial" "$runner_stderr" "$run_report"
  if [ "$rosetta" = yes ]; then
    ./scripts/vm/run.sh --rosetta --ssh-public-key "$temporary/id_ed25519.pub" --require-ssh \
      --noninteractive --serial-log "$serial" --run-report "$run_report" \
      >/dev/null 2> "$runner_stderr" &
  else
    ./scripts/vm/run.sh --ssh-public-key "$temporary/id_ed25519.pub" --require-ssh \
      --noninteractive --serial-log "$serial" --run-report "$run_report" \
      >/dev/null 2> "$runner_stderr" &
  fi
  runner_pid=$!
}

wait_for_ready_or_exit() {
  for _ in $(seq 1 450); do
    if grep -aq '^OSQ_READY ' "$serial" 2>/dev/null; then return 0; fi
    if ! kill -0 "$runner_pid" 2>/dev/null; then return 1; fi
    sleep 0.1
  done
  return 2
}

wait_for_runner_exit() {
  local seconds=$1
  for _ in $(seq 1 $((seconds * 10))); do
    if ! kill -0 "$runner_pid" 2>/dev/null; then return 0; fi
    sleep 0.1
  done
  return 1
}

mkdir -p out/logs out/reports out/vm/disposable
rm -f "$serial" "$runner_stderr" "$run_report" "$native_log" "$native_stderr" \
  "$rosetta_log" "$rosetta_stderr" "$ng_log" "$ui_log" "$fsd_log" \
  "$integrity_log" "$install_api_log" "$secret_log" "$cleanup_log" "$poweroff_stdout" \
  "$poweroff_stderr" "$evidence" "$harness_error"

python3 -m json.tool config/schemas/compatibility-evidence.v1.schema.json >/dev/null
python3 tests/compatibility/test_build_evidence.py
python3 tests/compatibility/test_validate_evidence.py
bash tests/compatibility/test_tls_fixture.sh
bash tests/compatibility/test_private_key_scan.sh
if python3 tests/compatibility/test_fsd_isolation.py > "$temporary/fsd-hostile.log" 2>&1; then
  fsd_hostile_status=0
else
  fsd_hostile_status=$?
fi
bash -n scripts/test/compatibility.sh tests/compatibility/guest-native.sh \
  scripts/test/private-key-scan.sh tests/compatibility/guest-rosetta.sh \
  tests/compatibility/test_tls_fixture.sh tests/compatibility/test_private_key_scan.sh \
  tests/compatibility/fixtures/bash-tooling.sh tests/compatibility/fixtures/create-test-ca.sh \
  tests/compatibility/fixtures/forward-public-stderr.sh
python3 -m py_compile tests/compatibility/build_evidence.py tests/compatibility/validate_evidence.py \
  tests/compatibility/check_fsd_isolation.py tests/compatibility/test_fsd_isolation.py \
  tests/compatibility/fixtures/python-tooling.py tests/compatibility/fixtures/https_server.py

[ "$(uname -m)" = arm64 ] || fail 'reference host architecture'
[ -f "$manifest" ] && [ ! -L "$manifest" ] || fail 'artifact manifest input'
[ -f "$base" ] && [ ! -L "$base" ] || fail 'base disk input'
[ "$(stat -f '%Lp' "$base")" = 444 ] || fail 'base disk mode is not 0444'
[ -f "$inrelease" ] && [ ! -L "$inrelease" ] || fail 'signed repository InRelease input'
for path in out/repository/compat/v1/dists/osq/InRelease out/repository/compat/v2/dists/osq/InRelease; do
  [ -f "$path" ] && [ ! -L "$path" ] || fail "fixed signed lifecycle repository missing: $path"
done
for package in python3 curl gcc binutils libc6-dev zlib1g-dev osq-compat-fixtures; do
  grep -q "^${package}|" "$artifact/package-lock.txt" || fail "stale image lacks mandatory package: $package"
done
if ! grep -qE '^(pkg-config|pkgconf)[|]' "$artifact/package-lock.txt"; then fail 'stale image lacks pkg-config provider'; fi

current_input_digest=$(
  find config packages scripts/image scripts/repo scripts/signer scripts/builder/package-lock-guest.sh \
    builder/lima/osq-signer.yaml -type f -print0 |
    LC_ALL=C sort -z | xargs -0 shasum -a 256 | shasum -a 256 | awk '{print $1}'
)
base_before=$(shasum -a 256 "$base" | awk '{print $1}')
base_bytes=$(stat -f '%z' "$base")
if python3 - "$manifest" "$current_input_digest" "$base" "$base_bytes" "$base_before" > "$integrity_log" 2>&1 <<'PY'
import json, pathlib, sys
manifest_path, input_digest, base_path, base_bytes, base_sha = sys.argv[1:]
value = json.loads(pathlib.Path(manifest_path).read_text(encoding="utf-8"))
expected_path = "out/artifacts/0.1.0-dev/osq-0.1.0-dev-arm64.raw"
if value.get("product") != "OS-Q" or value.get("version") != "0.1.0-dev" or value.get("architecture") != "arm64":
    raise SystemExit("manifest product identity mismatch")
if value.get("build_input_set_sha256") != input_digest:
    raise SystemExit("manifest build input set is stale")
base = value.get("artifacts", {}).get("base_disk", {})
if base != {"path": expected_path, "bytes": int(base_bytes), "sha256": base_sha} or base_path != expected_path:
    raise SystemExit("manifest base disk identity mismatch")
print("current_build_input_set_sha256=" + input_digest)
print("manifest_build_input_set_sha256=" + value["build_input_set_sha256"])
print("manifest_base_path=" + base["path"])
print("manifest_base_bytes=" + str(base["bytes"]))
print("manifest_base_sha256=" + base["sha256"])
print("current_base_sha256=" + base_sha)
print("result=PASS")
PY
then
  integrity_status=0
else
  integrity_status=$?
fi
[ "$integrity_status" -eq 0 ] || { cat "$integrity_log" >&2; fail 'current build input/manifest/base binding'; }

if grep -rnE 'installRosetta|VZLinuxRosettaDirectoryShare[.]install' vm-runner/Sources > "$temporary/rosetta-install-api.findings" 2>&1; then
  install_api_status=0
else
  install_api_status=$?
fi
if [ "$install_api_status" -ne 0 ] && [ "$install_api_status" -ne 1 ]; then fail 'Rosetta installation API scan error'; fi
install_api_findings=$(finding_count < "$temporary/rosetta-install-api.findings")
{
  sed 's/^/finding=/' "$temporary/rosetta-install-api.findings"
  printf 'rosetta_install_api_findings=%s\n' "$install_api_findings"
  if [ "$install_api_findings" -eq 0 ]; then printf 'result=PASS\n'; else printf 'result=FAIL\n'; fi
} > "$install_api_log"
[ "$install_api_findings" -eq 0 ] || fail 'runner contains a Rosetta installation call'
if [ "$install_api_findings" -eq 0 ]; then rosetta_installation_attempted=false; else rosetta_installation_attempted=true; fi

if make ui-test > "$ui_log" 2>&1; then
  ui_test_result=PASS
  printf '\nui_test_result=PASS\n' >> "$ui_log"
else
  ui_test_result=FAIL
  printf '\nui_test_result=FAIL\n' >> "$ui_log"
fi
[ "$ui_test_result" = PASS ] || { cat "$ui_log" >&2; fail 'ui-test/FSD boundary gate'; }
if python3 tests/compatibility/check_fsd_isolation.py \
  --exclude tests/compatibility/test_fsd_isolation.py \
  scripts vm-runner packages config tests > "$temporary/fsd-current.log" 2>&1; then
  fsd_status=0
else
  fsd_status=$?
fi
{ cat "$temporary/fsd-hostile.log"; cat "$temporary/fsd-current.log"; } > "$fsd_log"
fsd_findings=$(log_value "$fsd_log" non_ui_ui_dependency_count) || fail 'FSD scan count missing'
[ "$fsd_hostile_status" -eq 0 ] && [ "$fsd_status" -eq 0 ] && [ "$fsd_findings" -eq 0 ] || { cat "$fsd_log" >&2; fail 'non-UI source depends on the UI tree'; }

snapshot_all "$temporary/before"
manifest_sha=$(shasum -a 256 "$manifest" | awk '{print $1}')
inrelease_sha=$(shasum -a 256 "$inrelease" | awk '{print $1}')

ssh-keygen -q -t ed25519 -N '' -C '' -f "$temporary/id_ed25519"
host_fingerprint=$(ssh-keygen -lf "$temporary/id_ed25519.pub" -E sha256 | awk '{print $2}')
: > "$temporary/known_hosts"
chmod 0600 "$temporary/known_hosts"

# Probe by requesting Rosetta on the only prospective test VM. An unavailable
# host exits before VM creation; after residue proof we boot the one native VM.
ng_started=$(monotonic_ns)
rosetta_probe_started=$ng_started
start_runner yes
if wait_for_ready_or_exit; then
  launch_mode=rosetta
  rosetta_probe_status=0
  rosetta_skip_reason=
  rosetta_host_availability=installed
else
  wait_result=$?
  if [ "$wait_result" -eq 2 ]; then fail 'Rosetta VM readiness wait exceeded 45 seconds'; fi
  if wait "$runner_pid"; then rosetta_probe_status=0; else rosetta_probe_status=$?; fi
  runner_pid=
  rosetta_probe_ended=$(monotonic_ns)
  if [ "$rosetta_probe_status" -eq 78 ] && grep -qE '^OSQ_E_ROSETTA_NOT_SUPPORTED$' "$runner_stderr"; then
    rosetta_skip_reason=HOST_NOT_SUPPORTED
    rosetta_host_availability=notSupported
  elif [ "$rosetta_probe_status" -eq 78 ] && grep -qE '^OSQ_E_ROSETTA_NOT_INSTALLED$' "$runner_stderr"; then
    rosetta_skip_reason=HOST_NOT_INSTALLED
    rosetta_host_availability=notInstalled
  elif [ "$rosetta_probe_status" -eq 78 ] && grep -qE '^OSQ_E_ROSETTA_AVAILABILITY_UNKNOWN:' "$runner_stderr"; then
    rosetta_skip_reason=HOST_AVAILABILITY_UNKNOWN
    rosetta_host_availability=unknown
  elif [ "$rosetta_probe_status" -eq 70 ] && grep -qE '^OSQ_E_ROSETTA_SHARE_CREATE$' "$runner_stderr"; then
    cat "$runner_stderr" >&2
    fail 'Rosetta share creation failed on an installed host'
  else
    cat "$runner_stderr" >&2
    fail "unclassified Rosetta runner failure: $rosetta_probe_status"
  fi
  snapshot_all "$temporary/after-rosetta-probe"
  assert_snapshot_equal "$temporary/before" "$temporary/after-rosetta-probe" 'Rosetta preflight'
  start_runner no
  if wait_for_ready_or_exit; then
    :
  else
    result=$?
    if [ "$result" -eq 1 ]; then
      if wait "$runner_pid"; then runner_status=0; else runner_status=$?; fi
      runner_pid=
      cat "$runner_stderr" >&2
      fail "native compatibility VM exited before readiness: $runner_status"
    fi
    fail 'native compatibility VM readiness wait exceeded 45 seconds'
  fi
  launch_mode=native
fi

guest_ip=$(python3 - "$serial" "$host_fingerprint" <<'PY'
import ipaddress, json, pathlib, re, sys, uuid
serial_path, expected_fingerprint = sys.argv[1:]
rows = {kind: [] for kind in ("OSQ_SSH_KEY", "OSQ_IP", "OSQ_READY")}
for raw in pathlib.Path(serial_path).read_text(errors="replace").splitlines():
    line = raw.removesuffix("\r")
    for kind in rows:
        if line.startswith(kind + " "):
            rows[kind].append(json.loads(line[len(kind) + 1:]))
if not all(len(value) == 1 for value in rows.values()):
    raise SystemExit("structured record cardinality mismatch")
ack, ip_record, ready = rows["OSQ_SSH_KEY"][0], rows["OSQ_IP"][0], rows["OSQ_READY"][0]
if set(ack) != {"nonce", "fingerprint"} or not re.fullmatch(r"[0-9a-f]{64}", ack["nonce"]):
    raise SystemExit("SSH acknowledgment grammar mismatch")
if ack["fingerprint"] != expected_fingerprint:
    raise SystemExit("SSH acknowledgment fingerprint mismatch")
address = ipaddress.ip_address(ip_record["address"])
if address.version != 4 or ready != {"network": True, "ssh": True, "boot_id": ready.get("boot_id")}:
    raise SystemExit("IP/readiness contract mismatch")
uuid.UUID(ready["boot_id"])
print(str(address))
PY
) || fail 'strict serial record validation'

ssh_common=(-i "$temporary/id_ed25519" -o IdentitiesOnly=yes -o BatchMode=yes -o ConnectTimeout=10 \
  -o UserKnownHostsFile="$temporary/known_hosts")
ssh "${ssh_common[@]}" -o StrictHostKeyChecking=accept-new "developer@$guest_ip" \
  "rm -rf '$remote' && install -d -m 0700 '$remote'" >/dev/null 2> "$temporary/ssh-prepare.stderr" || fail 'prepare remote compatibility directory'
COPYFILE_DISABLE=1 tar --no-xattrs -cf - -C tests/compatibility fixtures guest-native.sh guest-rosetta.sh | \
  ssh "${ssh_common[@]}" -o StrictHostKeyChecking=yes "developer@$guest_ip" "tar -xf - -C '$remote'" \
  >/dev/null 2> "$temporary/ssh-upload.stderr" || fail 'upload public compatibility fixtures'

if ssh "${ssh_common[@]}" -o StrictHostKeyChecking=yes "developer@$guest_ip" \
  "bash '$remote/guest-native.sh' '$remote/fixtures' '$remote/work'" > "$native_log" 2> "$native_stderr"; then
  native_status=0
else
  native_status=$?
fi
[ "$native_status" -eq 0 ] || { cat "$native_stderr" >&2; fail "native compatibility guest exit $native_status"; }
for test_id in CP-001 CP-002 CP-003 CP-004 CP-005 CP-006 CP-007 CP-008; do
  [ "$(grep -c "^OSQ_TEST|${test_id}|" "$native_log")" -eq 1 ] || fail "$test_id evidence cardinality"
done
grep -Fx 'OSQ_GUEST_CLEANUP|https_process_residue|0' "$native_log" >/dev/null || fail 'guest HTTPS cleanup evidence'
guest_https_process_residue=$(awk -F'|' '$1 == "OSQ_GUEST_CLEANUP" && $2 == "https_process_residue" {print $3; found=1} END {if (!found) exit 1}' "$native_log") || fail 'guest HTTPS cleanup count missing'
case "$guest_https_process_residue" in *[!0-9]*|'') fail 'guest HTTPS cleanup count grammar' ;; esac

if [ "$launch_mode" = rosetta ]; then
  if ssh "${ssh_common[@]}" -o StrictHostKeyChecking=yes "developer@$guest_ip" \
    "bash '$remote/guest-rosetta.sh'" > "$rosetta_log" 2> "$rosetta_stderr"; then
    rosetta_guest_status=0
  else
    rosetta_guest_status=$?
  fi
  if [ "$rosetta_guest_status" -ne 0 ] && [ "$rosetta_guest_status" -ne 77 ]; then
    cat "$rosetta_stderr" >&2
    fail "CP-009 Rosetta execution failure: $rosetta_guest_status"
  fi
  [ "$(grep -c '^OSQ_TEST|CP-009|' "$rosetta_log")" -eq 1 ] || fail 'CP-009 guest evidence cardinality'
else
  : > "$rosetta_stderr"
  {
    printf 'OSQ_OBS|CP-009|host_availability|%s\n' "$rosetta_host_availability"
    printf 'OSQ_OBS|CP-009|guest_activation|notAttempted\n'
    printf 'OSQ_OBS|CP-009|static_result|SKIP\n'
    printf 'OSQ_OBS|CP-009|dynamic_result|SKIP\n'
    printf 'OSQ_TEST|CP-009|host_monotonic|%s|%s|%s|SKIP|%s\n' \
      "$rosetta_probe_started" "$rosetta_probe_ended" "$rosetta_probe_status" "$rosetta_skip_reason"
  } > "$rosetta_log"
fi

guest_temp_residue=$(ssh "${ssh_common[@]}" -o StrictHostKeyChecking=yes "developer@$guest_ip" \
  "rm -rf '$remote'; residue=\$(find /tmp -maxdepth 1 -name 'osq-g007-rosetta-*' -print | wc -l | tr -d '[:space:]'); \
printf '%s\\n' \"\$residue\"; test ! -e '$remote' && ! pgrep -f '[h]ttps_server.py' && test \"\$residue\" -eq 0" \
  2> "$temporary/ssh-cleanup.stderr") || fail 'guest compatibility temp/process cleanup'
case "$guest_temp_residue" in *[!0-9]*|'') fail 'guest compatibility residue count grammar' ;; esac
[ "$guest_temp_residue" -eq 0 ] || fail 'guest compatibility temporary-file residue'

if ssh "${ssh_common[@]}" -o StrictHostKeyChecking=yes "developer@$guest_ip" \
  'sudo -n /usr/bin/systemd-run --quiet --collect --no-block --unit=osq-poweroff --on-active=1s --timer-property=AccuracySec=100ms /usr/bin/systemctl --no-block poweroff' > "$poweroff_stdout" 2> "$poweroff_stderr"; then
  poweroff_status=0
else
  poweroff_status=$?
fi
[ "$poweroff_status" -eq 0 ] || fail "guest poweroff SSH exit $poweroff_status"
[ ! -s "$poweroff_stdout" ] && [ ! -s "$poweroff_stderr" ] || fail 'guest poweroff emitted output'
wait_for_runner_exit 20 || fail 'runner did not exit after guest poweroff'
if wait "$runner_pid"; then runner_status=0; else runner_status=$?; fi
runner_pid=
[ "$runner_status" -eq 0 ] || { cat "$runner_stderr" >&2; fail "runner exit after compatibility VM: $runner_status"; }

snapshot_all "$temporary/after"
assert_snapshot_equal "$temporary/before" "$temporary/after" 'G007 final cleanup'
base_after=$(shasum -a 256 "$base" | awk '{print $1}')
[ "$base_after" = "$base_before" ] && [ "$(stat -f '%Lp' "$base")" = 444 ] || fail 'base disk changed'

init_residue=$(comm -13 "$temporary/before.init" "$temporary/after.init" | wc -l | tr -d ' ')
disposable_residue=$(comm -13 "$temporary/before.disposable" "$temporary/after.disposable" | wc -l | tr -d ' ')
runner_residue=$(comm -13 "$temporary/before.runners" "$temporary/after.runners" | wc -l | tr -d ' ')
{
  printf 'init_share_residue=%s\n' "$init_residue"
  printf 'disposable_disk_residue=%s\n' "$disposable_residue"
  printf 'runner_process_residue=%s\n' "$runner_residue"
  printf 'guest_https_process_residue=%s\n' "$guest_https_process_residue"
  printf 'guest_compat_temp_residue=%s\n' "$guest_temp_residue"
  if [ "$init_residue" -eq 0 ] && [ "$disposable_residue" -eq 0 ] && [ "$runner_residue" -eq 0 ] && \
    [ "$guest_https_process_residue" -eq 0 ] && [ "$guest_temp_residue" -eq 0 ]; then
    printf 'result=PASS\n'
  else
    printf 'result=FAIL\n'
  fi
} > "$cleanup_log"

ng_ended=$(monotonic_ns)
{
  printf 'OSQ_OBS|NG-008|native_tests_completed|true\n'
  printf 'OSQ_OBS|NG-008|silent_install_attempted|%s\n' "$rosetta_installation_attempted"
  printf 'OSQ_OBS|NG-008|launch_mode|%s\n' "$launch_mode"
  printf 'OSQ_OBS|NG-008|interval_scope|rosetta-probe-through-final-cleanup\n'
  printf 'OSQ_OBS|NG-008|guest_https_process_residue|%s\n' "$guest_https_process_residue"
  printf 'OSQ_OBS|NG-008|guest_compat_temp_residue|%s\n' "$guest_temp_residue"
  printf 'OSQ_TEST|NG-008|host_monotonic|%s|%s|0|PASS\n' "$ng_started" "$ng_ended"
} > "$ng_log"

if committed_secret_findings=$(bash "$secret_scanner" tree "$repo_root"); then
  :
else
  secret_scan_status=$?
  fail "committed private-key scan failed closed with status $secret_scan_status"
fi
if runtime_secret_findings=$(bash "$secret_scanner" files \
  "$native_log" "$native_stderr" "$rosetta_log" "$rosetta_stderr" "$ng_log" \
  "$serial" "$run_report" "$integrity_log" "$install_api_log" "$ui_log" \
  "$fsd_log" "$cleanup_log"); then
  :
else
  secret_scan_status=$?
  fail "runtime private-key scan failed closed with status $secret_scan_status"
fi
case "$committed_secret_findings:$runtime_secret_findings" in
  *[!0-9:]*|:*|*:) fail 'private-key finding count grammar' ;;
esac
{
  printf 'committed_secret_findings=%s\n' "$committed_secret_findings"
  printf 'runtime_secret_findings=%s\n' "$runtime_secret_findings"
  if [ "$committed_secret_findings" -eq 0 ] && [ "$runtime_secret_findings" -eq 0 ]; then
    printf 'result=PASS\n'
  else
    printf 'result=FAIL\n'
  fi
} > "$secret_log"
[ "$committed_secret_findings" -eq 0 ] || fail 'committed private-key material found'
[ "$runtime_secret_findings" -eq 0 ] || fail 'private-key material leaked into G007 evidence'
[ ! -e "$harness_error" ] || fail 'unexpected ERR trap diagnostics exist on PASS path'

python3 tests/compatibility/build_evidence.py \
  --destination "$evidence" --native-log "$native_log" --rosetta-log "$rosetta_log" --ng-log "$ng_log" \
  --native-evidence-path "$native_log" --rosetta-evidence-path "$rosetta_log" --ng-evidence-path "$ng_log" \
  --host-version "$(sw_vers -productVersion)" --host-build "$(sw_vers -buildVersion)" \
  --manifest-path "$manifest" --manifest-sha256 "$manifest_sha" \
  --inrelease-path "$inrelease" --inrelease-sha256 "$inrelease_sha" \
  --base-path "$base" --base-before "$base_before" --base-after "$base_after" \
  --build-input-set-sha256 "$current_input_digest" --manifest-build-input-set-sha256 "$(log_value "$integrity_log" manifest_build_input_set_sha256)" \
  --manifest-base-bytes "$base_bytes" --manifest-base-sha256 "$(log_value "$integrity_log" manifest_base_sha256)" \
  --init-residue "$init_residue" --disposable-residue "$disposable_residue" --runner-residue "$runner_residue" \
  --https-residue "$guest_https_process_residue" --guest-temp-residue "$guest_temp_residue" \
  --committed-secret-findings "$committed_secret_findings" --runtime-secret-findings "$runtime_secret_findings" \
  --install-api-findings "$install_api_findings" --non-ui-ui-dependencies "$fsd_findings" --ui-test-result "$ui_test_result" \
  --integrity-log "$integrity_log" --install-api-log "$install_api_log" --ui-log "$ui_log" \
  --fsd-log "$fsd_log" --secret-log "$secret_log" --cleanup-log "$cleanup_log"
python3 tests/compatibility/validate_evidence.py "$evidence" --repo-root "$repo_root"

printf 'OSQ: CP-001 CP-002 CP-003 CP-004 CP-005 CP-006 CP-007 CP-008 CP-009 NG-008 compatibility E2E PASS\n'
