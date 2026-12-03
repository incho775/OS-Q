#!/usr/bin/env bash
set -Eeuo pipefail
IFS=$'\n\t'

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)
cd "$repo_root"

work=out/performance/g008
report=out/reports/metrics.json
artifact=out/artifacts/0.1.0-dev
manifest=$artifact/artifact-manifest.json
base=$artifact/osq-0.1.0-dev-arm64.raw
runner=vm-runner/.build/release/osq-vm
runtime_tmp=${TMPDIR:-/tmp}
temporary=$(mktemp -d "$runtime_tmp/osq-g008-performance.XXXXXX")
runner_pid=

fail() {
  printf 'OSQ_E_PERFORMANCE_ASSERT: %s\n' "$*" >&2
  exit 1
}

terminate_runner() {
  [[ -n "$runner_pid" ]] || return 0
  if kill -0 "$runner_pid" 2>/dev/null; then
    kill -TERM "$runner_pid" 2>/dev/null || true
    for _ in $(seq 1 50); do
      kill -0 "$runner_pid" 2>/dev/null || break
      sleep 0.1
    done
    if kill -0 "$runner_pid" 2>/dev/null; then
      kill -KILL "$runner_pid" 2>/dev/null || true
    fi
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
  find "$runtime_tmp" -maxdepth 1 -type d -name 'osq-init.*' -print 2>/dev/null | LC_ALL=C sort
}

snapshot_disposable() {
  find out/vm/disposable -maxdepth 1 -type f -name '*.raw' -print 2>/dev/null | LC_ALL=C sort
}

snapshot_runners() {
  ps -axo pid=,comm= | awk '$2 ~ /\/osq-vm$/ { print $1 ":" $2 }' | LC_ALL=C sort
}

wait_for_runner_exit() {
  for _ in $(seq 1 300); do
    if kill -0 "$runner_pid" 2>/dev/null; then
      sleep 0.1
    else
      return 0
    fi
  done
  return 1
}

count_lines() {
  awk 'END { print NR + 0 }' "$1"
}

[[ -f "$manifest" && ! -L "$manifest" ]] || fail 'artifact manifest input policy'
[[ -f "$base" && ! -L "$base" && $(stat -f '%Lp' "$base") == 444 ]] || fail 'base disk input policy'
for required in "$artifact/osq-0.1.0-dev-arm64.raw.zst" "$artifact/fsck.log" "$artifact/SHA256SUMS" out/logs/IM-002.log tests/performance/guest-observe.sh; do
  [[ -f "$required" && ! -L "$required" ]] || fail "required evidence missing: $required"
done

python3 tests/performance/prepare_performance_outputs.py --root "$repo_root" --manifest "$manifest" \
  --temporary-binding "$temporary/build-input-binding.json"
mkdir -p out/vm/disposable

python3 tests/performance/collect_host.py > "$work/host-before.json"
python3 - "$work/host-before.json" <<'PY'
import json, sys
value=json.load(open(sys.argv[1], encoding="utf-8"))
if value.get("valid_for_thresholds") is not True or value.get("invalid_reasons") != []:
    raise SystemExit("OSQ_E_PERFORMANCE_HOST_INVALID: " + repr(value.get("invalid_reasons")))
PY

swift build --package-path vm-runner -c release >/dev/null
codesign --force --sign - --entitlements vm-runner/osq-vm.entitlements "$runner" >/dev/null
[[ -f "$runner" && ! -L "$runner" ]] || fail 'release runner build output'
ssh-keygen -q -t ed25519 -N '' -C '' -f "$temporary/id_ed25519"

snapshot_init > "$work/init-baseline.txt"
snapshot_disposable > "$work/disposable-baseline.txt"
snapshot_runners > "$work/runner-baseline.txt"
base_sha=$(shasum -a 256 "$base" | awk '{print $1}')
base_mode=0444

for sequence in 1 2 3 4 5; do
  prefix=$work/run-$sequence
  serial=$prefix-serial.log
  run_report=$prefix-run.json
  metrics=$prefix-metrics.json
  stderr=$prefix-stderr.log
  poweroff=$prefix-poweroff.json
  lifecycle=$prefix-lifecycle.json
  known_hosts=$prefix-known_hosts
  : > "$known_hosts"
  chmod 0600 "$known_hosts"
  ssh_common=(-i "$temporary/id_ed25519" -o IdentitiesOnly=yes -o BatchMode=yes -o ConnectTimeout=10 -o LogLevel=ERROR -o UserKnownHostsFile="$known_hosts")
  snapshot_init > "$prefix-init-before.txt"
  snapshot_disposable > "$prefix-disposable-before.txt"
  snapshot_runners > "$prefix-runner-before.txt"

  "$runner" --manifest "$manifest" --ssh-public-key "$temporary/id_ed25519.pub" --require-ssh --noninteractive \
    --serial-log "$serial" --run-report "$run_report" --metrics "$metrics" \
    >/dev/null 2>"$stderr" &
  runner_pid=$!
  tests/performance/wait-for-ready.sh "$serial" "$runner_pid" 120 1 || fail "run $sequence did not reach OSQ_READY"

  snapshot_init > "$prefix-init-active.txt"
  snapshot_disposable > "$prefix-disposable-active.txt"
  snapshot_runners > "$prefix-runner-active.txt"
  observed_init=$(comm -13 "$prefix-init-before.txt" "$prefix-init-active.txt" | awk 'END { print NR + 0 }')
  observed_disposable=$(comm -13 "$prefix-disposable-before.txt" "$prefix-disposable-active.txt" | awk 'END { print NR + 0 }')
  observed_runner=$(comm -13 "$prefix-runner-before.txt" "$prefix-runner-active.txt" | awk 'END { print NR + 0 }')
  [[ $observed_init -eq 1 && $observed_disposable -eq 1 && $observed_runner -eq 1 ]] || fail "run $sequence exactly-one runtime observation"

  guest_ip=$(python3 - "$serial" <<'PY'
import json, pathlib, sys
rows=[]
for raw in pathlib.Path(sys.argv[1]).read_text(errors="replace").splitlines():
    if raw.startswith("OSQ_IP "):
        rows.append(json.loads(raw[len("OSQ_IP "):])["address"])
if len(rows) != 1:
    raise SystemExit("OSQ_E_PERFORMANCE_IP_CARDINALITY")
print(rows[0])
PY
)
  if [[ $sequence -eq 1 ]]; then
    ssh "${ssh_common[@]}" -o StrictHostKeyChecking=accept-new "developer@$guest_ip" 'sh -s' \
      < tests/performance/guest-observe.sh > "$work/run-1-observe.json" 2> "$work/run-1-observe.stderr"
    [[ ! -s "$work/run-1-observe.stderr" ]] || fail 'guest observation stderr'
  fi
  if ssh "${ssh_common[@]}" -o StrictHostKeyChecking=accept-new "developer@$guest_ip" \
    'sudo -n /usr/bin/systemd-run --quiet --collect --no-block --unit=osq-poweroff --on-active=1s --timer-property=AccuracySec=100ms /usr/bin/systemctl --no-block poweroff' >/dev/null 2>"$prefix-poweroff.stderr"; then
    poweroff_status=0
  else
    poweroff_status=$?
  fi
  [[ $poweroff_status -eq 0 && ! -s "$prefix-poweroff.stderr" ]] || fail "run $sequence poweroff status"
  python3 - "$poweroff" "$poweroff_status" <<'PY'
import json, pathlib, sys
pathlib.Path(sys.argv[1]).write_text(json.dumps({"exit_code":int(sys.argv[2])}, sort_keys=True)+"\n")
PY
  wait_for_runner_exit || fail "run $sequence runner exit timeout"
  if wait "$runner_pid"; then runner_status=0; else runner_status=$?; fi
  runner_pid=
  [[ $runner_status -eq 0 ]] || fail "run $sequence runner exit $runner_status"
  [[ -f "$metrics" && -f "$run_report" ]] || fail "run $sequence runner evidence missing"

  snapshot_init > "$prefix-init-after.txt"
  snapshot_disposable > "$prefix-disposable-after.txt"
  snapshot_runners > "$prefix-runner-after.txt"
  cmp "$prefix-init-before.txt" "$prefix-init-after.txt" >/dev/null || fail "run $sequence init-share residue"
  cmp "$prefix-disposable-before.txt" "$prefix-disposable-after.txt" >/dev/null || fail "run $sequence disposable residue"
  cmp "$prefix-runner-before.txt" "$prefix-runner-after.txt" >/dev/null || fail "run $sequence runner residue"
  current_base_sha=$(shasum -a 256 "$base" | awk '{print $1}')
  current_base_mode=$(stat -f '%Lp' "$base")
  [[ $current_base_sha == "$base_sha" && $current_base_mode == 444 ]] || fail "run $sequence changed finalized base"
  python3 - "$lifecycle" "$runner_status" "$observed_runner" "$observed_init" "$observed_disposable" \
    "$base_sha" "$current_base_sha" "$base_mode" "0$current_base_mode" \
    "$(count_lines "$work/init-baseline.txt")" "$(count_lines "$prefix-init-after.txt")" \
    "$(count_lines "$work/disposable-baseline.txt")" "$(count_lines "$prefix-disposable-after.txt")" \
    "$(count_lines "$work/runner-baseline.txt")" "$(count_lines "$prefix-runner-after.txt")" <<'PY'
import json, pathlib, sys
keys=("runner_exit_code","observed_runner_count","observed_init_share_count","observed_disposable_count")
value={key:int(raw) for key,raw in zip(keys,sys.argv[2:6])}
value.update({"base_sha256_before":sys.argv[6],"base_sha256_after":sys.argv[7],"base_mode_before":sys.argv[8],"base_mode_after":sys.argv[9]})
counts=tuple(map(int,sys.argv[10:16]))
value.update(dict(zip(("init_share_baseline_count","init_share_final_count","disposable_baseline_count","disposable_final_count","runner_baseline_count","runner_final_count"),counts)))
value["no_residue"]=counts[0]==counts[1] and counts[2]==counts[3] and counts[4]==counts[5]
pathlib.Path(sys.argv[1]).write_text(json.dumps(value,sort_keys=True)+"\n")
PY
done

python3 tests/performance/collect_host.py > "$work/host-after.json"
python3 tests/performance/build_metrics.py --work-dir "$work" --host-before "$work/host-before.json" \
  --host-after "$work/host-after.json" --runner-binary "$runner" --output "$report"
python3 tests/performance/validate_metrics.py "$report"
printf 'OSQ: PF-001 PF-002 PF-003 PF-004 PF-005 PASS\n'
