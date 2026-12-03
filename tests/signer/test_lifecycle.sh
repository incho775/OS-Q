#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)
temporary=$(mktemp -d "${TMPDIR:-/tmp}/osq-signer-lifecycle.XXXXXX")
cleanup_test() {
  if [[ -f "$temporary/live.pid" ]]; then kill "$(cat "$temporary/live.pid")" 2>/dev/null || true; fi
  rm -rf "$temporary"
}
trap cleanup_test EXIT

fail() { printf 'OSQ_E_SIGNER_TEST: %s\n' "$*" >&2; exit 1; }
run=$repo_root/scripts/signer/run.sh
recover=$repo_root/scripts/signer/recover.sh
validator=$repo_root/scripts/signer/validate-lifecycle.py
[ -x "$run" ] || fail 'signer lifecycle runner is missing'
[ -x "$recover" ] || fail 'signer recovery command is missing'
[ -x "$validator" ] || fail 'signer receipt validator is missing'

state=$temporary/state
lima_home=$temporary/lima
mkdir -p "$state" "$lima_home/osqs-k-aaaaaaaaaaaaaaaaaaaa"
printf '%s\n' osqs-k-aaaaaaaaaaaaaaaaaaaa > "$state/instances"
calls=$temporary/limactl.calls
fake_lima=$temporary/limactl
cat > "$fake_lima" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$*" >> "$OSQ_FAKE_CALLS"
instances=$OSQ_FAKE_STATE/instances
case "$1" in
  --version)
    printf 'limactl version 1.1.1\n'
    ;;
  list)
    if [ "${2:-}" = --json ]; then
      while IFS= read -r name; do
        [ -n "$name" ] || continue
        pid=$(cat "$LIMA_HOME/$name/ha.pid" 2>/dev/null || printf 99999999)
        instance_dir=$LIMA_HOME/$name
        if [ "${OSQ_FAKE_JSON_MISMATCH:-0}" = 1 ]; then instance_dir=$LIMA_HOME/not-the-owned-instance; fi
        if [ "${OSQ_FAKE_CLEANUP_PID_MISMATCH:-0}" = 1 ] \
          && [ -f "$OSQ_FAKE_STATE/cleanup-pid-mismatch" ]; then
          pid=$((pid + 1))
        fi
        printf '{"name":"%s","dir":"%s","vmType":"vz","arch":"aarch64","hostAgentPID":%s}\n' \
          "$name" "$instance_dir" "$pid"
      done < "$instances"
    else
      cat "$instances"
    fi
    ;;
  start)
    [ "$2" = --name ]
    name=$3
    printf '%s\n' "$name" >> "$instances"
    mkdir -p "$LIMA_HOME/$name"
    if [ -n "${OSQ_FAKE_LIVE_PID_FILE:-}" ]; then
      sleep 20 &
      printf '%s\n' "$!" > "$LIMA_HOME/$name/ha.pid"
      printf '%s\n' "$!" > "$OSQ_FAKE_LIVE_PID_FILE"
    else
      printf '99999999\n' > "$LIMA_HOME/$name/ha.pid"
    fi
    if [ "${OSQ_FAKE_START_PARTIAL:-0}" = 1 ]; then exit 77; fi
    ;;
  shell)
    name=$2
    shift 3
    command_line=$*
    if [[ "$command_line" =~ ^sudo[[:space:]]tee[[:space:]]/run/(package-lock-guest\.sh|signer\.top-level|signer\.list|builder\.list|keygen-guest\.sh|sign-guest\.sh)$ ]]; then
      cat >/dev/null
    elif [[ "$command_line" == *'tee /run/'* ]]; then
      printf 'unprivileged or unexpected signer staging command: %s\n' "$command_line" >&2
      exit 96
    elif [[ "$command_line" == *'package-lock-guest.sh provision-subset '* ]]; then
      :
    elif [[ "$command_line" == *'keygen-guest.sh generate '* ]]; then
      case "${OSQ_FAKE_SIGNAL_ON_GENERATE:-}" in
        HUP) kill -HUP "$PPID"; exit 129 ;;
        INT) kill -INT "$PPID"; exit 130 ;;
        TERM) kill -TERM "$PPID"; exit 143 ;;
      esac
      :
    elif [[ "$command_line" == *'keygen-guest.sh export-private '* ]]; then
      printf '%s\n' "$OSQ_FAKE_PRIVATE"
    elif [[ "$command_line" == *'keygen-guest.sh export-public '* ]]; then
      printf 'PUBLIC\n'
    elif [[ "$command_line" == *'keygen-guest.sh fingerprint '* ]]; then
      printf '%s\n' AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
    elif [[ "$command_line" == *'/security.status' ]]; then
      if [ "${OSQ_FAKE_CLEANUP_PID_MISMATCH:-0}" = 1 ]; then
        : > "$OSQ_FAKE_STATE/cleanup-pid-mismatch"
      fi
      if [ -n "${OSQ_FAKE_REPORT_COLLISION:-}" ]; then
        printf keep > "$OSQ_FAKE_REPORT_COLLISION"
      fi
      if [ -n "${OSQ_FAKE_OUTPUT_COLLISION:-}" ]; then
        mkdir "$OSQ_FAKE_OUTPUT_COLLISION"
        printf keep > "$OSQ_FAKE_OUTPUT_COLLISION/sentinel"
      fi
      printf 'OSQ_SIGNER_SECURITY tmpfs=tmpfs swap=0 core=0\n'
    else
      printf 'unexpected fake shell command: %s\n' "$command_line" >&2
      exit 97
    fi
    ;;
  info)
    printf '{"name":"%s"}\n' "$2"
    ;;
  delete)
    [ "$2" = --force ]
    name=$3
    if [ "${OSQ_FAKE_DELETE_FAIL:-0}" = 1 ]; then exit 88; fi
    pid=$(cat "$LIMA_HOME/$name/ha.pid" 2>/dev/null || true)
    if [ "${OSQ_FAKE_PID_RESIDUE:-0}" != 1 ] && [[ "$pid" =~ ^[1-9][0-9]*$ ]]; then kill "$pid" 2>/dev/null || true; fi
    if [ "${OSQ_FAKE_LIST_RESIDUE:-0}" != 1 ]; then
      grep -Fvx "$name" "$instances" > "$instances.next" || true
      mv "$instances.next" "$instances"
    fi
    if [ "${OSQ_FAKE_DIR_RESIDUE:-0}" != 1 ] && [ "${OSQ_FAKE_PID_RESIDUE:-0}" != 1 ]; then
      rm -rf "$LIMA_HOME/$name"
    fi
    ;;
  *) exit 98 ;;
esac
SH
chmod +x "$fake_lima"

fixture_image=$temporary/debian.qcow2
printf fixture > "$fixture_image"
image_sha256=$(shasum -a 256 "$fixture_image" | awk '{print $1}')
image_sha512=$(shasum -a 512 "$fixture_image" | awk '{print $1}')
lock=$temporary/versions.lock
sed -e "s|^BUILDER_IMAGE_PUBLISHED_SHA512=.*|BUILDER_IMAGE_PUBLISHED_SHA512=$image_sha512|" \
  "$repo_root/config/versions.lock" > "$lock"
receipt=$temporary/image-receipt.json
python3 - "$receipt" "$fixture_image" "$lock" <<'PY'
import hashlib, json, pathlib, sys
lock = dict(line.split("=", 1) for line in pathlib.Path(sys.argv[3]).read_text().splitlines()
            if line and not line.startswith("#"))
data = pathlib.Path(sys.argv[2]).read_bytes()
pathlib.Path(sys.argv[1]).write_text(json.dumps({
    "builder_image_ref": lock["BUILDER_IMAGE_REF"],
    "cache_path": sys.argv[2],
    "source_url": lock["BUILDER_IMAGE_URL"],
    "checksum_manifest_url": lock["BUILDER_IMAGE_CHECKSUM_MANIFEST_URL"],
    "published_sha512": hashlib.sha512(data).hexdigest(),
    "sha512_provenance": "debian_published",
    "derived_sha256": hashlib.sha256(data).hexdigest(),
    "derived_sha256_provenance": "derived_after_published_sha512_verification",
}) + "\n", encoding="utf-8")
PY

output=$temporary/keygen-output
secret='OSQ-SECRET-SENTINEL-7f1094f4'
common_env=(
  OSQ_SIGNER_TESTING=1
  OSQ_SIGNER_NONCES=aaaaaaaaaaaaaaaaaaaa,bbbbbbbbbbbbbbbbbbbb
  OSQ_LOCK_FILE="$lock"
  OSQ_LIMACTL="$fake_lima"
  OSQ_LIMA_HOME="$lima_home"
  OSQ_BUILDER_IMAGE_RECEIPT="$receipt"
  OSQ_SIGNER_STATE_ROOT="$temporary/signer-state"
  OSQ_SIGNER_REPORT_ROOT="$temporary/reports"
  OSQ_SIGNER_ABSENCE_ATTEMPTS=2
  OSQ_FAKE_CALLS="$calls"
  OSQ_FAKE_STATE="$state"
  OSQ_FAKE_PRIVATE="$secret"
  LIMA_HOME="$lima_home"
)
env "${common_env[@]}" "$run" --operation keygen --epoch 1784246400 --output "$output" >/dev/null
[ "$(cat "$output/osq-repo-signing-private.asc")" = "$secret" ] || fail 'keygen private stream'
[ "$(cat "$output/fingerprint")" = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA ] || fail 'keygen fingerprint stream'
grep -F 'start --name osqs-k-bbbbbbbbbbbbbbbbbbbb' "$calls" >/dev/null || fail 'collision was not skipped'
if grep -F 'delete --force osqs-k-aaaaaaaaaaaaaaaaaaaa' "$calls" >/dev/null; then
  fail 'pre-existing collision was deleted'
fi
receipt_path=$(find "$temporary/reports" -type f -name 'signer-keygen-*.json' -print)
python3 "$validator" "$receipt_path" >/dev/null
python3 - "$receipt_path" "$image_sha256" <<'PY'
import json, sys
value = json.load(open(sys.argv[1], encoding="utf-8"))
assert value["instance_name"] == "osqs-k-bbbbbbbbbbbbbbbbbbbb"
assert value["image_sha256"] == sys.argv[2]
assert len(value["image_sha512"]) == 128
assert value["tmpfs_check"] == "PASS"
assert value["swap_check"] == "PASS"
assert value["core_check"] == "PASS"
assert value["private_builder_transfer_count"] == 0
assert all(value[key] == "PASS" for key in (
    "delete_check", "list_absence_check", "instance_dir_absence_check",
    "diffdisk_absence_check", "hostagent_pid_absence_check", "status"))
PY
[ ! -e "$temporary/signer-state/locks/signer.lock" ] || fail 'successful lifecycle retained lock'

# Exact unowned state/config/report collisions are skipped without mutation.
mkdir -p "$temporary/signer-state/pending/osqs-k-77777777777777777777"
printf keep > "$temporary/signer-state/pending/osqs-k-77777777777777777777/sentinel"
ln -s "$temporary/does-not-exist" "$temporary/signer-state/configs/osqs-k-88888888888888888888.yaml"
printf keep > "$temporary/reports/signer-keygen-99999999999999999999.json"
collision_output=$temporary/state-collision-output
env "${common_env[@]}" \
  OSQ_SIGNER_NONCES=77777777777777777777,88888888888888888888,99999999999999999999,abababababababababab \
  "$run" --operation keygen --epoch 1784246400 --output "$collision_output" >/dev/null
[ -f "$temporary/signer-state/pending/osqs-k-77777777777777777777/sentinel" ] || fail 'pending collision was mutated'
[ -L "$temporary/signer-state/configs/osqs-k-88888888888888888888.yaml" ] || fail 'config collision was mutated'
[ "$(cat "$temporary/reports/signer-keygen-99999999999999999999.json")" = keep ] || fail 'report collision was mutated'
grep -F 'start --name osqs-k-abababababababababab' "$calls" >/dev/null || fail 'state collision sequence not skipped'

# A report collision appearing after nonce selection is never replaced or treated
# as a publication directory.
late_report_nonce=adadadadadadadadadad
late_report=$temporary/reports/signer-keygen-$late_report_nonce.json
set +e
env "${common_env[@]}" OSQ_SIGNER_NONCES="$late_report_nonce" OSQ_FAKE_REPORT_COLLISION="$late_report" \
  "$run" --operation keygen --epoch 1784246400 --output "$temporary/late-report-output" \
  >/dev/null 2>"$temporary/late-report-collision.err"
status=$?
set -e
[ "$status" -eq 65 ] || fail 'publication-time report collision did not fail closed'
[ "$(cat "$late_report")" = keep ] || fail 'publication-time report collision was mutated'
[ ! -e "$late_report/lifecycle.json" ] || fail 'lifecycle receipt was nested into report collision'
[ ! -e "$temporary/late-report-output" ] || fail 'report collision promoted output'
[ -f "$temporary/signer-state/locks/signer.lock/owner.json" ] || fail 'report collision lost ownership'
env "${common_env[@]}" "$recover" >/dev/null

# A pre-existing output is never nested into or removed by publication.
mkdir "$temporary/unowned-output"
printf keep > "$temporary/unowned-output/sentinel"
calls_before=$(wc -l < "$calls" | tr -d ' ')
set +e
env "${common_env[@]}" OSQ_SIGNER_NONCES=cdcdcdcdcdcdcdcdcdcd \
  "$run" --operation keygen --epoch 1784246400 --output "$temporary/unowned-output" \
  >/dev/null 2>"$temporary/output-collision.err"
status=$?
set -e
[ "$status" -eq 65 ] || fail 'pre-existing output did not fail closed'
[ "$(cat "$temporary/unowned-output/sentinel")" = keep ] || fail 'pre-existing output was mutated'
[ "$(wc -l < "$calls" | tr -d ' ')" -eq "$calls_before" ] || fail 'output collision reached Lima'

# A publication-time output collision is preserved without nesting owned private output.
late_output=$temporary/late-unowned-output
set +e
env "${common_env[@]}" OSQ_SIGNER_NONCES=dcdcdcdcdcdcdcdcdcdc OSQ_FAKE_OUTPUT_COLLISION="$late_output" \
  "$run" --operation keygen --epoch 1784246400 --output "$late_output" \
  >/dev/null 2>"$temporary/late-output-collision.err"
status=$?
set -e
[ "$status" -eq 65 ] || fail 'publication-time output collision did not fail closed'
[ "$(cat "$late_output/sentinel")" = keep ] || fail 'publication-time output collision was mutated'
[ "$(find "$late_output" -mindepth 1 -maxdepth 1 -print | wc -l | tr -d ' ')" -eq 1 ] || \
  fail 'owned output was nested into publication-time collision'
[ -f "$temporary/signer-state/locks/signer.lock/owner.json" ] || fail 'output collision lost ownership'
[ ! -e "$temporary/reports/signer-keygen-dcdcdcdcdcdcdcdcdcdc.json" ] || \
  fail 'output collision published a PASS lifecycle receipt'
env "${common_env[@]}" "$recover" >/dev/null

# Run cleanup must reject a changed current hostAgentPID before issuing delete,
# independently of the recovery command's JSON mismatch guard.
cleanup_pid_nonce=dededededededededede
cleanup_pid_name=osqs-k-$cleanup_pid_nonce
delete_calls_before=$(awk -v expected="delete --force $cleanup_pid_name" '$0 == expected {count++} END {print count + 0}' "$calls")
set +e
env "${common_env[@]}" OSQ_SIGNER_NONCES="$cleanup_pid_nonce" OSQ_FAKE_CLEANUP_PID_MISMATCH=1 \
  "$run" --operation keygen --epoch 1784246400 --output "$temporary/cleanup-pid-output" \
  >/dev/null 2>"$temporary/cleanup-pid-mismatch.err"
status=$?
set -e
[ "$status" -eq 65 ] || fail 'run cleanup PID mismatch did not fail closed'
[ "$(awk -v expected="delete --force $cleanup_pid_name" '$0 == expected {count++} END {print count + 0}' "$calls")" \
  -eq "$delete_calls_before" ] || fail 'run cleanup PID mismatch issued delete'
[ -f "$temporary/signer-state/locks/signer.lock/owner.json" ] || fail 'run cleanup PID mismatch lost ownership'
grep -Fxq "$cleanup_pid_name" "$state/instances" || fail 'run cleanup PID mismatch lost listed instance'
[ ! -e "$temporary/cleanup-pid-output" ] || fail 'run cleanup PID mismatch promoted output'
env "${common_env[@]}" "$recover" >/dev/null

# A start that creates the exact owned instance and then fails is still cleaned.
set +e
env "${common_env[@]}" OSQ_SIGNER_NONCES=eeeeeeeeeeeeeeeeeeee OSQ_FAKE_START_PARTIAL=1 \
  "$run" --operation keygen --epoch 1784246400 --output "$temporary/partial-output" \
  >/dev/null 2>"$temporary/partial.err"
status=$?
set -e
[ "$status" -eq 77 ] || fail 'partial start primary status was not preserved'
[ ! -e "$temporary/partial-output" ] || fail 'partial start promoted output'
grep -F 'delete --force osqs-k-eeeeeeeeeeeeeeeeeeee' "$calls" >/dev/null || fail 'partial start instance not deleted'
[ ! -e "$temporary/signer-state/locks/signer.lock" ] || fail 'partial start retained lock after verified cleanup'

# HUP/INT/TERM map to 129/130/143 and still delete exact ownership.
for signal_case in HUP:129:11111111111111111111 INT:130:22222222222222222222 TERM:143:ffffffffffffffffffff; do
  IFS=: read -r signal_name expected_status signal_nonce <<< "$signal_case"
  set +e
  env "${common_env[@]}" OSQ_SIGNER_NONCES="$signal_nonce" OSQ_FAKE_SIGNAL_ON_GENERATE="$signal_name" \
    "$run" --operation keygen --epoch 1784246400 --output "$temporary/signal-output-$signal_name" \
    >/dev/null 2>"$temporary/signal-$signal_name.err"
  status=$?
  set -e
  [ "$status" -eq "$expected_status" ] || fail "$signal_name status mapping"
  [ ! -e "$temporary/signal-output-$signal_name" ] || fail "$signal_name promoted output"
  grep -F "delete --force osqs-k-$signal_nonce" "$calls" >/dev/null || fail "$signal_name instance not deleted"
  [ ! -e "$temporary/signer-state/locks/signer.lock" ] || fail "$signal_name retained lock after verified cleanup"
done

# A receipt write/validation failure happens before output promotion.
bad_validator=$temporary/bad-validator
cat > "$bad_validator" <<'SH'
#!/usr/bin/env bash
exit 91
SH
chmod +x "$bad_validator"
set +e
env "${common_env[@]}" OSQ_SIGNER_NONCES=33333333333333333333 OSQ_SIGNER_RECEIPT_VALIDATOR="$bad_validator" \
  "$run" --operation keygen --epoch 1784246400 --output "$temporary/receipt-fail-output" \
  >/dev/null 2>"$temporary/receipt-fail.err"
status=$?
set -e
[ "$status" -eq 65 ] || fail 'receipt failure status'
[ ! -e "$temporary/receipt-fail-output" ] || fail 'receipt failure promoted output'
[ -f "$temporary/signer-state/locks/signer.lock/owner.json" ] || fail 'receipt failure lost ownership'

# Already-absent recovery binds the freshly rendered config digest and clears only
# the exact owned pending/config/lock paths.
owned_lock=$temporary/signer-state/locks/signer.lock
owned_name=osqs-k-33333333333333333333
owned_config=$temporary/signer-state/configs/$owned_name.yaml
cp "$owned_lock/owner.json" "$temporary/owner.saved"
rm -f "$owned_config"
python3 - "$owned_lock/owner.json" <<'PY'
import json, pathlib, sys
path = pathlib.Path(sys.argv[1])
value = json.loads(path.read_text(encoding="utf-8"))
value["config_sha256"] = "f" * 64
path.write_text(json.dumps(value, sort_keys=True) + "\n", encoding="utf-8")
path.chmod(0o600)
PY
recover_calls_before=$(wc -l < "$calls" | tr -d ' ')
set +e
env "${common_env[@]}" "$recover" >/dev/null 2>"$temporary/config-digest-recovery.err"
status=$?
set -e
[ "$status" -eq 65 ] || fail 'rendered recovery config digest drift was accepted'
grep -F 'rendered signer config drift' "$temporary/config-digest-recovery.err" >/dev/null || \
  fail 'rendered recovery config drift diagnostic'
[ "$(wc -l < "$calls" | tr -d ' ')" -eq "$recover_calls_before" ] || \
  fail 'rendered config drift reached Lima'
cp "$temporary/owner.saved" "$owned_lock/owner.json"
chmod 600 "$owned_lock/owner.json"
mkdir -p "$temporary/signer-state/pending/osqs-k-12121212121212121212" "$temporary/signer-state/locks/unrelated.lock"
printf keep > "$temporary/signer-state/pending/osqs-k-12121212121212121212/sentinel"
printf keep > "$temporary/signer-state/configs/osqs-k-12121212121212121212.yaml"
printf keep > "$temporary/signer-state/locks/unrelated.lock/sentinel"
env "${common_env[@]}" "$recover" >/dev/null
[ "$(cat "$temporary/signer-state/pending/osqs-k-12121212121212121212/sentinel")" = keep ] || \
  fail 'already-absent recovery mutated unrelated pending state'
[ "$(cat "$temporary/signer-state/configs/osqs-k-12121212121212121212.yaml")" = keep ] || \
  fail 'already-absent recovery mutated unrelated config'
[ "$(cat "$temporary/signer-state/locks/unrelated.lock/sentinel")" = keep ] || \
  fail 'already-absent recovery mutated unrelated lock'

hostile_cleanup() {
  local mode=$1 nonce=$2
  shift 2
  local destination=$temporary/hostile-$mode-output
  set +e
  env "${common_env[@]}" OSQ_SIGNER_NONCES="$nonce" "$@" \
    "$run" --operation keygen --epoch 1784246400 --output "$destination" \
    >/dev/null 2>"$temporary/hostile-$mode.err"
  status=$?
  set -e
  [ "$status" -eq 65 ] || fail "$mode residue did not fail closed"
  [ ! -e "$destination" ] || fail "$mode residue promoted output"
  [ -f "$temporary/signer-state/locks/signer.lock/owner.json" ] || fail "$mode residue lost ownership"
  env "${common_env[@]}" "$recover" >/dev/null
}
hostile_cleanup list 44444444444444444444 OSQ_FAKE_LIST_RESIDUE=1
hostile_cleanup dir 55555555555555555555 OSQ_FAKE_DIR_RESIDUE=1
live_pid_file=$temporary/live.pid
hostile_cleanup pid 66666666666666666666 "OSQ_FAKE_LIVE_PID_FILE=$live_pid_file" OSQ_FAKE_PID_RESIDUE=1
if kill -0 "$(cat "$live_pid_file")" 2>/dev/null; then fail 'recovery leaked hostile hostagent process'; fi

# A cleanup failure dominates a successful primary operation, retains the owned
# lock/receipt, and forbids promotion of the streamed key material.
failed_output=$temporary/failed-output
set +e
env "${common_env[@]}" OSQ_SIGNER_NONCES=cccccccccccccccccccc OSQ_FAKE_DELETE_FAIL=1 \
  "$run" --operation keygen --epoch 1784246400 --output "$failed_output" \
  >"$temporary/delete-fail.out" 2>"$temporary/delete-fail.err"
status=$?
set -e
[ "$status" -eq 65 ] || fail 'cleanup failure did not return 65'
[ ! -e "$failed_output/osq-repo-signing-private.asc" ] || fail 'cleanup failure promoted private output'
[ -f "$temporary/signer-state/locks/signer.lock/owner.json" ] || fail 'cleanup failure lost ownership receipt'
grep -F 'OSQ_E_SIGNER_CLEANUP' "$temporary/delete-fail.err" >/dev/null || fail 'cleanup failure diagnostic'

# A listed exact name must bind to exactly matching JSON before any delete call.
delete_calls_before=$(grep -Fc 'delete --force osqs-k-cccccccccccccccccccc' "$calls")
set +e
env "${common_env[@]}" OSQ_FAKE_JSON_MISMATCH=1 "$recover" \
  >/dev/null 2>"$temporary/json-mismatch-recovery.err"
status=$?
set -e
[ "$status" -eq 65 ] || fail 'JSON ownership mismatch was accepted'
[ "$(grep -Fc 'delete --force osqs-k-cccccccccccccccccccc' "$calls")" -eq "$delete_calls_before" ] || \
  fail 'JSON ownership mismatch issued delete'
[ -f "$temporary/signer-state/locks/signer.lock/owner.json" ] || fail 'JSON mismatch lost ownership receipt'

set +e
env "${common_env[@]}" OSQ_SIGNER_NONCES=dddddddddddddddddddd \
  "$run" --operation keygen --epoch 1784246400 --output "$temporary/blocked" \
  >/dev/null 2>"$temporary/owned-lock.err"
status=$?
set -e
[ "$status" -eq 65 ] || fail 'owned stale lock did not fail closed'
grep -F 'OSQ_E_SIGNER_LOCK' "$temporary/owned-lock.err" >/dev/null || fail 'owned stale lock diagnostic'

env "${common_env[@]}" OSQ_FAKE_DELETE_FAIL=0 "$recover" >/dev/null
[ ! -e "$temporary/signer-state/locks/signer.lock" ] || fail 'owned recovery retained lock'
if grep -Fxq osqs-k-aaaaaaaaaaaaaaaaaaaa "$state/instances"; then :; else
  fail 'owned recovery deleted unrelated collision'
fi

# Static hostile sentinels guard the trust boundary even when Lima is absent.
if grep -nE 'osq-repo-signing-private|/private/|export-secret' "$repo_root/scripts/repo/build-guest.sh" >/dev/null; then
  fail 'persistent builder script still references secret material'
fi
for forbidden in GNUPGHOME private --import --local-user --clearsign --detach-sign; do
  if grep -F -- "$forbidden" "$repo_root/scripts/repo/build-guest.sh" >/dev/null; then
    fail "unsigned builder contains forbidden signer token $forbidden"
  fi
done
grep -F 'private_builder_transfer_count' "$repo_root/scripts/signer/run.sh" >/dev/null || \
  fail 'lifecycle receipt does not bind zero private-builder transfers'
if grep -E 'shell osqs-[kr]-[0-9a-f]{20} -- tee /run/' "$calls" >/dev/null; then
  fail 'unprivileged signer staging command was emitted'
fi
for staging in package-lock-guest.sh signer.top-level signer.list builder.list keygen-guest.sh sign-guest.sh; do
  [ "$(grep -Fc "sudo tee /run/$staging" "$repo_root/scripts/signer/run.sh")" -eq 1 ] || \
    fail "signer staging is not exactly sudo tee: $staging"
done

printf 'OSQ: signer collision isolation, tmpfs/swap/core, cleanup dominance, owned recovery, and secret boundary PASS\n'
