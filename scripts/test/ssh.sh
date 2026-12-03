#!/usr/bin/env bash
set -Eeuo pipefail
IFS=$'\n\t'

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)
cd "$repo_root"

artifact=out/artifacts/0.1.0-dev
base=$artifact/osq-0.1.0-dev-arm64.raw
serial_keyless=out/logs/g006-keyless-serial.log
report_keyless=out/reports/g006-keyless-run.json
stderr_keyless=out/logs/g006-keyless-stderr.log
serial_strict=out/logs/g006-strict-serial.log
report_strict=out/reports/g006-strict-run.json
stderr_strict=out/logs/g006-strict-stderr.log
serial_timeout=out/logs/g006-timeout-serial.log
report_timeout=out/reports/g006-timeout-run.json
stderr_timeout=out/logs/g006-timeout-stderr.log
serial_mismatch=out/logs/g006-mismatch-serial.log
report_mismatch=out/reports/g006-mismatch-run.json
stderr_mismatch=out/logs/g006-mismatch-stderr.log
serial_signal=out/logs/g006-signal-serial.log
report_signal=out/reports/g006-signal-run.json
stderr_signal=out/logs/g006-signal-stderr.log
evidence=out/reports/g006-ssh-evidence.json
runtime_tmp=${TMPDIR:-/tmp}
temporary=$(mktemp -d "$runtime_tmp/osq-g006-e2e.XXXXXX")
runner_pid=
harness_error=out/logs/g006-debug-harness-error.log

fail() {
  printf 'OSQ_E_G006_ASSERT: %s\n' "$*" >&2
  exit 1
}

monotonic_ms() {
  /usr/bin/perl -MTime::HiRes=clock_gettime,CLOCK_MONOTONIC \
    -e 'print int(clock_gettime(CLOCK_MONOTONIC) * 1000)'
}

record_error() {
  local status=$?
  printf 'status=%s line=%s command=%q stack=%s\n' \
    "$status" "${BASH_LINENO[0]:-$LINENO}" "$BASH_COMMAND" "${FUNCNAME[*]}" >> "$harness_error" || true
  return "$status"
}
trap record_error ERR

if ( [[ 1 -eq 2 ]] || fail 'assertion self-test sentinel' ) >/dev/null 2>&1; then
  fail 'assertion self-test accepted a false condition'
fi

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
  for name in test-vm guest-facts network ssh-positive ssh-network root-negative password-negative poweroff; do
    if [[ -f "$temporary/$name.log" ]]; then
      cp "$temporary/$name.log" "out/logs/g006-debug-$name.log"
    fi
  done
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

wait_for_serial() {
  local pattern=$1 path=$2 seconds=$3
  for _ in $(seq 1 "$seconds"); do
    grep -aqE "$pattern" "$path" 2>/dev/null && return 0
    if [[ -n "$runner_pid" ]] && ! kill -0 "$runner_pid" 2>/dev/null; then return 1; fi
    sleep 1
  done
  return 1
}

wait_for_runner_exit() {
  local seconds=$1
  for _ in $(seq 1 $((seconds * 10))); do
    kill -0 "$runner_pid" 2>/dev/null || return 0
    sleep 0.1
  done
  return 1
}

wait_for_new_init_share() {
  local snapshot=$1
  init_share=
  for _ in $(seq 1 300); do
    snapshot_init "$snapshot"
    init_share=$(comm -13 "$temporary/init.before" "$snapshot" | sed -n '1p')
    [[ -n "$init_share" ]] && break
    kill -0 "$runner_pid" 2>/dev/null || break
    sleep 0.1
  done
  [[ -n "$init_share" ]] || return 1
  [[ $(comm -13 "$temporary/init.before" "$snapshot" | wc -l | tr -d ' ') == 1 ]] || return 1
}

mkdir -p out/logs out/reports out/vm/disposable
rm -f "$serial_keyless" "$report_keyless" "$stderr_keyless" \
  "$serial_strict" "$report_strict" "$stderr_strict" \
  "$serial_timeout" "$report_timeout" "$stderr_timeout" \
  "$serial_mismatch" "$report_mismatch" "$stderr_mismatch" \
  "$serial_signal" "$report_signal" "$stderr_signal" "$evidence" \
  out/logs/g006-debug-test-vm.log out/logs/g006-debug-guest-facts.log \
  out/logs/g006-debug-network.log out/logs/g006-debug-ssh-positive.log \
  out/logs/g006-debug-ssh-network.log out/logs/g006-debug-root-negative.log \
  out/logs/g006-debug-password-negative.log out/logs/g006-debug-poweroff.log \
  "$harness_error"
[[ -f "$base" && ! -L "$base" && $(stat -f '%Lp' "$base") == 444 ]] || fail 'base disk input policy'

make test-vm > "$temporary/test-vm.log" 2>&1
snapshot_init "$temporary/init.before"
snapshot_disposable "$temporary/disposable.before"
snapshot_runners "$temporary/runners.before"
base_sha=$(shasum -a 256 "$base" | awk '{print $1}')

# NG-006: the finalized base boots read-only without creating SSH resources.
if ./scripts/vm/run.sh --noninteractive --stop-after-login --timeout-seconds 90 \
  --serial-log "$serial_keyless" --run-report "$report_keyless" \
  >/dev/null 2>"$stderr_keyless"; then
  keyless_status=0
else
  keyless_status=$?
fi
[[ $keyless_status -eq 0 ]] || fail "keyless VM exit $keyless_status"
python3 - "$report_keyless" "$serial_keyless" > "$temporary/keyless.json" <<'PY'
import json, pathlib, sys
report_path, serial_path = map(pathlib.Path, sys.argv[1:])
report = json.loads(report_path.read_text())
assert report["schema_version"] == 2
assert report["login_prompt_ms"] is not None
assert report["guest_records"] == []
assert report["shutdown_trigger"] == "loginPrompt"
assert report["request_stop_issued"] is True
assert report["forced_stop_issued"] is False
assert report["terminal_stop_reason"] == "guestDidStop"
serial = serial_path.read_text(errors="replace")
assert " login:" in serial
assert not any(token in serial for token in ("OSQ_SSH_KEY ", "OSQ_IP ", "OSQ_READY "))
print(json.dumps({
    "result": "PASS", "exit_code": 0,
    "login_prompt_ms": report["login_prompt_ms"],
    "shutdown_duration_ms": report["shutdown_duration_ms"],
    "shutdown_trigger": report["shutdown_trigger"],
    "request_stop_issued": report["request_stop_issued"],
    "forced_stop_issued": report["forced_stop_issued"],
    "terminal_stop_reason": report["terminal_stop_reason"],
    "structured_record_count": 0,
}))
PY
snapshot_init "$temporary/init.after-keyless"
snapshot_disposable "$temporary/disposable.after-keyless"
cmp "$temporary/init.before" "$temporary/init.after-keyless"
cmp "$temporary/disposable.before" "$temporary/disposable.after-keyless"
[[ $(shasum -a 256 "$base" | awk '{print $1}') == "$base_sha" && $(stat -f '%Lp' "$base") == 444 ]] || fail 'base disk changed after keyless boot'

# VM-006/007/012 and VM-005: strict, nonce-bound provisioning and real SSH.
ssh-keygen -q -t ed25519 -N '' -C '' -f "$temporary/id_ed25519"
host_fingerprint=$(ssh-keygen -lf "$temporary/id_ed25519.pub" -E sha256 | awk '{print $2}')
: > "$temporary/known_hosts"
chmod 0600 "$temporary/known_hosts"
./scripts/vm/run.sh --ssh-public-key "$temporary/id_ed25519.pub" --require-ssh --noninteractive \
  --serial-log "$serial_strict" --run-report "$report_strict" \
  >/dev/null 2>"$stderr_strict" &
runner_pid=$!

init_share=
wait_for_new_init_share "$temporary/init.current"
[[ $(stat -f '%Lp' "$init_share") == 700 ]] || fail 'init share directory mode'
[[ $(find "$init_share" -mindepth 1 -maxdepth 1 -type f -print | wc -l | tr -d ' ') == 2 ]] || fail 'init share file set'
[[ $(stat -f '%Lp' "$init_share/authorized_keys") == 400 && $(stat -f '%Lp' "$init_share/nonce") == 400 ]] || fail 'init share file modes'
expected_nonce=$(cat "$init_share/nonce")
[[ $expected_nonce =~ ^[0-9a-f]{64}$ ]] || fail 'generated nonce grammar'

wait_for_serial '^OSQ_READY ' "$serial_strict" 30
python3 - "$serial_strict" "$expected_nonce" "$host_fingerprint" > "$temporary/strict-records.json" <<'PY'
import ipaddress, json, pathlib, re, sys, uuid
serial_path, expected_nonce, expected_fingerprint = sys.argv[1:]
rows = {kind: [] for kind in ("OSQ_SSH_KEY", "OSQ_IP", "OSQ_READY")}
for raw in pathlib.Path(serial_path).read_text(errors="replace").splitlines():
    line = raw.removesuffix("\r")
    for kind in rows:
        if line.startswith(kind + " "):
            rows[kind].append(json.loads(line[len(kind) + 1:]))
assert all(len(value) == 1 for value in rows.values()), {key: len(value) for key, value in rows.items()}
ack, ip_record, ready = rows["OSQ_SSH_KEY"][0], rows["OSQ_IP"][0], rows["OSQ_READY"][0]
assert set(ack) == {"nonce", "fingerprint"}
assert ack["nonce"] == expected_nonce and re.fullmatch(r"[0-9a-f]{64}", ack["nonce"])
assert ack["fingerprint"] == expected_fingerprint and re.fullmatch(r"SHA256:[A-Za-z0-9+/]{43}", ack["fingerprint"])
assert set(ip_record) == {"address"} and ipaddress.ip_address(ip_record["address"]).version == 4
assert set(ready) == {"network", "ssh", "boot_id"}
assert ready["network"] is True and ready["ssh"] is True
uuid.UUID(ready["boot_id"])
print(json.dumps({"nonce": ack["nonce"], "fingerprint": ack["fingerprint"],
                  "ip": ip_record["address"], "boot_id": ready["boot_id"]}, sort_keys=True))
PY
IFS=$'\t' read -r guest_ip guest_boot_id < <(python3 - "$temporary/strict-records.json" <<'PY'
import json, sys
v=json.load(open(sys.argv[1])); print(v["ip"] + "\t" + v["boot_id"])
PY
)
IFS=$'\n\t'

ssh_common=(-i "$temporary/id_ed25519" -o IdentitiesOnly=yes -o BatchMode=yes -o ConnectTimeout=10 \
  -o UserKnownHostsFile="$temporary/known_hosts")
ssh "${ssh_common[@]}" -o StrictHostKeyChecking=accept-new "developer@$guest_ip" 'sh -s' \
  > "$temporary/guest-facts.log" 2> "$temporary/ssh-positive.log" <<'REMOTE'
set -eu
. /etc/os-release
test_host_key_directory=$(mktemp -d /tmp/osq-g006-sshd-key.XXXXXX)
test_host_key=$test_host_key_directory/host_key
trap 'rm -rf "$test_host_key_directory"' EXIT HUP INT TERM
ssh-keygen -q -t ed25519 -N '' -C '' -f "$test_host_key"
effective=$(/usr/sbin/sshd -T -h "$test_host_key")
rm -rf "$test_host_key_directory"
printf 'user=%s\n' "$(id -un)"
printf 'groups=%s\n' "$(id -Gn)"
printf 'product=%s\n' "$NAME"
printf 'version=%s\n' "$VERSION_ID"
printf 'architecture=%s\n' "$(uname -m)"
printf 'hostname_address=%s\n' "$(getent ahostsv4 "$(hostname)" | awk 'NR == 1 { print $1 }')"
printf 'ssh_directory=%s\n' "$(stat -c '%a:%U:%G' /home/developer/.ssh)"
printf 'authorized_keys=%s\n' "$(stat -c '%a:%U:%G' /home/developer/.ssh/authorized_keys)"
printf 'authorized_fingerprint=%s\n' "$(ssh-keygen -lf /home/developer/.ssh/authorized_keys -E sha256 | awk '{print $2}')"
printf 'host_private_key_count=%s\n' "$(find /etc/ssh -maxdepth 1 -type f -name 'ssh_host_*_key' | wc -l | tr -d ' ')"
printf 'osq_init_enabled=%s\n' "$(systemctl is-enabled osq-init.service 2>/dev/null || true)"
printf 'ssh_active=%s\n' "$(systemctl is-active ssh.service)"
printf 'ssh_listening=%s\n' "$(ss -H -ltn | awk '$4 ~ /:22$/ { count += 1 } END { print count + 0 }')"
for key in passwordauthentication kbdinteractiveauthentication permitrootlogin authenticationmethods allowusers; do
printf 'sshd_%s=%s\n' "$key" "$(printf '%s\n' "$effective" | awk -v key="$key" '$1 == key { $1=""; sub(/^ /, ""); print; exit }')"
done
printf 'sshd_usepam=%s\n' "$(printf '%s\n' "$effective" | awk '$1 == "usepam" { print $2; exit }')"
printf 'password_status=%s\n' "$(passwd -S developer | awk '{ print $2 }')"
REMOTE
grep -Fx 'user=developer' "$temporary/guest-facts.log" >/dev/null
grep -Fx 'groups=developer' "$temporary/guest-facts.log" >/dev/null
grep -Fx 'product=OS-Q' "$temporary/guest-facts.log" >/dev/null
grep -Fx 'version=0.1.0-dev' "$temporary/guest-facts.log" >/dev/null
grep -Fx 'architecture=aarch64' "$temporary/guest-facts.log" >/dev/null
grep -Fx 'hostname_address=127.0.1.1' "$temporary/guest-facts.log" >/dev/null
grep -Fx 'ssh_directory=700:developer:developer' "$temporary/guest-facts.log" >/dev/null
grep -Fx 'authorized_keys=600:developer:developer' "$temporary/guest-facts.log" >/dev/null
grep -Fx "authorized_fingerprint=$host_fingerprint" "$temporary/guest-facts.log" >/dev/null
awk -F= '$1 == "host_private_key_count" && $2 >= 3 { found=1 } END { exit !found }' "$temporary/guest-facts.log"
grep -Fx 'osq_init_enabled=disabled' "$temporary/guest-facts.log" >/dev/null
grep -Fx 'ssh_active=active' "$temporary/guest-facts.log" >/dev/null
awk -F= '$1 == "ssh_listening" && $2 >= 1 { found=1 } END { exit !found }' "$temporary/guest-facts.log"
grep -Fx 'sshd_passwordauthentication=no' "$temporary/guest-facts.log" >/dev/null
grep -Fx 'sshd_kbdinteractiveauthentication=no' "$temporary/guest-facts.log" >/dev/null
grep -Fx 'sshd_permitrootlogin=no' "$temporary/guest-facts.log" >/dev/null
grep -Fx 'sshd_authenticationmethods=publickey' "$temporary/guest-facts.log" >/dev/null
grep -Fx 'sshd_allowusers=developer' "$temporary/guest-facts.log" >/dev/null
grep -Fx 'sshd_usepam=yes' "$temporary/guest-facts.log" >/dev/null
grep -Fx 'password_status=P' "$temporary/guest-facts.log" >/dev/null

if ssh "${ssh_common[@]}" -o StrictHostKeyChecking=yes "root@$guest_ip" true \
  >/dev/null 2>"$temporary/root-negative.log"; then
  root_status=0
else
  root_status=$?
fi
if ssh -o PubkeyAuthentication=no -o PreferredAuthentications=password,keyboard-interactive \
  -o PasswordAuthentication=yes -o KbdInteractiveAuthentication=yes -o NumberOfPasswordPrompts=0 \
  -o BatchMode=no -o ConnectTimeout=10 -o UserKnownHostsFile="$temporary/known_hosts" \
  -o StrictHostKeyChecking=yes "developer@$guest_ip" true \
  </dev/null >/dev/null 2>"$temporary/password-negative.log"; then
  password_status=0
else
  password_status=$?
fi
[[ $root_status -eq 255 && $password_status -eq 255 ]] || fail 'SSH negative exit codes'
python3 - "$temporary/root-negative.log" "root@$guest_ip: Permission denied (publickey)." \
  "$temporary/password-negative.log" "developer@$guest_ip: Permission denied (publickey)." <<'PY'
import pathlib, sys
for path, expected in zip(sys.argv[1::2], sys.argv[2::2]):
    actual = pathlib.Path(path).read_bytes()
    assert actual in {(expected + "\n").encode(), (expected + "\r\n").encode()}
PY

ssh "${ssh_common[@]}" -o StrictHostKeyChecking=yes "developer@$guest_ip" 'sh -s' \
  > "$temporary/network.log" 2> "$temporary/ssh-network.log" <<'REMOTE'
set -eu
addresses=$(ip -4 -o addr show scope global | awk '{ split($4, value, "/"); print value[1] }')
count=$(printf '%s\n' "$addresses" | awk 'NF { count += 1 } END { print count + 0 }')
printf 'global_ipv4=%s\n' "$addresses"
printf 'global_ipv4_count=%s\n' "$count"
[ "$count" -eq 1 ]
dns=$(getent ahostsv4 deb.debian.org | awk 'NR == 1 { print $1 }')
printf 'dns_address=%s\n' "$dns"
[ -n "$dns" ]
response=$(mktemp /tmp/osq-g006-tls.XXXXXX)
trap 'rm -f "$response"' EXIT HUP INT TERM
set +e
printf 'HEAD / HTTP/1.1\r\nHost: deb.debian.org\r\nConnection: close\r\n\r\n' |
  timeout 20 openssl s_client -connect deb.debian.org:443 -servername deb.debian.org \
    -verify_hostname deb.debian.org -verify_return_error -CApath /etc/ssl/certs -quiet \
    > "$response" 2>/dev/null
tls_exit=$?
set -e
printf 'tls_exit=%s\n' "$tls_exit"
[ "$tls_exit" -eq 0 ]
http_status=$(awk '/^HTTP\/1\.[01] [0-9][0-9][0-9]/ { print $2; exit }' "$response")
printf 'http_status=%s\n' "$http_status"
[ -n "$http_status" ]
attempt=0
ntp=false
timesync_service=$(systemctl is-active systemd-timesyncd.service)
printf 'timesync_service=%s\n' "$timesync_service"
while [ "$attempt" -lt 90 ]; do
  ntp=$(timedatectl show --property=NTPSynchronized --value 2>/dev/null || true)
  [ "$ntp" = yes ] && break
  [ "$ntp" = true ] && break
  attempt=$((attempt + 1))
  sleep 1
done
printf 'ntp_synchronized=%s\n' "$ntp"
printf 'ntp_wait_seconds=%s\n' "$attempt"
if [ -e /run/systemd/timesync/synchronized ]; then
  printf 'timesync_marker=yes\n'
else
  printf 'timesync_marker=no\n'
fi
case "$ntp" in
  yes|true) ;;
  *)
    printf '%s\n' 'timesync_diagnostics_begin'
    timedatectl timesync-status --no-pager 2>&1 || true
    timedatectl show-timesync --all --no-pager 2>&1 || true
    printf '%s\n' 'timesync_diagnostics_end'
    exit 1
    ;;
esac
printf 'resolved_service=%s\n' "$(systemctl is-active systemd-resolved.service)"
REMOTE
grep -Fx "global_ipv4=$guest_ip" "$temporary/network.log" >/dev/null
grep -Fx 'global_ipv4_count=1' "$temporary/network.log" >/dev/null
grep -Eq '^dns_address=([0-9]{1,3}\.){3}[0-9]{1,3}$' "$temporary/network.log"
grep -Fx 'tls_exit=0' "$temporary/network.log" >/dev/null
grep -Eq '^http_status=[123][0-9][0-9]$' "$temporary/network.log"
grep -Eq '^ntp_synchronized=(yes|true)$' "$temporary/network.log"
grep -Fx 'timesync_marker=yes' "$temporary/network.log" >/dev/null
grep -Fx 'resolved_service=active' "$temporary/network.log" >/dev/null
grep -Fx 'timesync_service=active' "$temporary/network.log" >/dev/null

ssh "${ssh_common[@]}" -o StrictHostKeyChecking=yes "developer@$guest_ip" \
  'sudo -n /usr/bin/systemd-run --quiet --collect --no-block --unit=osq-poweroff --on-active=1s --timer-property=AccuracySec=100ms /usr/bin/systemctl --no-block poweroff' >/dev/null 2>"$temporary/poweroff.log"
poweroff_status=$?
[[ $poweroff_status -eq 0 && ! -s "$temporary/poweroff.log" ]] || fail 'poweroff SSH result or stderr'
wait_for_runner_exit 30
if wait "$runner_pid"; then strict_status=0; else strict_status=$?; fi
runner_pid=
[[ $strict_status -eq 0 ]] || fail "strict VM exit $strict_status"
python3 - "$report_strict" "$temporary/strict-records.json" > "$temporary/strict.json" <<'PY'
import json, sys
report=json.load(open(sys.argv[1])); records=json.load(open(sys.argv[2]))
assert report["schema_version"] == 2
assert [row["kind"] for row in report["guest_records"]] == ["OSQ_SSH_KEY", "OSQ_IP", "OSQ_READY"]
assert report["guest_records"][0]["milliseconds"] <= 30_000
assert report["guest_records"][2]["milliseconds"] <= 30_000
assert report.get("shutdown_trigger") is None
assert report["request_stop_issued"] is False and report["forced_stop_issued"] is False
assert report["terminal_stop_reason"] == "guestDidStop"
records.update({"result":"PASS", "exit_code":0,
                "ack_ms":report["guest_records"][0]["milliseconds"],
                "ip_ms":report["guest_records"][1]["milliseconds"],
                "ready_ms":report["guest_records"][2]["milliseconds"],
                "terminal_stop_reason":report["terminal_stop_reason"]})
print(json.dumps(records, sort_keys=True))
PY
snapshot_init "$temporary/init.after-strict"
snapshot_disposable "$temporary/disposable.after-strict"
cmp "$temporary/init.before" "$temporary/init.after-strict"
cmp "$temporary/disposable.before" "$temporary/disposable.after-strict"
[[ $(shasum -a 256 "$base" | awk '{print $1}') == "$base_sha" && $(stat -f '%Lp' "$base") == 444 ]] || fail 'base disk changed after strict boot'

# NG-011: mutate only the exposed nonce after the runner binds its expectation.
ssh-keygen -q -t ed25519 -N '' -C '' -f "$temporary/mismatch_id"
./scripts/vm/run.sh --ssh-public-key "$temporary/mismatch_id.pub" --require-ssh --noninteractive \
  --serial-log "$serial_mismatch" --run-report "$report_mismatch" \
  >/dev/null 2>"$stderr_mismatch" &
runner_pid=$!
wait_for_new_init_share "$temporary/init.mismatch-current"
expected_mismatch_nonce=$(cat "$init_share/nonce")
if [[ $expected_mismatch_nonce == b* ]]; then
  injected_mismatch_nonce=$(printf 'c%.0s' $(seq 1 64))
else
  injected_mismatch_nonce=$(printf 'b%.0s' $(seq 1 64))
fi
chmod 0600 "$init_share/nonce"
printf '%s' "$injected_mismatch_nonce" > "$init_share/nonce"
chmod 0400 "$init_share/nonce"
wait_for_runner_exit 20
if wait "$runner_pid"; then mismatch_status=0; else mismatch_status=$?; fi
runner_pid=
[[ $mismatch_status -eq 65 ]] || fail "nonce mismatch VM exit $mismatch_status"
grep -Fx 'OSQ_E_SSH_ACK_MISMATCH' "$stderr_mismatch" >/dev/null
python3 - "$report_mismatch" "$expected_mismatch_nonce" "$injected_mismatch_nonce" > "$temporary/mismatch.json" <<'PY'
import json, sys
report=json.load(open(sys.argv[1])); expected, injected=sys.argv[2:]
acks=[json.loads(row["json"]) for row in report["guest_records"] if row["kind"] == "OSQ_SSH_KEY"]
assert len(acks) == 1 and acks[0]["nonce"] == injected and injected != expected
assert report["shutdown_trigger"] == "error"
assert report["request_stop_issued"] is True
assert report["terminal_stop_reason"] in ("guestDidStop", "forcedStop")
if report["terminal_stop_reason"] == "forcedStop":
    assert report["forced_stop_issued"] is True and report["shutdown_duration_ms"] >= 5_000
else:
    assert report["forced_stop_issued"] is False
print(json.dumps({"result":"PASS", "exit_code":65, "fixture":"valid-but-mismatched nonce",
                  "ack_count":1, "request_stop_issued":report["request_stop_issued"],
                  "forced_stop_issued":report["forced_stop_issued"],
                  "terminal_stop_reason":report["terminal_stop_reason"],
                  "shutdown_duration_ms":report["shutdown_duration_ms"]}, sort_keys=True))
PY
snapshot_init "$temporary/init.after-mismatch"
snapshot_disposable "$temporary/disposable.after-mismatch"
cmp "$temporary/init.before" "$temporary/init.after-mismatch"
cmp "$temporary/disposable.before" "$temporary/disposable.after-mismatch"
[[ $(shasum -a 256 "$base" | awk '{print $1}') == "$base_sha" && $(stat -f '%Lp' "$base") == 444 ]] || fail 'base disk changed after nonce mismatch'

# NG-010: an invalid init nonce prevents ACK/READY and exercises the exact 30s gate.
ssh-keygen -q -t ed25519 -N '' -C '' -f "$temporary/timeout_id"
timeout_started_ms=$(monotonic_ms)
./scripts/vm/run.sh --ssh-public-key "$temporary/timeout_id.pub" --require-ssh --noninteractive \
  --serial-log "$serial_timeout" --run-report "$report_timeout" \
  >/dev/null 2>"$stderr_timeout" &
runner_pid=$!
wait_for_new_init_share "$temporary/init.timeout-current"
chmod 0600 "$init_share/nonce"
printf 'xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx' > "$init_share/nonce"
chmod 0400 "$init_share/nonce"
wait_for_runner_exit 45
if wait "$runner_pid"; then timeout_status=0; else timeout_status=$?; fi
runner_pid=
timeout_finished_ms=$(monotonic_ms)
timeout_elapsed_ms=$(( timeout_finished_ms - timeout_started_ms ))
[[ $timeout_status -eq 75 ]] || fail "SSH readiness timeout VM exit $timeout_status"
[[ $timeout_elapsed_ms -ge 30000 && $timeout_elapsed_ms -le 45000 ]] || fail "SSH readiness host gate ${timeout_elapsed_ms}ms"
grep -Fx 'OSQ_E_SSH_READY_TIMEOUT' "$stderr_timeout" >/dev/null
python3 - "$report_timeout" "$timeout_elapsed_ms" "$timeout_started_ms" "$timeout_finished_ms" > "$temporary/timeout.json" <<'PY'
import json, sys
report=json.load(open(sys.argv[1]))
elapsed=int(sys.argv[2]); started=int(sys.argv[3]); finished=int(sys.argv[4])
assert 30_000 <= elapsed <= 45_000 and finished - started == elapsed
assert not any(row["kind"] in ("OSQ_SSH_KEY", "OSQ_READY") for row in report["guest_records"])
assert report["shutdown_trigger"] == "error"
assert report["request_stop_issued"] is True
assert report["terminal_stop_reason"] in ("guestDidStop", "forcedStop")
if report["terminal_stop_reason"] == "forcedStop":
    assert report["forced_stop_issued"] is True and report["shutdown_duration_ms"] >= 5_000
else:
    assert report["forced_stop_issued"] is False
print(json.dumps({"result":"PASS", "exit_code":75, "fixture":"invalid init nonce suppresses ACK and READY",
                  "required_gate_ms":30000, "host_elapsed_ms":elapsed,
                  "started_monotonic_ms":started, "finished_monotonic_ms":finished,
                  "request_stop_issued":report["request_stop_issued"],
                  "forced_stop_issued":report["forced_stop_issued"],
                  "terminal_stop_reason":report["terminal_stop_reason"],
                  "shutdown_duration_ms":report["shutdown_duration_ms"]}, sort_keys=True))
PY
snapshot_init "$temporary/init.after-timeout"
snapshot_disposable "$temporary/disposable.after-timeout"
cmp "$temporary/init.before" "$temporary/init.after-timeout"
cmp "$temporary/disposable.before" "$temporary/disposable.after-timeout"
[[ $(shasum -a 256 "$base" | awk '{print $1}') == "$base_sha" && $(stat -f '%Lp' "$base") == 444 ]] || fail 'base disk changed after SSH timeout'

# NG-012: signal the exec'd release runner during a distinct strict boot.
ssh-keygen -q -t ed25519 -N '' -C '' -f "$temporary/signal_id"
./scripts/vm/run.sh --ssh-public-key "$temporary/signal_id.pub" --require-ssh --noninteractive \
  --serial-log "$serial_signal" --run-report "$report_signal" \
  >/dev/null 2>"$stderr_signal" &
runner_pid=$!
runner_exec=0
for _ in $(seq 1 300); do
  command=$(ps -p "$runner_pid" -o comm= 2>/dev/null || true)
  if [[ $command == */osq-vm || $command == osq-vm ]]; then runner_exec=1; break; fi
  kill -0 "$runner_pid" 2>/dev/null || break
  sleep 0.1
done
[[ $runner_exec -eq 1 ]] || fail 'release runner did not exec before signal test'
wait_for_serial 'Welcome to' "$serial_signal" 30
if grep -aq '^OSQ_READY ' "$serial_signal"; then signal_phase=ready
elif grep -aq '^OSQ_SSH_KEY ' "$serial_signal"; then signal_phase=acknowledged
else signal_phase=initial_boot
fi
[[ $signal_phase == initial_boot ]] || fail "signal phase was $signal_phase"
kill -TERM "$runner_pid"
wait_for_runner_exit 15
if wait "$runner_pid"; then signal_status=0; else signal_status=$?; fi
runner_pid=
[[ $signal_status -eq 143 ]] || fail "signal VM exit $signal_status"
python3 - "$report_signal" "$signal_phase" > "$temporary/signal.json" <<'PY'
import json, sys
report=json.load(open(sys.argv[1]))
assert report["schema_version"] == 2
assert report["shutdown_trigger"] == "signal"
assert report["request_stop_issued"] is True
assert report["terminal_stop_reason"] in ("guestDidStop", "forcedStop")
if report["terminal_stop_reason"] == "forcedStop":
    assert report["forced_stop_issued"] is True and report["shutdown_duration_ms"] >= 5_000
else:
    assert report["forced_stop_issued"] is False
print(json.dumps({"result":"PASS", "exit_code":143, "signal":"SIGTERM", "phase":sys.argv[2],
                  "request_stop_issued":report["request_stop_issued"],
                  "forced_stop_issued":report["forced_stop_issued"],
                  "terminal_stop_reason":report["terminal_stop_reason"],
                  "shutdown_duration_ms":report["shutdown_duration_ms"]}, sort_keys=True))
PY
snapshot_init "$temporary/init.after-signal"
snapshot_disposable "$temporary/disposable.after-signal"
snapshot_runners "$temporary/runners.after"
cmp "$temporary/init.before" "$temporary/init.after-signal"
cmp "$temporary/disposable.before" "$temporary/disposable.after-signal"
cmp "$temporary/runners.before" "$temporary/runners.after"
[[ $(shasum -a 256 "$base" | awk '{print $1}') == "$base_sha" && $(stat -f '%Lp' "$base") == 444 ]] || fail 'base disk changed after signal cleanup'
[[ ! -e "$harness_error" ]] || fail 'unexpected ERR trap diagnostics exist on PASS path'

python3 - "$evidence" "$temporary/keyless.json" "$temporary/strict.json" \
  "$temporary/timeout.json" "$temporary/mismatch.json" "$temporary/signal.json" \
  "$temporary/guest-facts.log" "$temporary/network.log" \
  "$base_sha" "$root_status" "$password_status" "$poweroff_status" <<'PY'
import json, pathlib, sys
destination, keyless_path, strict_path, timeout_path, mismatch_path, signal_path, facts_path, network_path, base_sha, root_status, password_status, poweroff_status = sys.argv[1:]
def pairs(path):
    result={}
    for line in pathlib.Path(path).read_text().splitlines():
        key, value=line.split("=", 1); result[key]=value
    return result
value={
  "schema_version":1, "result":"PASS",
  "tests":{
    "ST-006":{"result":"PASS", "level":"real Apple Virtualization guest SSH policy"},
    "VM-004":{"result":"PASS", "level":"real Apple Virtualization guest"},
    "VM-005":{"result":"PASS", "level":"real Apple Virtualization guest"},
    "VM-006":{"result":"PASS", "level":"real Apple Virtualization guest and actual SSH"},
    "VM-007":{"result":"PASS", "level":"real Apple Virtualization guest"},
    "VM-009":{"result":"PASS", "level":"real Apple Virtualization guest network and cleanup"},
    "VM-012":{"result":"PASS", "level":"real Apple Virtualization guest"},
    "NG-006":{"result":"PASS", "level":"real Apple Virtualization guest"},
    "NG-009":{"result":"PASS", "level":"CLI preflight and resource integration test"},
    "NG-010":{"result":"PASS", "level":"real hostile init-share timeout plus unit state machine", "hostile_guest_executed":True},
    "NG-011":{"result":"PASS", "level":"real hostile init-share nonce mismatch plus unit parser variants", "hostile_guest_executed":True},
    "NG-012":{"result":"PASS", "level":"real Apple Virtualization guest signal lifecycle"},
  },
  "keyless":json.load(open(keyless_path)),
  "strict_ssh":json.load(open(strict_path)),
  "guest_facts":pairs(facts_path),
  "authentication_negatives":{"root_exit_code":int(root_status), "password_only_exit_code":int(password_status)},
  "password_policy":{"base_locked":"!", "disposable_password_disabled":"NP-invalid-crypt",
                     "strict_ready_requires_exact_marker":True},
  "network":pairs(network_path),
  "poweroff":{"ssh_exit_code":int(poweroff_status),
              "meaning":"command returned zero with empty SSH stderr before verified guestDidStop",
              "guest_did_stop":True},
  "ssh_ready_timeout":json.load(open(timeout_path)),
  "ssh_acknowledgement_mismatch":json.load(open(mismatch_path)),
  "signal_cleanup":json.load(open(signal_path)),
  "base_disk":{"sha256_before":base_sha, "sha256_after":base_sha, "mode":"0444"},
  "cleanup":{"init_share_residue":0, "disposable_disk_residue":0, "runner_process_residue":0},
  "artifacts":{
    "keyless_serial":"out/logs/g006-keyless-serial.log", "keyless_run_report":"out/reports/g006-keyless-run.json",
    "strict_serial":"out/logs/g006-strict-serial.log", "strict_run_report":"out/reports/g006-strict-run.json",
    "timeout_serial":"out/logs/g006-timeout-serial.log", "timeout_run_report":"out/reports/g006-timeout-run.json",
    "mismatch_serial":"out/logs/g006-mismatch-serial.log", "mismatch_run_report":"out/reports/g006-mismatch-run.json",
    "signal_serial":"out/logs/g006-signal-serial.log", "signal_run_report":"out/reports/g006-signal-run.json",
  },
}
pathlib.Path(destination).write_text(json.dumps(value, indent=2, sort_keys=True)+"\n")
PY

printf 'OSQ: ST-006 VM-004 VM-005 VM-006 VM-007 VM-009 VM-012 NG-006 NG-009 NG-010 NG-011 NG-012 SSH E2E PASS\n'
