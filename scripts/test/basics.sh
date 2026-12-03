#!/usr/bin/env bash
# Real-VM checks for the basic OS features: persistent /home on a named state
# disk, a clean headless boot log, and the auto-login XFCE desktop session.
set -euo pipefail
IFS=$'\n\t'

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)
cd "$repo_root"
fail() { printf 'OSQ_E_BASICS: %s\n' "$*" >&2; exit 1; }
if ( [[ 1 -eq 2 ]] || fail 'assertion self-test sentinel' ) >/dev/null 2>&1; then
  fail 'assertion self-test accepted a false condition'
fi

work=$(mktemp -d "${TMPDIR:-/tmp}/osq-basics.XXXXXX")
state=basics-$(uuidgen | tr 'A-Z' 'a-z')
runner_pid=
cleanup() {
  [[ -n "$runner_pid" ]] && kill "$runner_pid" 2>/dev/null && wait "$runner_pid" 2>/dev/null || true
  rm -f "out/vm/state/$state.raw" "out/vm/state/$state.lock"
  rm -rf "$work"
}
trap cleanup EXIT
mkdir -p out/logs

# boot <label> <runner args...>: start the VM with a fresh SSH key and wait for OSQ_READY.
boot() {
  local label=$1 deadline
  shift
  rm -f "$work/id"*
  ssh-keygen -q -t ed25519 -N '' -C '' -f "$work/id"
  : > "$work/known_hosts"
  serial=out/logs/basics-$label-serial.log
  rm -f "$serial"
  ./scripts/vm/run.sh --ssh-public-key "$work/id.pub" --require-ssh --noninteractive \
    --timeout-seconds 300 --serial-log "$serial" "$@" >/dev/null 2>"$work/$label.stderr" &
  runner_pid=$!
  deadline=$((SECONDS + 180))
  until grep -a -q '^OSQ_READY ' "$serial" 2>/dev/null; do
    kill -0 "$runner_pid" 2>/dev/null || fail "$label runner exited before readiness: $(cat "$work/$label.stderr")"
    (( SECONDS < deadline )) || fail "$label readiness timeout"
    sleep 1
  done
  guest_ip=$(grep -a '^OSQ_IP ' "$serial" | tail -1 | sed -E 's/.*"address":"([0-9.]+)".*/\1/')
  [[ $guest_ip =~ ^[0-9]+(\.[0-9]+){3}$ ]] || fail "$label guest address"
}
guest() {
  ssh -i "$work/id" -o IdentitiesOnly=yes -o BatchMode=yes -o ConnectTimeout=10 \
    -o ServerAliveInterval=5 -o ServerAliveCountMax=3 \
    -o UserKnownHostsFile="$work/known_hosts" -o StrictHostKeyChecking=accept-new \
    "developer@$guest_ip" "$@"
}
poweroff() {
  guest sudo -n /usr/bin/systemd-run --quiet --collect --no-block --unit=osq-poweroff --on-active=1s \
    --timer-property=AccuracySec=100ms /usr/bin/systemctl --no-block poweroff
  wait "$runner_pid" || fail 'runner did not exit cleanly after guest poweroff'
  runner_pid=
}

# 1. First boot formats the state disk, seeds /home, and boots headless cleanly.
boot first --state "$state"
token=$(uuidgen)
guest "printf '%s\n' '$token' > ~/basics-marker"
[[ $(guest findmnt -rn -o SOURCE,FSTYPE /home) == '/dev/vdb ext4' ]] || fail 'state disk is not mounted at /home'
[[ $(guest stat -c '%U' /home/admin) == admin ]] || fail 'state disk was not seeded from the image /home'
info=$(guest osq-dev-info)
grep -Fx 'home=/dev/vdb' <<<"$info" >/dev/null || fail "osq-dev-info home: $info"
grep -Fx 'os=OS-Q 0.1.0-dev' <<<"$info" >/dev/null || fail "osq-dev-info os: $info"
[[ $(guest systemctl get-default) == graphical.target && $(guest systemctl is-active lightdm.service || true) == inactive ]] || \
  fail 'headless boot must reach multi-user.target without starting LightDM'
failed_units=$(guest systemctl --failed --no-legend --plain | awk '{print $1}' | paste -sd, -)
[[ -z "$failed_units" ]] || fail "failed units on headless boot: $failed_units"
poweroff
# clean_log <serial>: no failed units or known boot noise; a scan error is a failure too.
clean_log() {
  local status=0
  grep -a -n -E 'FAILED|regulatory\.db|AF_VSOCK|Failed to start' "$1" > "$work/noise.log" || status=$?
  [[ $status -eq 1 ]] || fail "boot log noise in $1: $(head -3 "$work/noise.log")"
}
clean_log "$serial"
printf 'BASICS-001 PASS: state disk seeded and mounted at /home; headless boot log clean\n'

# 2. Second boot keeps /home, including the marker, across a new disposable root.
boot second --state "$state"
marker=$(guest 'cat ~/basics-marker 2>&1 || ls -la ~ 2>&1') || fail 'second boot: guest unreachable over SSH'
[[ $marker == "$token" ]] || fail "/home did not persist across boots: $marker"
poweroff
printf 'BASICS-002 PASS: /home persisted across reboots on the named state disk\n'

# 2b. A later boot without SSH must not trip over the key the state disk kept.
serial=out/logs/basics-nossh-serial.log
rm -f "$serial"
status=0
./scripts/vm/run.sh --state "$state" --disk-mode disposable-full-copy --disk-name "basics-nossh-${state#basics-}" \
  --noninteractive --timeout-seconds 60 --serial-log "$serial" >/dev/null 2>"$work/nossh.stderr" || status=$?
[[ $status -eq 124 ]] || fail "no-SSH state boot exit $status: $(cat "$work/nossh.stderr")"
grep -a -q 'login: ' "$serial" || fail 'no-SSH state boot did not reach the login prompt'
clean_log "$serial"
printf 'BASICS-002b PASS: state boot without SSH ignores the persisted key and logs no failures\n'

# 3. The GUI run auto-logs admin into an X11 XFCE session.
boot desktop --gui --memory-mib 2048
deadline=$((SECONDS + 90))
until session=$(guest "loginctl list-sessions --no-legend | awk '\$3 == \"admin\" && \$4 == \"seat0\" {print \$1; exit}'") && [[ -n "$session" ]]; do
  (( SECONDS < deadline )) || fail 'admin desktop session did not start'
  sleep 2
done
[[ $(guest loginctl show-session "$session" -p Type --value) == x11 ]] || fail 'desktop session is not X11'
guest pgrep -u admin -x xfce4-session >/dev/null || fail 'xfce4-session is not running for admin'
guest "grep -Eq 'osq[.]display_scale=[1-4]( |\$)' /proc/cmdline" || fail 'GUI boot lacks the host display scale'
# A desktop without a session bus still shows an X11 session; xfconfd (D-Bus
# activated) and xfdesktop only run when the session bus actually works.
deadline=$((SECONDS + 60))
until guest 'pgrep -u admin -x xfconfd >/dev/null && pgrep -u admin -x xfdesktop >/dev/null'; do
  (( SECONDS < deadline )) || fail 'XFCE settings daemon or desktop is not running (session D-Bus missing?)'
  sleep 2
done
poweroff
printf 'BASICS-003 PASS: GUI boot auto-logged admin into an X11 XFCE session\n'
