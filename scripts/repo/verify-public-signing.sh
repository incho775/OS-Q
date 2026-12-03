#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)
builder_exec=$repo_root/scripts/builder/exec.sh
remote=/tmp/osq-public-signing-verify
status_one=$(mktemp "${TMPDIR:-/tmp}/osq-public-signing-one.XXXXXX")
status_two=$(mktemp "${TMPDIR:-/tmp}/osq-public-signing-two.XXXXXX")
remote_created=0
fail() { printf 'OSQ_E_PUBLIC_SIGNING: %s\n' "$*" >&2; exit 65; }
cleanup() {
  local primary_status=$? cleanup_status=0
  trap - EXIT HUP INT TERM
  if [[ "$remote_created" -eq 1 ]] && ! "$builder_exec" rm -rf "$remote" >/dev/null; then
    printf 'OSQ_E_PUBLIC_SIGNING_CLEANUP: remote workspace cleanup failed\n' >&2
    cleanup_status=65
  fi
  if ! rm -f "$status_one" "$status_two"; then
    printf 'OSQ_E_PUBLIC_SIGNING_CLEANUP: local status cleanup failed\n' >&2
    cleanup_status=65
  fi
  if [[ "$primary_status" -ne 0 ]]; then exit "$primary_status"; fi
  exit "$cleanup_status"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

[[ "$#" -eq 6 && "$1" == --repository && "$3" == --keyring-package && "$5" == --fingerprint ]] || \
  fail 'usage: verify-public-signing.sh --repository PATH --keyring-package PATH --fingerprint FINGERPRINT'
repository=$2
keyring_package=$4
fingerprint=$6
[[ -d "$repository" && ! -L "$repository" ]] || fail 'repository input'
for path in "$repository/dists/osq/InRelease" "$repository/dists/osq/Release" \
  "$repository/dists/osq/Release.gpg" "$keyring_package"; do
  [[ -f "$path" && ! -L "$path" ]] || fail 'public input must be a regular non-symlink file'
done
[[ "$fingerprint" =~ ^[0-9A-F]{40}$ ]] || fail 'fingerprint grammar'

"$builder_exec" rm -rf "$remote"
remote_created=1
"$builder_exec" mkdir -m 700 "$remote"
"$builder_exec" tee "$remote/InRelease" < "$repository/dists/osq/InRelease" >/dev/null
"$builder_exec" tee "$remote/Release" < "$repository/dists/osq/Release" >/dev/null
"$builder_exec" tee "$remote/Release.gpg" < "$repository/dists/osq/Release.gpg" >/dev/null
"$builder_exec" tee "$remote/keyring.deb" < "$keyring_package" >/dev/null
"$builder_exec" bash -s -- "$remote" <<'GUEST'
set -euo pipefail
IFS=$'\n\t'
workspace=$1
[[ "$workspace" == /tmp/osq-public-signing-verify ]]
[[ $(dpkg-deb --field "$workspace/keyring.deb" Package) == osq-repo-keyring ]]
[[ $(dpkg-deb --field "$workspace/keyring.deb" Architecture) == all ]]
mkdir -m 700 "$workspace/extracted"
dpkg-deb --extract "$workspace/keyring.deb" "$workspace/extracted"
keyring=$workspace/extracted/usr/share/keyrings/osq-dev-archive-keyring.gpg
[[ -f "$keyring" && ! -L "$keyring" ]]
[[ $(find "$workspace/extracted/usr/share/keyrings" -type f -print | wc -l | tr -d ' ') -eq 1 ]]
gpgv --status-fd 3 --keyring "$keyring" "$workspace/InRelease" >/dev/null 3>"$workspace/inrelease.status"
gpgv --status-fd 3 --keyring "$keyring" "$workspace/Release.gpg" "$workspace/Release" >/dev/null 3>"$workspace/release.status"
GUEST
"$builder_exec" cat "$remote/inrelease.status" > "$status_one"
"$builder_exec" cat "$remote/release.status" > "$status_two"
python3 "$repo_root/tests/g008/validate_rehearsal.py" --gpgv-status "$status_one" --expected-fingerprint "$fingerprint" >/dev/null
python3 "$repo_root/tests/g008/validate_rehearsal.py" --gpgv-status "$status_two" --expected-fingerprint "$fingerprint" >/dev/null
printf 'OSQ: public InRelease and Release.gpg signatures valid\n'
