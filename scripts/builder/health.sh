#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)
package_lock=${OSQ_BUILDER_PACKAGE_LOCK:-$repo_root/config/packages/builder.list}
remote_lock=/tmp/osq-builder-packages.lock
builder_exec=${OSQ_BUILDER_EXEC:-$repo_root/scripts/builder/exec.sh}
"$builder_exec" mkdir -p /tmp/osq-health
"$builder_exec" tee "$remote_lock" < "$package_lock" >/dev/null
"$builder_exec" sudo bash -s -- "$remote_lock" <<'GUEST'
set -euo pipefail
[[ $(uname -m) == aarch64 ]]
. /etc/os-release
[[ ${ID:-} == debian && ${VERSION_ID:-} == 13 ]]
while IFS='|' read -r name version architecture sha256; do
  [[ -n "$name" && ${name:0:1} != '#' ]] || continue
  [[ $(dpkg-query -W -f='${Version}' "$name") == "$version" ]]
  installed_arch=$(dpkg-query -W -f='${Architecture}' "$name")
  [[ "$installed_arch" == "$architecture" || "$architecture" == all ]]
done < "$1"
work=$(mktemp -d /tmp/osq-ext4.XXXXXX)
image=$work/probe.img
loop=
mountpoint=$work/mnt
cleanup() {
  mountpoint -q "$mountpoint" && umount "$mountpoint" || true
  [[ -n "$loop" ]] && losetup -d "$loop" || true
  rm -rf "$work"
}
trap cleanup EXIT
truncate -s 32M "$image"
mkfs.ext4 -q "$image"
loop=$(losetup --find --show "$image")
mkdir "$mountpoint"
mount "$loop" "$mountpoint"
printf osq-health > "$mountpoint/sentinel"
[[ $(cat "$mountpoint/sentinel") == osq-health ]]
umount "$mountpoint"
losetup -d "$loop"
loop=
fsck.ext4 -fn "$image"
GUEST
printf 'OSQ: BS-004 BS-005 builder health PASS\n'
