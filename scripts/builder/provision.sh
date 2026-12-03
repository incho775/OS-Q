#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)
lock_file=${OSQ_LOCK_FILE:-$repo_root/config/versions.lock}
top_level=${OSQ_BUILDER_TOP_LEVEL:-$repo_root/config/packages/builder.top-level}
package_lock=${OSQ_BUILDER_PACKAGE_LOCK:-$repo_root/config/packages/builder.list}
builder_exec=${OSQ_BUILDER_EXEC:-$repo_root/scripts/builder/exec.sh}
value() { awk -F= -v key="$1" '$1==key {print substr($0, index($0, "=") + 1)}' "$lock_file"; }
snapshot=$(value DEBIAN_SNAPSHOT_URI)
suite=$(value DEBIAN_SUITE)
inrelease_sha=$(value DEBIAN_INRELEASE_SHA256)
release_sha=$(value DEBIAN_RELEASE_SHA256)
packages_arm64_sha=$(value DEBIAN_PACKAGES_ARM64_SHA256)
packages_all_sha=$(value DEBIAN_PACKAGES_ALL_SHA256)
[[ "$snapshot" == https://snapshot.debian.org/archive/debian/*/ && -n "$suite" \
  && "$inrelease_sha" =~ ^[0-9a-f]{64}$ && "$release_sha" =~ ^[0-9a-f]{64}$ \
  && "$packages_arm64_sha" =~ ^[0-9a-f]{64}$ && "$packages_all_sha" =~ ^[0-9a-f]{64}$ ]] || {
  printf 'OSQ_E_PIN_SNAPSHOT: immutable Debian snapshot binding required\n' >&2; exit 65;
}
remote_guest=/tmp/osq-package-lock-guest.sh
remote_top=/tmp/osq-builder-top-level
remote_lock=/tmp/osq-builder-packages.lock
"$builder_exec" tee "$remote_guest" < "$repo_root/scripts/builder/package-lock-guest.sh" >/dev/null
"$builder_exec" tee "$remote_top" < "$top_level" >/dev/null
"$builder_exec" tee "$remote_lock" < "$package_lock" >/dev/null
"$builder_exec" sudo bash "$remote_guest" provision "$snapshot" "$suite" \
  "$inrelease_sha" "$release_sha" "$packages_arm64_sha" "$packages_all_sha" \
  "$remote_top" "$remote_lock"
printf 'OSQ: pinned builder packages provisioned\n'
