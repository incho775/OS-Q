#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)
lock_file=${OSQ_LOCK_FILE:-$repo_root/config/versions.lock}
top_level=${OSQ_BUILDER_TOP_LEVEL:-$repo_root/config/packages/builder.top-level}
destination=${OSQ_BUILDER_PACKAGE_LOCK:-$repo_root/config/packages/builder.list}
builder_exec=${OSQ_BUILDER_EXEC:-$repo_root/scripts/builder/exec.sh}
value() { awk -F= -v key="$1" '$1==key {print substr($0, index($0, "=") + 1)}' "$lock_file"; }
remote_guest=/tmp/osq-package-lock-guest.sh
remote_top=/tmp/osq-builder-top-level
"$builder_exec" tee "$remote_guest" < "$repo_root/scripts/builder/package-lock-guest.sh" >/dev/null
"$builder_exec" tee "$remote_top" < "$top_level" >/dev/null
temporary=$(mktemp "${TMPDIR:-/tmp}/osq-builder-list.XXXXXX")
trap 'rm -f "$temporary"' EXIT
"$builder_exec" sudo bash "$remote_guest" generate \
  "$(value DEBIAN_SNAPSHOT_URI)" "$(value DEBIAN_SUITE)" \
  "$(value DEBIAN_INRELEASE_SHA256)" "$(value DEBIAN_RELEASE_SHA256)" \
  "$(value DEBIAN_PACKAGES_ARM64_SHA256)" "$(value DEBIAN_PACKAGES_ALL_SHA256)" \
  "$remote_top" > "$temporary"
[[ -s "$temporary" ]] || { printf 'OSQ_E_PACKAGE_LOCK: generated lock is empty\n' >&2; exit 65; }
mv "$temporary" "$destination"
printf 'OSQ: generated %s rows in %s\n' "$(wc -l < "$destination" | tr -d ' ')" "$destination"
