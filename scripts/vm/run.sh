#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'
repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)
fail_prebuilt() { printf 'OSQ_E_PREBUILT_RUNNER: %s\n' "$*" >&2; exit 65; }
prebuilt_set=${OSQ_PREBUILT_RUNNER+x}
prebuilt_sha_set=${OSQ_PREBUILT_RUNNER_SHA256+x}
[ "$prebuilt_set" = "$prebuilt_sha_set" ] || fail_prebuilt 'path and SHA-256 must be paired'
if [ "$prebuilt_set" = x ]; then
  binary=$OSQ_PREBUILT_RUNNER
  expected_sha=$OSQ_PREBUILT_RUNNER_SHA256
  # The release product directory moved with Swift's build system; ask the toolchain.
  runner_bin_rel=$(cd "$repo_root/vm-runner" && swift build -c release --show-bin-path | sed "s|^$(pwd -P)/||")
  fixed_binary=/tmp/osq-g008-runner-source/vm-runner/$runner_bin_rel/osq-vm
  [ "$binary" = "$fixed_binary" ] || fail_prebuilt 'path must be the fixed rehearsal runner'
  case "$expected_sha" in *[!0-9a-f]*|'') fail_prebuilt 'SHA-256 grammar' ;; esac
  [ "${#expected_sha}" -eq 64 ] || fail_prebuilt 'SHA-256 length'
  [ -f "$binary" ] && [ ! -L "$binary" ] || fail_prebuilt 'runner must be a regular non-symlink file'
  fixed_root=/tmp/osq-g008-runner-source
  [ -d "$fixed_root" ] && [ ! -L "$fixed_root" ] || fail_prebuilt 'fixed runner root is missing or unsafe'
  physical_root=$(cd "$fixed_root" && pwd -P) || fail_prebuilt 'fixed runner root is unavailable'
  physical_parent=$(cd "$(dirname "$binary")" && pwd -P) || fail_prebuilt 'runner parent is unavailable'
  [ "$physical_parent" = "$physical_root/vm-runner/$runner_bin_rel" ] || fail_prebuilt 'runner path crosses a symlink'
  [ "$(/usr/bin/stat -f '%Lp' "$binary")" = 755 ] || fail_prebuilt 'runner mode must be 0755'
  actual_sha=$(/usr/bin/shasum -a 256 "$binary" | /usr/bin/awk '{print $1}')
  [ "$actual_sha" = "$expected_sha" ] || fail_prebuilt 'runner SHA-256 mismatch'
  /usr/bin/file -b "$binary" | /usr/bin/grep -F 'Mach-O 64-bit executable arm64' >/dev/null || fail_prebuilt 'runner is not Mach-O arm64'
  [ "$(/usr/bin/lipo -archs "$binary")" = arm64 ] || fail_prebuilt 'runner architecture must be exactly arm64'
  /usr/bin/codesign --verify --strict "$binary" >/dev/null 2>&1 || fail_prebuilt 'runner code signature invalid'
  build_id_count=$(/usr/bin/strings "$binary" | /usr/bin/awk '$0 == "osq-vm-swift-2" { count++ } END { print count + 0 }')
  [ "$build_id_count" -eq 1 ] || fail_prebuilt 'runner build identity mismatch'
else
  cd "$repo_root/vm-runner"
  swift build -c release >/dev/null
  binary="$repo_root/vm-runner/.build/release/osq-vm"
  codesign_stderr=$(mktemp "${TMPDIR:-/tmp}/osq-codesign.XXXXXX")
  cleanup_codesign() { rm -f "$codesign_stderr"; }
  trap cleanup_codesign EXIT HUP INT TERM
  if codesign --force --sign - --entitlements "$repo_root/vm-runner/osq-vm.entitlements" \
    "$binary" >/dev/null 2>"$codesign_stderr"; then
    :
  else
    codesign_status=$?
    cat "$codesign_stderr" >&2
    exit "$codesign_status"
  fi
  rm -f "$codesign_stderr"
  trap - EXIT HUP INT TERM
fi
cd "$repo_root"
exec "$binary" "$@"
