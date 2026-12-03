#!/usr/bin/env bash
set -Eeuo pipefail
IFS=$'\n\t'

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)
scanner=$repo_root/scripts/test/private-key-scan.sh
temporary=$(mktemp -d "${TMPDIR:-/tmp}/osq-private-key-hostile.XXXXXX")

fail() {
  printf 'OSQ_E_PRIVATE_KEY_SCAN_SELFTEST: %s\n' "$*" >&2
  exit 1
}

cleanup() { rm -rf "$temporary"; }
trap cleanup EXIT HUP INT TERM

for command in bash chmod grep mkdir mktemp printf; do
  command -v "$command" >/dev/null 2>&1 || fail "missing command: $command"
done
[ -f "$scanner" ] && [ ! -L "$scanner" ] || fail 'scanner contract'

if clean_count=$(bash "$scanner" tree "$repo_root"); then
  :
else
  status=$?
  fail "clean-tree scan exited $status"
fi
[ "$clean_count" = 0 ] || fail "clean tree reported $clean_count findings"

private_label=$(printf '%s %s' PRIVATE KEY)
pem_begin=$(printf '%s%s %s%s' '-----' BEGIN "$private_label" '-----')
payload=DO_NOT_LEAK_PRIVATE_SCAN_SENTINEL
injected=$temporary/injected
mkdir -p "$injected/scripts/test"
for name in repo.sh compatibility.sh private-key-scan.sh; do
  printf '%s\n%s\n' "$pem_begin" "$payload" > "$injected/scripts/test/$name"
done
if injected_count=$(bash "$scanner" tree "$injected" \
  2> "$temporary/injected.stderr"); then
  :
else
  status=$?
  fail "injected-tree scan exited $status"
fi
[ "$injected_count" = 3 ] || fail "scanner-named source findings: $injected_count"
if grep -F "$payload" "$temporary/injected.stderr" >/dev/null; then
  fail 'private payload leaked through scanner diagnostics'
fi

if bash "$scanner" files "$temporary/missing" \
  > "$temporary/missing.stdout" 2> "$temporary/missing.stderr"; then
  fail 'missing runtime input passed'
fi

unreadable=$temporary/unreadable.log
printf 'clean\n' > "$unreadable"
chmod 000 "$unreadable"
if bash "$scanner" files "$unreadable" \
  > "$temporary/unreadable.stdout" 2> "$temporary/unreadable.stderr"; then
  fail 'unreadable runtime input passed'
fi

link=$temporary/runtime-link.log
ln -s "$injected/scripts/test/repo.sh" "$link"
if bash "$scanner" files "$link" \
  > "$temporary/link.stdout" 2> "$temporary/link.stderr"; then
  fail 'symlink runtime input passed'
fi

fake_bin=$temporary/fake-bin
mkdir -p "$fake_bin"
printf '%s\n%s\n' '#!/bin/sh' 'exit 2' > "$fake_bin/rg"
chmod 0700 "$fake_bin/rg"
if PATH="$fake_bin:$PATH" bash "$scanner" tree "$injected" \
  > "$temporary/error.stdout" 2> "$temporary/error.stderr"; then
  fail 'ripgrep execution error passed'
fi
grep -F 'OSQ_E_PRIVATE_KEY_SCAN_RG: ripgrep failed with status 2' "$temporary/error.stderr" >/dev/null || \
  fail 'ripgrep execution error diagnostic'

for path in "$temporary"/*.stdout "$temporary"/*.stderr; do
  if grep -F "$payload" "$path" >/dev/null; then
    fail 'private payload leaked into hostile-test output'
  fi
done

printf 'OSQ: private-key scanner hostile self-test PASS\n'
