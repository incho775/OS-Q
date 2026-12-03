#!/usr/bin/env bash
set -Eeuo pipefail
IFS=$'\n\t'

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)
temporary=$(mktemp -d "${TMPDIR:-/tmp}/osq-ready-unit.XXXXXX")
waiter=$repo_root/tests/performance/wait-for-ready.sh
child_pid=

cleanup() {
  [[ -z "$child_pid" ]] || { kill "$child_pid" 2>/dev/null || true; wait "$child_pid" 2>/dev/null || true; }
  rm -rf "$temporary"
}
trap cleanup EXIT HUP INT TERM

sleep 5 & child_pid=$!
"$waiter" "$temporary/serial.log" "$child_pid" 100 0.01 & waiter_pid=$!
sleep 0.05
printf 'booting\nOSQ_READY {"network":true,"ssh":true,"boot_id":"00000000-0000-0000-0000-000000000001"}\n' > "$temporary/serial.log"
sleep 0.05
kill -0 "$waiter_pid" 2>/dev/null || { printf 'ready marker accepted without login prompt\n' >&2; exit 1; }
printf 'osq login: ' >> "$temporary/serial.log"
wait "$waiter_pid"
kill "$child_pid" 2>/dev/null || true
wait "$child_pid" 2>/dev/null || true
child_pid=

sleep 5 & child_pid=$!
mkdir "$temporary/not-a-file"
if "$waiter" "$temporary/not-a-file" "$child_pid" 1 0 >/dev/null 2>"$temporary/type.stderr"; then status=0; else status=$?; fi
[[ $status -eq 65 ]] || { printf 'serial type error accepted\n' >&2; exit 1; }

mkdir "$temporary/bin"
printf '#!/bin/sh\nexit 2\n' > "$temporary/bin/grep"
chmod 0755 "$temporary/bin/grep"
printf 'booting\n' > "$temporary/search-error.log"
if PATH="$temporary/bin:$PATH" "$waiter" "$temporary/search-error.log" "$child_pid" 1 0 >/dev/null 2>"$temporary/search.stderr"; then status=0; else status=$?; fi
[[ $status -eq 65 ]] || { printf 'serial search error accepted\n' >&2; exit 1; }
kill "$child_pid" 2>/dev/null || true
wait "$child_pid" 2>/dev/null || true
child_pid=
printf 'OSQ: serial precreation race and fail-closed search tests PASS\n'
