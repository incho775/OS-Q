#!/usr/bin/env bash
set -Eeuo pipefail
IFS=$'\n\t'

if [[ $# -lt 3 || $# -gt 4 ]]; then
  printf 'OSQ_E_PERFORMANCE_WAIT_USAGE\n' >&2
  exit 64
fi
serial=$1
runner_pid=$2
attempts=$3
interval=${4:-1}
[[ $attempts =~ ^[1-9][0-9]*$ && $runner_pid =~ ^[1-9][0-9]*$ ]] || {
  printf 'OSQ_E_PERFORMANCE_WAIT_USAGE\n' >&2
  exit 64
}

for _ in $(seq 1 "$attempts"); do
  if [[ ! -e "$serial" ]]; then
    kill -0 "$runner_pid" 2>/dev/null || exit 1
    sleep "$interval"
    continue
  fi
  if [[ -L "$serial" || ! -f "$serial" || ! -r "$serial" ]]; then
    printf 'OSQ_E_PERFORMANCE_SERIAL_INPUT: %s\n' "$serial" >&2
    exit 65
  fi
  if grep -aq '^OSQ_READY ' "$serial" && grep -aq '^osq login: ' "$serial"; then
    exit 0
  else
    status=$?
    if [[ $status -ne 1 ]]; then
      printf 'OSQ_E_PERFORMANCE_SERIAL_SEARCH: status=%s\n' "$status" >&2
      exit 65
    fi
  fi
  kill -0 "$runner_pid" 2>/dev/null || exit 1
  sleep "$interval"
done
exit 1
