#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

osq_log() {
  printf 'OSQ: %s\n' "$*" >&2
}

osq_die() {
  local code=$1
  shift
  printf '%s: %s\n' "$code" "$*" >&2
  exit 65
}

osq_repo_root() {
  cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P
}

