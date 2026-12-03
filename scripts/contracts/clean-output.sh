#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)
output_dir=${OSQ_OUTPUT_DIR:-$repo_root/out}
case "$output_dir" in
  "$repo_root/out"|"${TMPDIR:-/tmp}"/*|/tmp/*) ;;
  *) printf 'OSQ_E_UNSAFE_CLEAN: refusing target %s\n' "$output_dir" >&2; exit 65 ;;
esac
if [[ -d "$output_dir" ]]; then
  find "$output_dir" -mindepth 1 -maxdepth 1 -exec rm -rf -- {} +
fi
