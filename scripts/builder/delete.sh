#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)
instance=${OSQ_BUILDER_INSTANCE:-osq-m1-builder}
[[ "$instance" == osq-m1-builder ]] || { printf 'OSQ_E_BUILDER_IDENTITY: refusing non-project builder %s\n' "$instance" >&2; exit 65; }
limactl=${OSQ_LIMACTL:-$repo_root/out/tools/lima/bin/limactl}
if [[ ${OSQ_DRY_RUN:-0} == 1 ]]; then
  printf '%q delete --force %q\n' "$limactl" "$instance"
  exit 0
fi
[[ ${OSQ_CONFIRM_DELETE:-0} == 1 ]] || { printf 'OSQ_E_DELETE_CONFIRMATION: set OSQ_CONFIRM_DELETE=1\n' >&2; exit 64; }
"$limactl" delete --force "$instance"
