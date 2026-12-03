#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)
instance=${1:-}
shift || true
[[ "$instance" =~ ^osqs-[kr]-[0-9a-f]{20}$ ]] || {
  printf 'OSQ_E_SIGNER_IDENTITY: invalid signer instance name\n' >&2; exit 65;
}
(( $# > 0 )) || { printf 'OSQ_E_SIGNER_COMMAND: command required\n' >&2; exit 64; }
limactl=${OSQ_LIMACTL:-$repo_root/out/tools/lima/bin/limactl}
exec "$limactl" shell "$instance" -- "$@"
