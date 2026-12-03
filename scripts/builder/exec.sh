#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)
instance=${OSQ_BUILDER_INSTANCE:-osq-m1-builder}
[[ "$instance" == osq-m1-builder ]] || { printf 'OSQ_E_BUILDER_IDENTITY: expected osq-m1-builder\n' >&2; exit 65; }
(( $# > 0 )) || { printf 'OSQ_E_BUILDER_COMMAND: command required\n' >&2; exit 64; }
limactl=${OSQ_LIMACTL:-$repo_root/out/tools/lima/bin/limactl}
exec "$limactl" shell "$instance" -- "$@"
