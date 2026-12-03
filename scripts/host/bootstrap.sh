#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)
"$repo_root/scripts/host/check.sh" --inputs-only --require-ready
"$repo_root/scripts/host/install-lima.sh"
acquire_command=${OSQ_BUILDER_IMAGE_ACQUIRE_COMMAND:-$repo_root/scripts/host/acquire-builder-image.sh}
"$acquire_command"
"$repo_root/scripts/host/check.sh" --require-ready
"$repo_root/scripts/builder/create.sh"
provision_command=${OSQ_BUILDER_PROVISION_COMMAND:-$repo_root/scripts/builder/provision.sh}
"$provision_command"
health_command=${OSQ_BUILDER_HEALTH_COMMAND:-$repo_root/scripts/builder/health.sh}
"$health_command"
printf 'OSQ: BS-001 bootstrap complete\n'
