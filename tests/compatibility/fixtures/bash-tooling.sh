#!/usr/bin/env bash
set -Eeuo pipefail
IFS=$'\n\t'

fail() {
  printf 'OSQ_E_CP003_FIXTURE: %s\n' "$*" >&2
  exit 1
}

if ( [ 1 -eq 2 ] || fail 'assertion self-test sentinel' ) >/dev/null 2>&1; then
  fail 'assertion self-test accepted a false condition'
fi

mapfile -t values < <(printf '%s\n' gamma alpha beta | LC_ALL=C sort)
[ "${#values[@]}" -eq 3 ] || fail 'process-substitution row count'
[ "${values[0]}" = alpha ] || fail 'sorted row zero'
[ "${values[1]}" = beta ] || fail 'sorted row one'
[ "${values[2]}" = gamma ] || fail 'sorted row two'

joined=$(printf '%s\n' "${values[@]}" | paste -sd, -)
[ "$joined" = 'alpha,beta,gamma' ] || fail 'coreutils pipeline result'
digest=$(printf '%s\n' "${values[@]}" | sha256sum | cut -d' ' -f1)
[ "$digest" = '4fdbc441ea7b546100e086ac1e4fc5ae6749b7314311c99db05be450eca12996' ] || fail 'pipeline digest'

if bash -o pipefail -c 'printf payload | { cat >/dev/null; exit 7; }'; then
  pipeline_status=0
else
  pipeline_status=$?
fi
[ "$pipeline_status" -eq 7 ] || fail 'pipefail exit propagation'

printf 'joined=%s\n' "$joined"
printf 'digest=%s\n' "$digest"
printf 'pipeline_status=%s\n' "$pipeline_status"
