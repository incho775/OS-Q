#!/usr/bin/env bash
set -Eeuo pipefail
IFS=$'\n\t'

fail() {
  printf 'OSQ_E_PRIVATE_KEY_SCAN: %s\n' "$*" >&2
  exit 1
}

if [ "$#" -lt 2 ]; then
  fail 'usage: private-key-scan.sh tree ROOT | files FILE...'
fi

mode=$1
shift
begin_word=BEGIN
private_word=PRIVATE
key_word=KEY
secret_pattern=$(printf '%s %s%s %s|%s %s%s' \
  "$begin_word" '(PGP |RSA |OPENSSH |EC )?' "$private_word" "$key_word" \
  "$private_word" "$key_word" '-----')

if ! rg_path=$(command -v rg 2>/dev/null); then
  fail 'ripgrep is unavailable'
fi

targets=()
scan_arguments=(-a --hidden --count --with-filename)
case "$mode" in
  tree)
    [ "$#" -eq 1 ] || fail 'tree mode requires exactly one root'
    root=$1
    [ -d "$root" ] && [ ! -L "$root" ] && [ -r "$root" ] || fail 'tree root is missing or unsafe'
    scan_arguments+=(-g '!.git/**' -g '!.omx/**' -g '!out/**')
    targets+=("$root")
    ;;
  files)
    [ "$#" -gt 0 ] || fail 'files mode requires at least one input'
    for path in "$@"; do
      [ -f "$path" ] && [ ! -L "$path" ] && [ -r "$path" ] || \
        fail 'runtime input is missing, unreadable, non-regular, or a symlink'
      targets+=("$path")
    done
    ;;
  *) fail 'unknown scan mode' ;;
esac

temporary=$(mktemp -d "${TMPDIR:-/tmp}/osq-private-key-scan.XXXXXX")
cleanup() { rm -rf "$temporary"; }
trap cleanup EXIT HUP INT TERM
counts=$temporary/counts

set +e
"$rg_path" "${scan_arguments[@]}" -- "$secret_pattern" "${targets[@]}" \
  > "$counts" 2> /dev/null
rg_status=$?
set -e

case "$rg_status" in
  0)
    [ -s "$counts" ] || fail 'ripgrep reported findings without counts'
    if ! finding_count=$(awk -F: '
      $NF !~ /^[0-9]+$/ { invalid=1; next }
      { total += $NF }
      END { if (invalid || total < 1) exit 1; print total }
    ' "$counts"); then
      fail 'ripgrep returned an invalid finding count'
    fi
    ;;
  1)
    [ ! -s "$counts" ] || fail 'ripgrep reported no findings with unexpected output'
    finding_count=0
    ;;
  *)
    printf 'OSQ_E_PRIVATE_KEY_SCAN_RG: ripgrep failed with status %s\n' "$rg_status" >&2
    exit 74
    ;;
esac

case "$finding_count" in *[!0-9]*|'') fail 'finding count grammar' ;; esac
printf '%s\n' "$finding_count"
