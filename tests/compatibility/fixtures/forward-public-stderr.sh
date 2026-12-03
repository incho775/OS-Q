#!/usr/bin/env bash
set -Eeuo pipefail
IFS=$'\n\t'

if [ "$#" -ne 2 ]; then
  printf 'usage: forward-public-stderr.sh LABEL STDERR_FILE\n' >&2
  exit 64
fi

label=$1
path=$2

case "$label" in *[!A-Z0-9_-]*|'') printf 'OSQ_E_G007_STDERR_LABEL: invalid label\n' >&2; exit 64 ;; esac
if [ ! -f "$path" ] || [ -L "$path" ] || [ ! -r "$path" ]; then
  printf 'OSQ_E_G007_STDERR_INPUT: %s stderr is missing or unsafe\n' "$label" >&2
  exit 66
fi

begin_word=BEGIN
private_word=PRIVATE
key_word=KEY
pem_pattern=$(printf '%s%s%s%s%s%s' '-----' "$begin_word" ' ([A-Z0-9]+ )?' "$private_word" ' ' "$key_word-----")
set +e
LC_ALL=C grep -a -E -- "$pem_pattern" "$path" >/dev/null
scan_status=$?
set -e
case "$scan_status" in
  0)
    printf 'OSQ_E_G007_STDERR_SECRET: %s stderr contained private-key material\n' "$label" >&2
    exit 65
    ;;
  1) ;;
  *)
    printf 'OSQ_E_G007_STDERR_SCAN: %s stderr could not be checked\n' "$label" >&2
    exit 74
    ;;
esac

cat "$path" >&2
