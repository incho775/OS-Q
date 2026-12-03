#!/usr/bin/env bash
set -Eeuo pipefail
IFS=$'\n\t'

fixture_root=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
config=$fixture_root/tls-ca.cnf

if [ "$#" -ne 4 ]; then
  printf 'usage: create-test-ca.sh COMMON_NAME SERIAL KEY CERT\n' >&2
  exit 64
fi

common_name=$1
serial=$2
key=$3
certificate=$4

[ -n "$common_name" ] || { printf 'test CA common name is empty\n' >&2; exit 64; }
case "$serial" in *[!0-9]*|'') printf 'test CA serial must be decimal\n' >&2; exit 64 ;; esac
[ -f "$config" ] && [ ! -L "$config" ] || { printf 'test CA config is missing or unsafe\n' >&2; exit 66; }

umask 077
openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days 1 -set_serial "$serial" \
  -config "$config" -extensions v3_ca -subj "/CN=$common_name" \
  -keyout "$key" -out "$certificate"
