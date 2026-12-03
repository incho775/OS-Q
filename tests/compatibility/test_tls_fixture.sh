#!/usr/bin/env bash
set -Eeuo pipefail
IFS=$'\n\t'

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)
fixtures=$repo_root/tests/compatibility/fixtures
temporary=$(mktemp -d "${TMPDIR:-/tmp}/osq-cp004-tls.XXXXXX")
https_pid=

fail() {
  printf 'OSQ_E_CP004_TLS_SELFTEST: %s\n' "$*" >&2
  exit 1
}

cleanup() {
  if [ -n "$https_pid" ] && kill -0 "$https_pid" 2>/dev/null; then
    kill -TERM "$https_pid" 2>/dev/null || true
    wait "$https_pid" 2>/dev/null || true
  fi
  rm -rf "$temporary"
}
trap cleanup EXIT HUP INT TERM

for command in bash cat grep install openssl python3 seq; do
  command -v "$command" >/dev/null 2>&1 || fail "missing command: $command"
done

tls=$temporary/tls
install -d -m 0700 "$tls" "$temporary/work"
bash "$fixtures/create-test-ca.sh" 'OS-Q CP004 Regression CA' 1 "$tls/ca.key" "$tls/ca.crt" \
  > /dev/null 2> "$temporary/openssl-ca.stderr" || fail 'CA generation'
openssl x509 -in "$tls/ca.crt" -noout -text > "$temporary/ca.txt" 2> "$temporary/x509.stderr" || fail 'CA inspection'
grep -A1 -F 'X509v3 Basic Constraints: critical' "$temporary/ca.txt" | grep -F 'CA:TRUE' >/dev/null || \
  fail 'critical CA:TRUE basic constraint'
grep -A1 -F 'X509v3 Key Usage: critical' "$temporary/ca.txt" | grep -F 'Certificate Sign, CRL Sign' >/dev/null || \
  fail 'critical keyCertSign/cRLSign key usage'

openssl req -new -newkey rsa:2048 -nodes -sha256 -subj '/CN=localhost' \
  -keyout "$tls/server.key" -out "$tls/server.csr" > /dev/null 2> "$temporary/openssl-server.stderr" || \
  fail 'server key generation'
openssl x509 -req -sha256 -days 1 -set_serial 2 -in "$tls/server.csr" \
  -CA "$tls/ca.crt" -CAkey "$tls/ca.key" -extfile "$fixtures/tls-server.ext" \
  -out "$tls/server.crt" > /dev/null 2> "$temporary/openssl-sign.stderr" || fail 'server certificate signing'
openssl verify -x509_strict -purpose sslserver -verify_hostname localhost -CAfile "$tls/ca.crt" \
  "$tls/server.crt" > "$temporary/openssl-verify.log" 2> "$temporary/openssl-verify.stderr" || \
  fail 'strict certificate verification'
grep -Fx "$tls/server.crt: OK" "$temporary/openssl-verify.log" >/dev/null || \
  fail 'strict certificate verification result contract'

python3 "$fixtures/https_server.py" "$tls/server.crt" "$tls/server.key" "$tls/port" \
  > "$temporary/https.stdout" 2> "$temporary/https.stderr" &
https_pid=$!
for _ in $(seq 1 100); do
  [ -s "$tls/port" ] && break
  kill -0 "$https_pid" 2>/dev/null || fail 'HTTPS fixture exited before readiness'
  sleep 0.05
done
[ -s "$tls/port" ] || fail 'HTTPS fixture readiness timeout'
port=$(cat "$tls/port")
case "$port" in *[!0-9]*|'') fail 'HTTPS fixture port grammar' ;; esac

python3 "$fixtures/python-tooling.py" "$tls/ca.crt" "https://localhost:$port/health" "$temporary/work" \
  > "$temporary/cp004.json" 2> "$temporary/cp004.stderr" || fail 'Python TLS fixture'
python3 - "$temporary/cp004.json" <<'PY' || fail 'Python TLS fixture result contract'
import json
import pathlib
import sys

actual = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
expected = {"filesystem": "PASS", "json": "PASS", "subprocess_exit": 7, "tls": "PASS"}
if actual != expected:
    raise SystemExit(f"unexpected CP004 result: {actual!r}")
PY

printf 'CP004 public stderr sentinel\n' > "$temporary/public.stderr"
bash "$fixtures/forward-public-stderr.sh" CP-004 "$temporary/public.stderr" \
  > "$temporary/forward.stdout" 2> "$temporary/forward.stderr" || fail 'public stderr forwarding'
[ ! -s "$temporary/forward.stdout" ] || fail 'stderr forwarder wrote stdout'
grep -Fx 'CP004 public stderr sentinel' "$temporary/forward.stderr" >/dev/null || fail 'public stderr was not preserved'

pem_begin=$(printf '%s%s%s%s%s' '-----' BE 'GIN ' 'PRIVATE ' 'KEY-----')
pem_end=$(printf '%s%s%s%s%s' '-----' END ' ' 'PRIVATE ' 'KEY-----')
printf '%s\n%s\n%s\n' "$pem_begin" 'DO_NOT_LEAK_CP004_SENTINEL' "$pem_end" \
  > "$temporary/private.stderr"
if bash "$fixtures/forward-public-stderr.sh" CP-004 "$temporary/private.stderr" \
  > "$temporary/rejected.stdout" 2> "$temporary/rejected.stderr"; then
  fail 'private-key stderr was forwarded'
fi
if grep -F 'DO_NOT_LEAK_CP004_SENTINEL' "$temporary/rejected.stderr" >/dev/null; then
  fail 'private-key stderr content leaked'
fi
grep -F 'OSQ_E_G007_STDERR_SECRET: CP-004 stderr contained private-key material' \
  "$temporary/rejected.stderr" >/dev/null || fail 'private-key stderr rejection contract'

printf 'OSQ: CP004 TLS fixture self-test PASS\n'
