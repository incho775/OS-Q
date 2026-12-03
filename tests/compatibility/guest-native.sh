#!/usr/bin/env bash
set -Eeuo pipefail
IFS=$'\n\t'

fixtures=${1:-}
work=${2:-/tmp/osq-g007-native}
https_pid=

fail() {
  printf 'OSQ_E_G007_GUEST_ASSERT: %s\n' "$*" >&2
  exit 1
}

if ( [ 1 -eq 2 ] || fail 'assertion self-test sentinel' ) >/dev/null 2>&1; then
  fail 'assertion self-test accepted a false condition'
fi

monotonic_ns() {
  python3 -c 'import time; print(time.monotonic_ns())'
}

observation() {
  local test_id=$1 key=$2 value=$3
  case "$key$value" in
    *'|'*|*$'\n'*) fail "unsafe observation for $test_id/$key" ;;
  esac
  printf 'OSQ_OBS|%s|%s|%s\n' "$test_id" "$key" "$value"
}

test_record() {
  local test_id=$1 started=$2 ended=$3
  printf 'OSQ_TEST|%s|guest_boot_monotonic|%s|%s|0|PASS\n' "$test_id" "$started" "$ended"
}

pair_value() {
  local path=$1 key=$2
  awk -F= -v key="$key" '$1 == key { print substr($0, index($0, "=") + 1); found=1 } END { if (!found) exit 1 }' "$path"
}

require_pair() {
  local path=$1 key=$2 expected=$3 actual
  actual=$(pair_value "$path" "$key") || fail "root helper omitted $key"
  [ "$actual" = "$expected" ] || fail "root helper $key expected $expected, got $actual"
}

cleanup() {
  if [ -n "$https_pid" ] && kill -0 "$https_pid" 2>/dev/null; then
    kill -TERM "$https_pid" 2>/dev/null || true
    wait "$https_pid" 2>/dev/null || true
  fi
  https_pid=
  rm -rf "$work"
}
trap cleanup EXIT HUP INT TERM

[ -n "$fixtures" ] && [ -d "$fixtures" ] && [ ! -L "$fixtures" ] || fail 'fixture directory contract'
for command in awk bash cat cut curl gcc getconf grep install ldd ln openssl paste pgrep pkg-config \
  python3 readelf sed seq sha256sum sort stat sudo tr uname; do
  command -v "$command" >/dev/null 2>&1 || fail "missing mandatory compatibility command: $command"
done
[ -x /usr/lib/osq/osq-compat-root ] && [ ! -L /usr/lib/osq/osq-compat-root ] || fail 'OSQ_E_G007_ROOT_HELPER_CONTRACT: helper is missing or unsafe'
[ "$(stat -c '%a:%U:%G' /usr/lib/osq/osq-compat-root)" = '755:root:root' ] || fail 'OSQ_E_G007_ROOT_HELPER_CONTRACT: helper ownership/mode'

rm -rf "$work"
install -d -m 0700 "$work"

# CP-001: actual target-VM signed v1 -> v2 lifecycle through fixed repository paths.
started=$(monotonic_ns)
if sudo -n /usr/lib/osq/osq-compat-root cp-001 > "$work/cp001.log" 2> "$work/cp001.stderr"; then
  :
else
  status=$?
  fail "OSQ_E_G007_ROOT_HELPER_CONTRACT: cp-001 exited $status"
fi
require_pair "$work/cp001.log" cp001_v1_output v1
require_pair "$work/cp001.log" cp001_v1_version 1.0.0-1
require_pair "$work/cp001.log" cp001_v2_output v2
require_pair "$work/cp001.log" cp001_v2_version 2.0.0-1
require_pair "$work/cp001.log" cp001_removed yes
require_pair "$work/cp001.log" cp001_dpkg_audit_empty yes
require_pair "$work/cp001.log" cp001_source_v1 file:/run/osq/repo/compat/v1
require_pair "$work/cp001.log" cp001_source_v2 file:/run/osq/repo/compat/v2
require_pair "$work/cp001.log" cp001_source_restored file:/run/osq/repo
require_pair "$work/cp001.log" cp001_http_source_count 0
ended=$(monotonic_ns)
observation CP-001 version_v1 1.0.0-1
observation CP-001 version_v2 2.0.0-1
observation CP-001 repository_paths fixed-signed-v1-v2
test_record CP-001 "$started" "$ended"

# CP-002: dynamic AArch64 glibc ELF interpreter and dependency resolution.
started=$(monotonic_ns)
elf=/usr/bin/bash
[ -x "$elf" ] || fail 'CP-002 representative ELF missing'
readelf -h "$elf" > "$work/cp002-readelf-header.log"
readelf -l "$elf" > "$work/cp002-readelf-program.log"
ldd "$elf" > "$work/cp002-ldd.log"
grep -F 'Class:                             ELF64' "$work/cp002-readelf-header.log" >/dev/null || fail 'CP-002 ELF class'
grep -F 'Machine:                           AArch64' "$work/cp002-readelf-header.log" >/dev/null || fail 'CP-002 machine'
interpreter=$(awk '/Requesting program interpreter/ { value=$NF; gsub(/[][]/, "", value); print value; exit }' "$work/cp002-readelf-program.log")
[ "$interpreter" = /lib/ld-linux-aarch64.so.1 ] || fail "CP-002 interpreter: $interpreter"
[ -x "$interpreter" ] || fail 'CP-002 interpreter does not exist'
if grep -F 'not found' "$work/cp002-ldd.log" >/dev/null; then fail 'CP-002 unresolved shared library'; fi
grep -E 'libc\.so\.6' "$work/cp002-ldd.log" >/dev/null || fail 'CP-002 libc resolution'
glibc=$(getconf GNU_LIBC_VERSION)
[ -n "$glibc" ] || fail 'CP-002 glibc identity'
/usr/bin/bash --version > "$work/cp002-bash-version.log"
printf osq | sha256sum > "$work/cp002-system-binary.log"
. /etc/os-release
guest_architecture=$(uname -m)
[ "$NAME" = OS-Q ] && [ "$VERSION_ID" = 0.1.0-dev ] && [ "$guest_architecture" = aarch64 ] || fail 'CP-002 guest identity'
ended=$(monotonic_ns)
observation CP-002 elf "$elf"
observation CP-002 interpreter "$interpreter"
observation CP-002 glibc "$glibc"
observation CP-002 guest_product "$NAME"
observation CP-002 guest_version "$VERSION_ID"
observation CP-002 guest_architecture "$guest_architecture"
test_record CP-002 "$started" "$ended"

# CP-003: Bash arrays/process substitution, coreutils pipeline and exit propagation.
started=$(monotonic_ns)
bash "$fixtures/bash-tooling.sh" > "$work/cp003.log" 2> "$work/cp003.stderr" || fail 'CP-003 Bash fixture'
require_pair "$work/cp003.log" joined alpha,beta,gamma
require_pair "$work/cp003.log" digest 4fdbc441ea7b546100e086ac1e4fc5ae6749b7314311c99db05be450eca12996
require_pair "$work/cp003.log" pipeline_status 7
ended=$(monotonic_ns)
observation CP-003 process_substitution PASS
observation CP-003 pipeline_exit 7
test_record CP-003 "$started" "$ended"

# Build a runtime-only localhost CA/leaf; no private key leaves this guest temp dir.
tls=$work/tls
install -d -m 0700 "$tls"
bash "$fixtures/create-test-ca.sh" 'OS-Q G007 Test CA' 1 "$tls/ca.key" "$tls/ca.crt" \
  > /dev/null 2> "$work/openssl-ca.stderr" || fail 'TLS CA generation'
openssl req -new -newkey rsa:2048 -nodes -sha256 -subj '/CN=localhost' \
  -keyout "$tls/server.key" -out "$tls/server.csr" > /dev/null 2> "$work/openssl-server.stderr" || fail 'TLS server key generation'
openssl x509 -req -sha256 -days 1 -set_serial 2 -in "$tls/server.csr" -CA "$tls/ca.crt" -CAkey "$tls/ca.key" \
  -extfile "$fixtures/tls-server.ext" -out "$tls/server.crt" > /dev/null 2> "$work/openssl-sign.stderr" || fail 'TLS leaf signing'
openssl verify -x509_strict -purpose sslserver -verify_hostname localhost -CAfile "$tls/ca.crt" \
  "$tls/server.crt" > "$work/openssl-verify.log" 2> "$work/openssl-verify.stderr" || fail 'TLS strict certificate verification'
grep -Fx "$tls/server.crt: OK" "$work/openssl-verify.log" >/dev/null || fail 'TLS strict verification result contract'
bash "$fixtures/create-test-ca.sh" 'OS-Q G007 Wrong CA' 3 "$tls/wrong-ca.key" "$tls/wrong-ca.crt" \
  > /dev/null 2> "$work/openssl-wrong.stderr" || fail 'wrong CA generation'
chmod 0600 "$tls"/*.key
python3 "$fixtures/https_server.py" "$tls/server.crt" "$tls/server.key" "$tls/port" > "$work/https.stdout" 2> "$work/https.stderr" &
https_pid=$!
for _ in $(seq 1 100); do
  [ -s "$tls/port" ] && break
  kill -0 "$https_pid" 2>/dev/null || fail 'HTTPS fixture exited before readiness'
  sleep 0.1
done
[ -s "$tls/port" ] || fail 'HTTPS fixture readiness timeout'
port=$(cat "$tls/port")
case "$port" in *[!0-9]*|'') fail 'HTTPS fixture port grammar' ;; esac
url=https://localhost:$port/health

# CP-004: Python stdlib filesystem/JSON/subprocess/TLS.
started=$(monotonic_ns)
if python3 "$fixtures/python-tooling.py" "$tls/ca.crt" "$url" "$work" > "$work/cp004.json" 2> "$work/cp004.stderr"; then
  :
else
  status=$?
  bash "$fixtures/forward-public-stderr.sh" CP-004 "$work/cp004.stderr" || \
    fail 'CP-004 Python fixture stderr rejected'
  fail "CP-004 Python fixture exited $status"
fi
python3 - "$work/cp004.json" <<'PY' || fail 'CP-004 Python result contract'
import json, pathlib, sys
value=json.loads(pathlib.Path(sys.argv[1]).read_text())
assert value == {"filesystem":"PASS","json":"PASS","subprocess_exit":7,"tls":"PASS"}
PY
ended=$(monotonic_ns)
observation CP-004 filesystem PASS
observation CP-004 json PASS
observation CP-004 subprocess_exit 7
observation CP-004 tls PASS
test_record CP-004 "$started" "$ended"

# CP-005: curl CA success plus bad-CA and hostname negatives.
started=$(monotonic_ns)
curl --fail --silent --show-error --cacert "$tls/ca.crt" "$url" > "$work/cp005-body.json" || fail 'CP-005 trusted CA request'
[ "$(tr -d '\n' < "$work/cp005-body.json")" = '{"service":"osq-compat","status":"ok"}' ] || fail 'CP-005 response body'
if curl --fail --silent --show-error --cacert "$tls/wrong-ca.crt" "$url" > /dev/null 2> "$work/cp005-bad-ca.stderr"; then bad_ca_status=0; else bad_ca_status=$?; fi
[ "$bad_ca_status" -ne 0 ] || fail 'CP-005 wrong CA unexpectedly trusted'
if curl --fail --silent --show-error --cacert "$tls/ca.crt" "https://127.0.0.1:$port/health" > /dev/null 2> "$work/cp005-hostname.stderr"; then hostname_status=0; else hostname_status=$?; fi
[ "$hostname_status" -ne 0 ] || fail 'CP-005 hostname mismatch unexpectedly trusted'
ca_sha=$(sha256sum "$tls/ca.crt" | cut -d' ' -f1)
leaf_fingerprint=$(openssl x509 -in "$tls/server.crt" -noout -fingerprint -sha256 | cut -d= -f2 | tr -d ':' | tr '[:upper:]' '[:lower:]')
kill -TERM "$https_pid" 2>/dev/null || fail 'CP-005 HTTPS server stop'
if wait "$https_pid"; then https_status=0; else https_status=$?; fi
[ "$https_status" -eq 143 ] || [ "$https_status" -eq 0 ] || fail "CP-005 HTTPS server exit $https_status"
https_pid=
if pgrep -f "$fixtures/https_server.py" >/dev/null 2>&1; then fail 'CP-005 HTTPS process residue'; fi
ended=$(monotonic_ns)
observation CP-005 ca_sha256 "$ca_sha"
observation CP-005 leaf_sha256 "$leaf_fingerprint"
observation CP-005 bad_ca_exit "$bad_ca_status"
observation CP-005 hostname_exit "$hostname_status"
observation CP-005 https_process_residue 0
test_record CP-005 "$started" "$ended"

# CP-006: temporary pkg-config-described shared library, dynamic link and ELF inspection.
started=$(monotonic_ns)
native=$work/native
install -d -m 0700 "$native/bin" "$native/lib" "$native/pkgconfig"
gcc -fPIC -shared -Wl,-soname,libosqcompat.so.1 -I"$fixtures" \
  -o "$native/lib/libosqcompat.so.1" "$fixtures/libosqcompat.c" || fail 'CP-006 shared library compile'
ln -s libosqcompat.so.1 "$native/lib/libosqcompat.so"
sed -e "s|@PREFIX@|$native|g" -e "s|@INCLUDEDIR@|$fixtures|g" \
  "$fixtures/osq-compat.pc.in" > "$native/pkgconfig/osq-compat.pc"
pkg_version=$(PKG_CONFIG_PATH="$native/pkgconfig" pkg-config --modversion osq-compat) || fail 'CP-006 pkg-config version'
[ "$pkg_version" = 1.0.0 ] || fail 'CP-006 pkg-config version mismatch'
IFS=' ' read -r -a cflags <<< "$(PKG_CONFIG_PATH="$native/pkgconfig" pkg-config --cflags osq-compat)"
IFS=' ' read -r -a libraries <<< "$(PKG_CONFIG_PATH="$native/pkgconfig" pkg-config --libs osq-compat)"
IFS=$'\n\t'
gcc "${cflags[@]}" -o "$native/bin/osq-compat" "$fixtures/osq-compat.c" "${libraries[@]}" \
  -Wl,-rpath,'$ORIGIN/../lib' || fail 'CP-006 executable link'
readelf -h "$native/bin/osq-compat" > "$work/cp006-readelf-header.log"
readelf -l "$native/bin/osq-compat" > "$work/cp006-readelf-program.log"
readelf -d "$native/bin/osq-compat" > "$work/cp006-readelf-dynamic.log"
ldd "$native/bin/osq-compat" > "$work/cp006-ldd.log"
grep -F 'Machine:                           AArch64' "$work/cp006-readelf-header.log" >/dev/null || fail 'CP-006 AArch64 ELF'
grep -F '/lib/ld-linux-aarch64.so.1' "$work/cp006-readelf-program.log" >/dev/null || fail 'CP-006 interpreter'
grep -F 'Shared library: [libosqcompat.so.1]' "$work/cp006-readelf-dynamic.log" >/dev/null || fail 'CP-006 NEEDED entry'
grep -E 'RUNPATH.*\$ORIGIN/\.\./lib' "$work/cp006-readelf-dynamic.log" >/dev/null || fail 'CP-006 RUNPATH'
if grep -F 'not found' "$work/cp006-ldd.log" >/dev/null; then fail 'CP-006 unresolved library'; fi
program_output=$("$native/bin/osq-compat") || fail 'CP-006 program execution'
[ "$program_output" = 'osq-compat 42' ] || fail 'CP-006 output'
zlib_version=$(pkg-config --modversion zlib) || fail 'CP-006 zlib pkg-config version'
[ -n "$zlib_version" ] || fail 'CP-006 empty zlib version'
IFS=' ' read -r -a zlib_cflags <<< "$(pkg-config --cflags zlib)"
IFS=' ' read -r -a zlib_libraries <<< "$(pkg-config --libs zlib)"
IFS=$'\n\t'
gcc "${zlib_cflags[@]}" -o "$native/bin/osq-zlib-compat" "$fixtures/zlib-compat.c" "${zlib_libraries[@]}" || fail 'CP-006 zlib compile/link'
zlib_output=$("$native/bin/osq-zlib-compat") || fail 'CP-006 zlib execution'
[ "$zlib_output" = "$zlib_version" ] || fail 'CP-006 zlib header/runtime version mismatch'
if PKG_CONFIG_PATH="$native/pkgconfig" pkg-config --exists osq-compat-missing; then missing_pc_status=0; else missing_pc_status=$?; fi
[ "$missing_pc_status" -ne 0 ] || fail 'CP-006 missing pkg-config fixture unexpectedly resolved'
if gcc -o "$native/bin/link-must-fail" "$fixtures/link-fail.c" > /dev/null 2> "$work/cp006-link-negative.stderr"; then link_status=0; else link_status=$?; fi
[ "$link_status" -ne 0 ] || fail 'CP-006 unresolved symbol unexpectedly linked'
ended=$(monotonic_ns)
observation CP-006 pkg_config_version "$pkg_version"
observation CP-006 output "$program_output"
observation CP-006 zlib_version "$zlib_version"
observation CP-006 missing_pc_exit "$missing_pc_status"
observation CP-006 bad_link_exit "$link_status"
test_record CP-006 "$started" "$ended"

# CP-007: exact signed-repository ARM64 .deb installed through APT, executed and purged.
started=$(monotonic_ns)
if sudo -n /usr/lib/osq/osq-compat-root cp-007 > "$work/cp007.log" 2> "$work/cp007.stderr"; then :; else status=$?; fail "OSQ_E_G007_ROOT_HELPER_CONTRACT: cp-007 exited $status"; fi
require_pair "$work/cp007.log" cp007_package osq-upgrade-fixture
require_pair "$work/cp007.log" cp007_version 2.0.0-1
require_pair "$work/cp007.log" cp007_architecture arm64
require_pair "$work/cp007.log" cp007_output v2
require_pair "$work/cp007.log" cp007_removed yes
require_pair "$work/cp007.log" cp007_dpkg_audit_empty yes
cp007_sha=$(pair_value "$work/cp007.log" cp007_sha256) || fail 'CP-007 helper SHA'
case "$cp007_sha" in *[!0-9a-f]*|'') fail 'CP-007 SHA grammar' ;; esac
[ "${#cp007_sha}" -eq 64 ] || fail 'CP-007 SHA length'
ended=$(monotonic_ns)
observation CP-007 package osq-upgrade-fixture
observation CP-007 version 2.0.0-1
observation CP-007 architecture arm64
observation CP-007 sha256 "$cp007_sha"
test_record CP-007 "$started" "$ended"

# CP-008: multiple dependencies resolved only from the signed OS-Q file repository.
started=$(monotonic_ns)
if sudo -n /usr/lib/osq/osq-compat-root cp-008 > "$work/cp008.log" 2> "$work/cp008.stderr"; then :; else status=$?; fail "OSQ_E_G007_ROOT_HELPER_CONTRACT: cp-008 exited $status"; fi
require_pair "$work/cp008.log" cp008_output 'osq-multi-dep 1.0.0-1'
require_pair "$work/cp008.log" cp008_dependency_a 1.0.0-1
require_pair "$work/cp008.log" cp008_dependency_b 1.0.0-1
require_pair "$work/cp008.log" cp008_source_count 1
require_pair "$work/cp008.log" cp008_http_source_count 0
require_pair "$work/cp008.log" cp008_removed yes
require_pair "$work/cp008.log" cp008_dpkg_audit_empty yes
ended=$(monotonic_ns)
observation CP-008 dependency_a 1.0.0-1
observation CP-008 dependency_b 1.0.0-1
observation CP-008 source file:/run/osq/repo
test_record CP-008 "$started" "$ended"

# Host verifies this marker and removes the uploaded fixture directory separately.
printf 'OSQ_GUEST_CLEANUP|https_process_residue|0\n'
