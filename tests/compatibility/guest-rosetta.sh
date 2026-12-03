#!/usr/bin/env bash
set -Eeuo pipefail
IFS=$'\n\t'

fail() {
  printf 'OSQ_E_G007_ROSETTA_ASSERT: %s\n' "$*" >&2
  exit 1
}

cleanup() {
  rm -f /tmp/osq-g007-rosetta-static-header.log /tmp/osq-g007-rosetta-static-program.log \
    /tmp/osq-g007-rosetta-dynamic-header.log /tmp/osq-g007-rosetta-dynamic-program.log \
    /tmp/osq-g007-rosetta-dynamic-section.log /tmp/osq-g007-rosetta-static.out \
    /tmp/osq-g007-rosetta-static.stderr /tmp/osq-g007-rosetta-dynamic.out \
    /tmp/osq-g007-rosetta-dynamic.stderr /tmp/osq-g007-rosetta-fixtures.log
}
trap cleanup EXIT HUP INT TERM

if ( [ 1 -eq 2 ] || fail 'assertion self-test sentinel' ) >/dev/null 2>&1; then
  fail 'assertion self-test accepted a false condition'
fi

monotonic_ns() {
  python3 -c 'import time; print(time.monotonic_ns())'
}

observation() {
  local key=$1 value=$2
  case "$key$value" in
    *'|'*|*$'\n'*) fail "unsafe CP-009 observation: $key" ;;
  esac
  printf 'OSQ_OBS|CP-009|%s|%s\n' "$key" "$value"
}

record() {
  local started=$1 ended=$2 status=$3 result=$4 reason=${5:-}
  if [ -n "$reason" ]; then
    printf 'OSQ_TEST|CP-009|guest_boot_monotonic|%s|%s|%s|%s|%s\n' "$started" "$ended" "$status" "$result" "$reason"
  else
    printf 'OSQ_TEST|CP-009|guest_boot_monotonic|%s|%s|%s|%s\n' "$started" "$ended" "$status" "$result"
  fi
}

started=$(monotonic_ns)
static_result=SKIP
dynamic_result=SKIP

skip_activation() {
  local detail=$1 ended
  ended=$(monotonic_ns)
  observation host_availability installed
  observation guest_activation incomplete
  observation static_result "$static_result"
  observation dynamic_result "$dynamic_result"
  observation activation_detail "$detail"
  record "$started" "$ended" 77 SKIP GUEST_ACTIVATION_INCOMPLETE
  exit 77
}

fixture_failure() {
  local detail=$1 ended
  ended=$(monotonic_ns)
  observation host_availability installed
  observation guest_activation ready
  observation static_result "$static_result"
  observation dynamic_result "$dynamic_result"
  observation fixture_failure "$detail"
  record "$started" "$ended" 65 FAIL
  exit 65
}

case " $(cat /proc/cmdline) " in
  *' osq.rosetta=1 '*) ;;
  *) skip_activation missing-kernel-opt-in ;;
esac

service=osq-rosetta.service
service_state=$(systemctl is-active "$service" 2>/dev/null || true)
[ "$service_state" = active ] || skip_activation service-not-active

mount_record=$(findmnt -rn -o SOURCE,FSTYPE,OPTIONS /run/osq/rosetta 2>/dev/null || true)
[ -n "$mount_record" ] || skip_activation mount-missing
mount_source=$(printf '%s\n' "$mount_record" | awk '{print $1}')
mount_type=$(printf '%s\n' "$mount_record" | awk '{print $2}')
mount_options=$(printf '%s\n' "$mount_record" | awk '{print $3}')
[ "$mount_source" = osq-rosetta ] && [ "$mount_type" = virtiofs ] || skip_activation mount-identity-mismatch
case ",$mount_options," in *,ro,*) ;; *) skip_activation mount-not-read-only ;; esac

binfmt=/proc/sys/fs/binfmt_misc/rosetta
[ -f "$binfmt" ] && [ ! -L "$binfmt" ] || skip_activation binfmt-missing
grep -Fx enabled "$binfmt" >/dev/null || skip_activation binfmt-disabled
grep -Fx 'interpreter /run/osq/rosetta/rosetta' "$binfmt" >/dev/null || skip_activation binfmt-interpreter-mismatch
magic=$(awk '$1 == "magic" {print $2}' "$binfmt")
mask=$(awk '$1 == "mask" {print $2}' "$binfmt")
flags=$(awk '$1 == "flags:" {print $2}' "$binfmt")
[ "$magic" = 7f454c4602010100000000000000000002003e00 ] || skip_activation binfmt-magic-mismatch
[ "$mask" = fffffffffffefe00fffffffffffffffffeffffff ] || skip_activation binfmt-mask-mismatch
[ "$flags" = POCF ] || skip_activation binfmt-flags-mismatch

fixture_root=/usr/lib/osq/compat/x86_64
static=$fixture_root/static/busybox
dynamic=$fixture_root/dynamic/bin/hello
loader=$fixture_root/dynamic/lib/ld-linux-x86-64.so.2
dynamic_lib=$fixture_root/dynamic/lib/libc.so.6
fixture_lock=/usr/share/doc/osq-compat-fixtures/fixture-lock.txt
fixture_provenance=/usr/share/doc/osq-compat-fixtures/provenance.json
[ -x "$static" ] || fixture_failure static-fixture-missing
[ -x "$dynamic" ] || fixture_failure dynamic-fixture-missing
[ -x "$loader" ] || fixture_failure dynamic-loader-missing
[ -x "$dynamic_lib" ] || fixture_failure dynamic-libc-missing
[ -f "$fixture_lock" ] && [ ! -L "$fixture_lock" ] || fixture_failure fixture-lock-missing
[ -f "$fixture_provenance" ] && [ ! -L "$fixture_provenance" ] || fixture_failure fixture-provenance-missing
python3 - "$fixture_root" "$fixture_lock" "$fixture_provenance" > /tmp/osq-g007-rosetta-fixtures.log <<'PY' || fixture_failure fixture-provenance-invalid
import hashlib, json, pathlib, sys
root, lock_path, provenance_path = map(pathlib.Path, sys.argv[1:])
expected_paths = {
    "static/busybox",
    "dynamic/bin/hello",
    "dynamic/lib/ld-linux-x86-64.so.2",
    "dynamic/lib/libc.so.6",
}
payloads = {}
package_rows = []
for line in lock_path.read_text(encoding="utf-8").splitlines():
    fields = line.split("|")
    if len(fields) == 2:
        payloads[fields[0]] = fields[1]
    elif len(fields) == 4:
        package_rows.append(fields)
    else:
        raise SystemExit("malformed fixture lock")
if set(payloads) != expected_paths:
    raise SystemExit("fixture payload set mismatch")
if {row[0] for row in package_rows} != {"busybox-static", "hello", "libc6"}:
    raise SystemExit("fixture package set mismatch")
if any(row[2] != "amd64" for row in package_rows):
    raise SystemExit("fixture package architecture mismatch")
if any(len(row[3]) != 64 or any(character not in "0123456789abcdef" for character in row[3]) for row in package_rows):
    raise SystemExit("fixture package digest mismatch")
for relative, expected in payloads.items():
    actual = hashlib.sha256((root / relative).read_bytes()).hexdigest()
    if actual != expected:
        raise SystemExit(f"payload digest mismatch: {relative}")
provenance = json.loads(provenance_path.read_text(encoding="utf-8"))
if provenance.get("payloads") != payloads:
    raise SystemExit("fixture provenance mismatch")
for key in ("inrelease_sha256", "release_sha256", "packages_amd64_sha256"):
    value = provenance.get(key, "")
    if len(value) != 64 or any(character not in "0123456789abcdef" for character in value):
        raise SystemExit("fixture provenance digest mismatch")
if not provenance.get("snapshot", "").startswith("https://snapshot.debian.org/archive/debian/"):
    raise SystemExit("fixture provenance snapshot mismatch")
provenance_packages = provenance.get("packages", [])
if len(provenance_packages) != 3:
    raise SystemExit("fixture provenance package cardinality mismatch")
provenance_identities = {
    (row.get("name"), row.get("version"), row.get("architecture"), row.get("deb_sha256"))
    for row in provenance_packages
}
if provenance_identities != {tuple(row) for row in package_rows}:
    raise SystemExit("fixture provenance package identity mismatch")
if any(not row.get("verification_result") or not row.get("upstream_uri", "").startswith(provenance["snapshot"])
       or not row.get("source_package") for row in provenance_packages):
    raise SystemExit("fixture provenance package row mismatch")
def digest(path): return hashlib.sha256(path.read_bytes()).hexdigest()
print("fixture_lock_sha256=" + digest(lock_path))
print("fixture_provenance_sha256=" + digest(provenance_path))
PY
readelf -h "$static" > /tmp/osq-g007-rosetta-static-header.log || fixture_failure static-readelf-failed
readelf -l "$static" > /tmp/osq-g007-rosetta-static-program.log || fixture_failure static-program-header-failed
readelf -h "$dynamic" > /tmp/osq-g007-rosetta-dynamic-header.log || fixture_failure dynamic-readelf-failed
readelf -l "$dynamic" > /tmp/osq-g007-rosetta-dynamic-program.log || fixture_failure dynamic-program-header-failed
readelf -d "$dynamic" > /tmp/osq-g007-rosetta-dynamic-section.log || fixture_failure dynamic-section-failed
grep -F 'Machine:                           Advanced Micro Devices X86-64' /tmp/osq-g007-rosetta-static-header.log >/dev/null || fixture_failure static-architecture-mismatch
grep -F 'Machine:                           Advanced Micro Devices X86-64' /tmp/osq-g007-rosetta-dynamic-header.log >/dev/null || fixture_failure dynamic-architecture-mismatch
if grep -F 'Requesting program interpreter' /tmp/osq-g007-rosetta-static-program.log >/dev/null; then fixture_failure static-fixture-not-static; fi
interpreter=$(awk '/Requesting program interpreter/ { value=$NF; gsub(/[][]/, "", value); print value; exit }' /tmp/osq-g007-rosetta-dynamic-program.log)
[ "$interpreter" = /lib64/ld-linux-x86-64.so.2 ] || fixture_failure dynamic-interpreter-contract-mismatch
grep -F 'Shared library:' /tmp/osq-g007-rosetta-dynamic-section.log >/dev/null || fixture_failure dynamic-needed-hierarchy-missing

if "$static" sh -c 'printf "osq-x86_64-static PASS\n"' > /tmp/osq-g007-rosetta-static.out 2> /tmp/osq-g007-rosetta-static.stderr; then static_status=0; else static_status=$?; fi
if [ "$static_status" -ne 0 ]; then
  ended=$(monotonic_ns)
  observation host_availability installed
  observation guest_activation ready
  observation static_result FAIL
  observation dynamic_result SKIP
  observation static_exit "$static_status"
  record "$started" "$ended" "$static_status" FAIL
  exit "$static_status"
fi
static_output=$(cat /tmp/osq-g007-rosetta-static.out)
[ "$static_output" = 'osq-x86_64-static PASS' ] || fixture_failure static-output-mismatch
static_result=PASS

if "$loader" --library-path "$fixture_root/dynamic/lib" "$dynamic" > /tmp/osq-g007-rosetta-dynamic.out 2> /tmp/osq-g007-rosetta-dynamic.stderr; then dynamic_status=0; else dynamic_status=$?; fi
if [ "$dynamic_status" -ne 0 ]; then
  ended=$(monotonic_ns)
  observation host_availability installed
  observation guest_activation ready
  observation static_result PASS
  observation dynamic_result FAIL
  observation dynamic_exit "$dynamic_status"
  record "$started" "$ended" "$dynamic_status" FAIL
  exit "$dynamic_status"
fi
dynamic_output=$(cat /tmp/osq-g007-rosetta-dynamic.out)
[ "$dynamic_output" = 'Hello, world!' ] || fixture_failure dynamic-output-mismatch
dynamic_result=PASS

fixture_lock_sha=$(awk -F= '$1 == "fixture_lock_sha256" {print $2}' /tmp/osq-g007-rosetta-fixtures.log)
fixture_provenance_sha=$(awk -F= '$1 == "fixture_provenance_sha256" {print $2}' /tmp/osq-g007-rosetta-fixtures.log)

ended=$(monotonic_ns)
observation host_availability installed
observation guest_activation ready
observation share_tag osq-rosetta
observation mount_type "$mount_type"
observation binfmt_interpreter /run/osq/rosetta/rosetta
observation binfmt_magic "$magic"
observation binfmt_mask "$mask"
observation binfmt_flags "$flags"
observation dynamic_interpreter "$interpreter"
observation fixture_lock_sha256 "$fixture_lock_sha"
observation fixture_provenance_sha256 "$fixture_provenance_sha"
observation static_result PASS
observation dynamic_result PASS
record "$started" "$ended" 0 PASS
