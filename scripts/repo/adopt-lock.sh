#!/usr/bin/env bash
set -Eeuo pipefail
IFS=$'\n\t'

fail() {
  printf 'OSQ_E_REPO_LOCK_ADOPTION: %s\n' "$*" >&2
  exit 65
}

mode_of() {
  stat -f '%Lp' "$1"
}

require_directory() {
  local path=$1 expected_modes=$2 mode
  [ -d "$path" ] && [ ! -L "$path" ] || fail 'required directory is missing or unsafe'
  mode=$(mode_of "$path") || fail 'required directory mode is unreadable'
  case ":$expected_modes:" in *":$mode:"*) ;; *) fail 'required directory mode is unsafe' ;; esac
}

require_file() {
  local path=$1 expected_mode=$2 mode
  [ -f "$path" ] && [ ! -L "$path" ] || fail 'required public input is missing or unsafe'
  mode=$(mode_of "$path") || fail 'required public input mode is unreadable'
  [ "$mode" = "$expected_mode" ] || fail 'required public input mode is unsafe'
}

read_exact_line() {
  local path=$1 value
  IFS= read -r value < "$path" || fail 'public input must end with one newline'
  printf '%s\n' "$value" | cmp -s - "$path" || fail 'public input must contain exactly one line'
  printf '%s\n' "$value"
}

parse_lock_keys() {
  local path=$1 destination=$2
  awk -F= '
    /^#[^\r\n]*$/ || /^$/ { next }
    $0 !~ /^[A-Z][A-Z0-9_]*=[^=[:space:]]+$/ { exit 2 }
    seen[$1]++ { exit 3 }
    { print $1 }
  ' "$path" > "$destination" || fail 'lock grammar or duplicate-key contract'
  [ -s "$destination" ] || fail 'lock key set is empty'
  [ "$(tail -c 1 "$path" | wc -l | tr -d '[:space:]')" = 1 ] || fail 'lock must end with one newline'
}

case "${OSQ_REPO_LOCK_FILE+x}:${OSQ_REPO_ADOPTION_ROOT+x}:${OSQ_REPO_ADOPTION_SOURCE+x}:${OSQ_REPO_ADOPTION_RECEIPT+x}" in
  :::) ;;
  *) fail 'path overrides are not authorized' ;;
esac

[ "$#" -eq 3 ] || fail 'usage: adopt-lock.sh fingerprint|keyring-sha256 --confirm REVIEWED_VALUE'
action=$1
[ "$2" = --confirm ] || fail 'explicit --confirm is required'
confirmed=$3

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)
lock=$repo_root/config/versions.lock
out=$repo_root/out
reports=$out/reports
signing_fingerprint=$out/signing-fingerprint.txt

case "$action" in
  fingerprint)
    target_key=OSQ_REPO_KEY_FINGERPRINT
    source=$out/secrets/osq-repo-key-fingerprint.txt
    source_relative=out/secrets/osq-repo-key-fingerprint.txt
    source_mode=600
    value_pattern='^[0-9A-F]{40}$'
    ;;
  keyring-sha256)
    target_key=OSQ_REPO_KEYRING_SHA256
    source=$out/keyring-sha256.txt
    source_relative=out/keyring-sha256.txt
    source_mode=644
    value_pattern='^[0-9a-f]{64}$'
    ;;
  *) fail 'unknown adoption action' ;;
esac

for command in awk cat chmod cmp grep mkdir mktemp mv rm shasum stat tail tr wc; do
  command -v "$command" >/dev/null 2>&1 || fail 'required command is unavailable'
done

require_directory "$repo_root/config" 755
require_file "$lock" 644
require_directory "$out" '700:755'
if [ "$action" = fingerprint ]; then
  require_directory "$out/secrets" 700
fi
require_file "$source" "$source_mode"

source_value=$(read_exact_line "$source")
printf '%s\n' "$source_value" | grep -E "$value_pattern" >/dev/null 2>&1 || fail 'public source value grammar'
[ "$confirmed" = "$source_value" ] || fail 'reviewed value does not match the generated public source'

temporary_lock=
temporary_receipt=
temporary=$(mktemp -d "$repo_root/config/.repo-lock-adoption.XXXXXX")
cleanup() {
  [ -z "$temporary_lock" ] || rm -f "$temporary_lock"
  [ -z "$temporary_receipt" ] || rm -f "$temporary_receipt"
  rm -rf "$temporary"
}
trap cleanup EXIT HUP INT TERM

before_keys=$temporary/before.keys
after_keys=$temporary/after.keys
before_masked=$temporary/before.masked
after_masked=$temporary/after.masked
parse_lock_keys "$lock" "$before_keys"
[ "$(awk -v key="$target_key" '$0 == key { count++ } END { print count + 0 }' "$before_keys")" = 1 ] || \
  fail 'target lock key cardinality'
current_value=$(awk -F= -v key="$target_key" '$1 == key { print substr($0, index($0, "=") + 1) }' "$lock")
printf '%s\n' "$current_value" | grep -E "$value_pattern" >/dev/null 2>&1 || fail 'locked target value grammar'
[ "$current_value" != "$source_value" ] || fail 'reviewed value is already adopted'

if [ "$action" = keyring-sha256 ]; then
  require_file "$signing_fingerprint" 644
  refresh_fingerprint=$(read_exact_line "$signing_fingerprint")
  printf '%s\n' "$refresh_fingerprint" | grep -E '^[0-9A-F]{40}$' >/dev/null 2>&1 || \
    fail 'refresh signing fingerprint grammar'
  locked_fingerprint=$(awk -F= '$1 == "OSQ_REPO_KEY_FINGERPRINT" { print substr($0, index($0, "=") + 1); count++ } END { if (count != 1) exit 1 }' "$lock") || \
    fail 'locked signing fingerprint cardinality'
  [ "$refresh_fingerprint" = "$locked_fingerprint" ] || fail 'refresh output is not bound to the adopted signing fingerprint'
fi

before_hash=$(shasum -a 256 "$lock" | awk '{print $1}')
temporary_lock=$(mktemp "$repo_root/config/.versions.lock.adopt.XXXXXX")
awk -v key="$target_key" -v value="$source_value" '
  index($0, key "=") == 1 { print key "=" value; next }
  { print }
' "$lock" > "$temporary_lock" || fail 'lock candidate generation'
chmod 0644 "$temporary_lock"
parse_lock_keys "$temporary_lock" "$after_keys"
cmp -s "$before_keys" "$after_keys" || fail 'lock key set or order changed'
awk -v key="$target_key" 'index($0, key "=") == 1 { print key "=<REVIEWED>"; next } { print }' \
  "$lock" > "$before_masked"
awk -v key="$target_key" 'index($0, key "=") == 1 { print key "=<REVIEWED>"; next } { print }' \
  "$temporary_lock" > "$after_masked"
cmp -s "$before_masked" "$after_masked" || fail 'a non-target lock byte changed'
[ "$(awk -F= -v key="$target_key" -v value="$source_value" '$1 == key && $2 == value { count++ } END { print count + 0 }' "$temporary_lock")" = 1 ] || \
  fail 'lock candidate target value'
after_hash=$(shasum -a 256 "$temporary_lock" | awk '{print $1}')
[ "$before_hash" != "$after_hash" ] || fail 'lock candidate did not change'

if [ -e "$reports" ] || [ -L "$reports" ]; then
  require_directory "$reports" '700:755'
else
  mkdir -m 0755 "$reports" || fail 'receipt directory creation'
fi
receipt=$reports/repo-lock-adoption-$action-$after_hash.json
[ ! -e "$receipt" ] && [ ! -L "$receipt" ] || fail 'receipt path already exists or is unsafe'
temporary_receipt=$(mktemp "$reports/.repo-lock-adoption.XXXXXX")
chmod 0644 "$temporary_receipt"
cat > "$temporary_receipt" <<EOF
{
  "action": "$action",
  "after_lock_sha256": "$after_hash",
  "before_lock_sha256": "$before_hash",
  "key": "$target_key",
  "lock_path": "config/versions.lock",
  "result": "PASS",
  "reviewed_value": "$source_value",
  "schema_version": 1,
  "source_path": "$source_relative"
}
EOF

mv "$temporary_lock" "$lock"
temporary_lock=
[ "$(mode_of "$lock")" = 644 ] || fail 'adopted lock mode changed'
[ "$(shasum -a 256 "$lock" | awk '{print $1}')" = "$after_hash" ] || fail 'adopted lock hash mismatch'
mv "$temporary_receipt" "$receipt"
temporary_receipt=
printf 'OSQ: adopted %s; public receipt %s\n' "$target_key" "${receipt#$repo_root/}"
