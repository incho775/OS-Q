#!/usr/bin/env bash
set -Eeuo pipefail
IFS=$'\n\t'

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)
temporary=$(mktemp -d "${TMPDIR:-/tmp}/osq-adopt-lock-test.XXXXXX")

fail() {
  printf 'OSQ_E_ADOPT_LOCK_SELFTEST: %s\n' "$*" >&2
  exit 1
}

cleanup() { rm -rf "$temporary"; }
trap cleanup EXIT HUP INT TERM

fixture=$temporary/fixture
mkdir -p "$fixture/scripts/repo" "$fixture/config" "$fixture/out/secrets" "$fixture/out/reports"
chmod 0755 "$fixture" "$fixture/scripts" "$fixture/scripts/repo" "$fixture/config" "$fixture/out" "$fixture/out/reports"
chmod 0700 "$fixture/out/secrets"
cp "$repo_root/scripts/repo/adopt-lock.sh" "$fixture/scripts/repo/adopt-lock.sh"
cp "$repo_root/config/versions.lock" "$fixture/config/versions.lock"
chmod 0644 "$fixture/config/versions.lock"
helper=$fixture/scripts/repo/adopt-lock.sh
lock=$fixture/config/versions.lock
fingerprint_file=$fixture/out/secrets/osq-repo-key-fingerprint.txt
sha_file=$fixture/out/keyring-sha256.txt
signing_fingerprint=$fixture/out/signing-fingerprint.txt
fingerprint=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
wrong_fingerprint=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB
keyring_sha=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
wrong_sha=cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc

lock_hash() { shasum -a 256 "$lock" | awk '{print $1}'; }
assert_lock_hash() { [ "$(lock_hash)" = "$1" ] || fail "$2 mutated lock"; }
must_fail_unchanged() {
  local label=$1 before
  shift
  before=$(lock_hash)
  if "$@" > "$temporary/$label.stdout" 2> "$temporary/$label.stderr"; then
    fail "$label unexpectedly passed"
  fi
  assert_lock_hash "$before" "$label"
}

printf '%s\n' "$fingerprint" > "$fingerprint_file"
chmod 0600 "$fingerprint_file"

must_fail_unchanged extra-arg bash "$helper" fingerprint --confirm "$fingerprint" extra
must_fail_unchanged wrong-confirm bash "$helper" fingerprint --confirm "$wrong_fingerprint"
must_fail_unchanged path-override env OSQ_REPO_LOCK_FILE="$temporary/unauthorized.lock" \
  bash "$helper" fingerprint --confirm "$fingerprint"

mv "$fingerprint_file" "$temporary/fingerprint.saved"
must_fail_unchanged missing-source bash "$helper" fingerprint --confirm "$fingerprint"
mv "$temporary/fingerprint.saved" "$fingerprint_file"
chmod 0600 "$fingerprint_file"

printf '%s\n' lowercase-not-authorized > "$fingerprint_file"
must_fail_unchanged invalid-value bash "$helper" fingerprint --confirm lowercase-not-authorized
printf '%s\n' "$fingerprint" > "$fingerprint_file"
chmod 0644 "$fingerprint_file"
must_fail_unchanged source-mode bash "$helper" fingerprint --confirm "$fingerprint"
chmod 0600 "$fingerprint_file"

mv "$fingerprint_file" "$temporary/fingerprint.regular"
ln -s "$temporary/fingerprint.regular" "$fingerprint_file"
must_fail_unchanged source-symlink bash "$helper" fingerprint --confirm "$fingerprint"
rm "$fingerprint_file"
mv "$temporary/fingerprint.regular" "$fingerprint_file"
chmod 0600 "$fingerprint_file"

cp "$lock" "$temporary/lock.clean"
printf 'OSQ_REPO_KEY_FINGERPRINT=%s\n' "$fingerprint" >> "$lock"
must_fail_unchanged duplicate-key bash "$helper" fingerprint --confirm "$fingerprint"
cp "$temporary/lock.clean" "$lock"
chmod 0644 "$lock"

sed 's/^OSQ_REPO_KEY_FINGERPRINT=.*/OSQ_REPO_KEY_FINGERPRINT=NOT-A-FINGERPRINT/' \
  "$lock" > "$temporary/lock.invalid-value"
mv "$temporary/lock.invalid-value" "$lock"
chmod 0644 "$lock"
must_fail_unchanged locked-value bash "$helper" fingerprint --confirm "$fingerprint"
cp "$temporary/lock.clean" "$lock"
chmod 0644 "$lock"

chmod 0600 "$lock"
must_fail_unchanged lock-mode bash "$helper" fingerprint --confirm "$fingerprint"
chmod 0644 "$lock"
mv "$lock" "$temporary/lock.regular"
ln -s "$temporary/lock.regular" "$lock"
lock_symlink_before=$(shasum -a 256 "$temporary/lock.regular" | awk '{print $1}')
if bash "$helper" fingerprint --confirm "$fingerprint" \
  > "$temporary/lock-symlink.stdout" 2> "$temporary/lock-symlink.stderr"; then
  fail 'lock symlink unexpectedly passed'
fi
[ "$(shasum -a 256 "$temporary/lock.regular" | awk '{print $1}')" = "$lock_symlink_before" ] || \
  fail 'lock symlink mutated its target'
rm "$lock"
mv "$temporary/lock.regular" "$lock"
chmod 0644 "$lock"

private_label=$(printf '%s %s' PRIVATE KEY)
private_header=$(printf '%s%s %s%s' '-----' BEGIN "$private_label" '-----')
private_payload=DO_NOT_LEAK_ADOPTION_PRIVATE_SENTINEL
printf '%s\n%s\n' "$private_header" "$private_payload" > "$fixture/out/secrets/osq-repo-signing-private.asc"
chmod 0600 "$fixture/out/secrets/osq-repo-signing-private.asc"

awk -v value="$fingerprint" '
  /^OSQ_REPO_KEY_FINGERPRINT=/ { print "OSQ_REPO_KEY_FINGERPRINT=" value; next }
  { print }
' "$lock" > "$temporary/fingerprint.expected-lock"
expected_fingerprint_hash=$(shasum -a 256 "$temporary/fingerprint.expected-lock" | awk '{print $1}')
blocked_receipt=$fixture/out/reports/repo-lock-adoption-fingerprint-$expected_fingerprint_hash.json
ln -s "$temporary/missing-receipt-target" "$blocked_receipt"
must_fail_unchanged receipt-symlink bash "$helper" fingerprint --confirm "$fingerprint"
rm "$blocked_receipt"

fingerprint_before=$(lock_hash)
bash "$helper" fingerprint --confirm "$fingerprint" \
  > "$temporary/fingerprint.stdout" 2> "$temporary/fingerprint.stderr" || fail 'fingerprint adoption'
fingerprint_after=$(lock_hash)
[ "$fingerprint_before" != "$fingerprint_after" ] || fail 'fingerprint lock hash did not change'
[ "$(awk -F= '$1 == "OSQ_REPO_KEY_FINGERPRINT" { print $2 }' "$lock")" = "$fingerprint" ] || \
  fail 'fingerprint target value'
awk '$0 !~ /^OSQ_REPO_KEY_FINGERPRINT=/' "$temporary/lock.clean" > "$temporary/non-target.before"
awk '$0 !~ /^OSQ_REPO_KEY_FINGERPRINT=/' "$lock" > "$temporary/non-target.after"
cmp -s "$temporary/non-target.before" "$temporary/non-target.after" || fail 'fingerprint changed a non-target line'
fingerprint_receipt=$(find "$fixture/out/reports" -type f -name 'repo-lock-adoption-fingerprint-*.json' -print)
[ -n "$fingerprint_receipt" ] && [ ! -L "$fingerprint_receipt" ] || fail 'fingerprint receipt'

printf '%s\n' "$keyring_sha" > "$sha_file"
printf '%s\n' "$wrong_fingerprint" > "$signing_fingerprint"
chmod 0644 "$sha_file" "$signing_fingerprint"
must_fail_unchanged unbound-refresh bash "$helper" keyring-sha256 --confirm "$keyring_sha"
printf '%s\n' "$fingerprint" > "$signing_fingerprint"
must_fail_unchanged wrong-sha-confirm bash "$helper" keyring-sha256 --confirm "$wrong_sha"

sha_before=$(lock_hash)
cp "$lock" "$temporary/sha.clean"
bash "$helper" keyring-sha256 --confirm "$keyring_sha" \
  > "$temporary/sha.stdout" 2> "$temporary/sha.stderr" || fail 'keyring SHA adoption'
sha_after=$(lock_hash)
[ "$sha_before" != "$sha_after" ] || fail 'keyring SHA lock hash did not change'
[ "$(awk -F= '$1 == "OSQ_REPO_KEYRING_SHA256" { print $2 }' "$lock")" = "$keyring_sha" ] || \
  fail 'keyring SHA target value'
awk '$0 !~ /^OSQ_REPO_KEYRING_SHA256=/' "$temporary/sha.clean" > "$temporary/sha-non-target.before"
awk '$0 !~ /^OSQ_REPO_KEYRING_SHA256=/' "$lock" > "$temporary/sha-non-target.after"
cmp -s "$temporary/sha-non-target.before" "$temporary/sha-non-target.after" || fail 'SHA changed a non-target line'
sha_receipt=$(find "$fixture/out/reports" -type f -name 'repo-lock-adoption-keyring-sha256-*.json' -print)
[ -n "$sha_receipt" ] && [ ! -L "$sha_receipt" ] || fail 'SHA receipt'

python3 - "$fingerprint_receipt" "$sha_receipt" "$fingerprint_before" "$fingerprint_after" \
  "$sha_before" "$sha_after" "$fingerprint" "$keyring_sha" <<'PY'
import json
import pathlib
import sys

fingerprint_path, sha_path, fp_before, fp_after, sha_before, sha_after, fingerprint, keyring_sha = sys.argv[1:]
fingerprint_receipt = json.loads(pathlib.Path(fingerprint_path).read_text(encoding="utf-8"))
sha_receipt = json.loads(pathlib.Path(sha_path).read_text(encoding="utf-8"))
expected_keys = {
    "action", "after_lock_sha256", "before_lock_sha256", "key", "lock_path",
    "result", "reviewed_value", "schema_version", "source_path",
}
assert set(fingerprint_receipt) == expected_keys
assert set(sha_receipt) == expected_keys
assert fingerprint_receipt == {
    "action": "fingerprint", "after_lock_sha256": fp_after,
    "before_lock_sha256": fp_before, "key": "OSQ_REPO_KEY_FINGERPRINT",
    "lock_path": "config/versions.lock", "result": "PASS",
    "reviewed_value": fingerprint, "schema_version": 1,
    "source_path": "out/secrets/osq-repo-key-fingerprint.txt",
}
assert sha_receipt == {
    "action": "keyring-sha256", "after_lock_sha256": sha_after,
    "before_lock_sha256": sha_before, "key": "OSQ_REPO_KEYRING_SHA256",
    "lock_path": "config/versions.lock", "result": "PASS",
    "reviewed_value": keyring_sha, "schema_version": 1,
    "source_path": "out/keyring-sha256.txt",
}
PY

for path in "$temporary"/*.stdout "$temporary"/*.stderr "$fixture/out/reports"/*.json; do
  if grep -F "$private_payload" "$path" >/dev/null; then
    fail 'private payload leaked into adoption output or receipt'
  fi
done

[ -z "$(find "$fixture/config" -maxdepth 1 -name '.versions.lock.adopt.*' -print -quit)" ] || \
  fail 'atomic lock temporary residue'
printf 'OSQ: repository lock adoption hostile self-test PASS\n'
