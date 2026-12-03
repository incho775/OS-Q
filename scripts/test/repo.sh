#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)
builder_exec=$repo_root/scripts/builder/exec.sh
lock=$repo_root/config/versions.lock
value() { awk -F= -v key="$1" '$1==key {print substr($0, index($0, "=") + 1)}' "$lock"; }
fail() { printf 'OSQ_E_REPO_TEST_ASSERT: %s\n' "$*" >&2; exit 1; }
if ( [[ 1 -eq 2 ]] || fail 'assertion self-test sentinel' ) >/dev/null 2>&1; then
  fail 'assertion self-test accepted a false condition'
fi
temporary=$(mktemp -d "${TMPDIR:-/tmp}/osq-repo-test.XXXXXX")
trap 'rm -rf "$temporary"' EXIT

bash "$repo_root/scripts/repo/build.sh" > "$temporary/build-one.log"
(cd "$repo_root/out" && find repository repository-v1 repository-v2 -type f -print0 | sort -z | xargs -0 shasum -a 256) > "$temporary/hashes-one"
bash "$repo_root/scripts/repo/build.sh" > "$temporary/build-two.log"
(cd "$repo_root/out" && find repository repository-v1 repository-v2 -type f -print0 | sort -z | xargs -0 shasum -a 256) > "$temporary/hashes-two"
cmp "$temporary/hashes-one" "$temporary/hashes-two"

expected_path=$(cat "$repo_root/out/contracts/osq-repo-keyring-path.txt")
[[ "$expected_path" == "pool/main/o/osq-repo-keyring/osq-repo-keyring_$(value OSQ_REPO_KEYRING_VERSION)_$(value OSQ_REPO_KEYRING_ARCHITECTURE).deb" ]] || fail 'keyring package path'
[[ $(shasum -a 256 "$repo_root/out/repository/$expected_path" | awk '{print $1}') == "$(value OSQ_REPO_KEYRING_SHA256)" ]] || fail 'keyring package digest'
[[ $(cat "$repo_root/out/signing-fingerprint.txt") == "$(value OSQ_REPO_KEY_FINGERPRINT)" ]] || fail 'signing fingerprint'
for version in v1 v2; do
  diff -qr "$repo_root/out/repository-$version" "$repo_root/out/repository/compat/$version" >/dev/null || \
    fail "embedded compatibility repository $version"
done
[[ $(find "$repo_root/out/repository/pool/main/o/osq-upgrade-fixture" -type f -name '*.deb' | wc -l | tr -d ' ') == 2 ]] || \
  fail 'current repository must index both exact upgrade fixture versions'

bad_lock=$temporary/unpinned.lock
sed 's/^OSQ_FIXTURE_V2_VERSION=.*/OSQ_FIXTURE_V2_VERSION=latest/' "$lock" > "$bad_lock"
if OSQ_REPO_LOCK_FILE="$bad_lock" bash "$repo_root/scripts/repo/build.sh" > "$temporary/unpinned.log" 2>&1; then
  printf 'NG-005 expected unpinned input failure\n' >&2
  exit 1
fi
grep -E 'OSQ_E_|latest' "$temporary/unpinned.log" >/dev/null

remote=/var/tmp/osq-repository-tests
"$builder_exec" sudo rm -rf "$remote"
"$builder_exec" mkdir -m 700 "$remote"
COPYFILE_DISABLE=1 tar --no-xattrs -cf - -C "$repo_root/out" repository repository-v1 repository-v2 signing-epoch.txt \
  -C "$repo_root" scripts/test/repo-guest.sh | "$builder_exec" tar -xf - -C "$remote"
"$builder_exec" sudo bash "$remote/scripts/test/repo-guest.sh" "$remote" \
  "$(value OSQ_REPO_KEY_FINGERPRINT)" "$(value OSQ_REPO_SIGNING_EPOCH)" \
  "$(value CODEX_ASSET_URL)" "$(value CODEX_ASSET_SHA256)" \
  "$(value AGY_ASSET_URL)" "$(value AGY_ASSET_SHA256)"
mkdir -p "$repo_root/out/logs" "$repo_root/out/reports"
"$builder_exec" cat "$remote/repository-tests.log" > "$repo_root/out/logs/g003-repository-tests.log"
cp "$temporary/build-one.log" "$repo_root/out/logs/g003-build-one.log"
cp "$temporary/build-two.log" "$repo_root/out/logs/g003-build-two.log"
cp "$temporary/hashes-two" "$repo_root/out/logs/g003-repository-hashes.txt"

if secret_findings=$(bash "$repo_root/scripts/test/private-key-scan.sh" tree "$repo_root"); then
  :
else
  secret_scan_status=$?
  fail "repository secret scan failed closed with status $secret_scan_status"
fi
[[ "$secret_findings" == 0 ]] || fail 'repository secret scan'
python3 - "$repo_root/out/reports/g003-repository-evidence.json" "$repo_root/out/logs/g003-repository-hashes.txt" \
  "$(value OSQ_REPO_KEY_FINGERPRINT)" "$(value OSQ_REPO_SIGNING_EPOCH)" <<'PY'
import json, pathlib, sys
destination, hashes, fingerprint, epoch = sys.argv[1:]
records = []
for line in pathlib.Path(hashes).read_text().splitlines():
    digest, path = line.split(None, 1)
    records.append({"path": path, "sha256": digest})
value = {
    "schema_version": 1,
    "result": "PASS",
    "signing_key_fingerprint": fingerprint,
    "signing_epoch": int(epoch),
    "same_key_reproducibility": "byte-identical",
    "tests": {key: "PASS" for key in ["RP-003", "RP-004", "RP-005", "RP-006", "CP-001", "CP-008", "NG-001", "NG-002", "NG-003", "NG-004", "NG-005"]},
    "secret_scan": "PASS",
    "hashes": records,
    "logs": ["out/logs/g003-build-one.log", "out/logs/g003-build-two.log", "out/logs/g003-repository-tests.log", "out/logs/g003-repository-hashes.txt"],
}
pathlib.Path(destination).write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")
PY
"$builder_exec" sudo rm -rf "$remote"
printf 'OSQ: RP-003 RP-004 RP-005 RP-006 CP-001 CP-008 NG-001 NG-002 NG-003 NG-004 NG-005 PASS\n'
printf 'OSQ: deterministic same-key rebuild and secret scan PASS\n'
