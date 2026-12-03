#!/usr/bin/env bash
set -Eeuo pipefail
IFS=$'\n\t'

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)
builder_exec=$repo_root/scripts/builder/exec.sh
signer_run=$repo_root/scripts/signer/run.sh
verify=$repo_root/scripts/repo/verify-public-signing.sh
lock_file=${OSQ_REPO_LOCK_FILE:-$repo_root/config/versions.lock}
secrets=$repo_root/out/secrets
secret_key=$secrets/osq-repo-signing-private.asc
public_key=$secrets/osq-repo-signing-public.gpg
fingerprint_file=$secrets/osq-repo-key-fingerprint.txt
refresh=${OSQ_REPO_LOCK_REFRESH:-0}
value() { awk -F= -v key="$1" '$1==key {print substr($0, index($0, "=") + 1)}' "$lock_file"; }
fail() { printf 'OSQ_E_REPOSITORY_BUILD: %s\n' "$*" >&2; exit 65; }
[[ "$refresh" == 0 || "$refresh" == 1 ]] || fail 'refresh mode must be 0 or 1'
[[ -d "$secrets" && ! -L "$secrets" && $(stat -f '%Lp' "$secrets") == 700 ]] || \
  fail 'out/secrets must exist with mode 0700; run make repo-key-init'
for path in "$secret_key" "$public_key" "$fingerprint_file"; do
  [[ -f "$path" && ! -L "$path" && $(stat -f '%Lp' "$path") == 600 ]] || \
    fail 'signer material must be a 0600 regular file'
done
[[ -f "$lock_file" && ! -L "$lock_file" ]] || fail 'repository lock file missing'
[[ -f "$verify" && ! -L "$verify" ]] || fail 'public signing verifier must be a regular non-symlink file'
fingerprint=$(tr -d '\n' < "$fingerprint_file")
[[ "$fingerprint" =~ ^[0-9A-F]{40}$ ]] || fail 'fingerprint grammar'
[[ "$refresh" == 1 || "$fingerprint" == "$(value OSQ_REPO_KEY_FINGERPRINT)" ]] || fail 'public fingerprint does not match lock'

mkdir -p "$repo_root/out"
work=$(mktemp -d "$repo_root/out/.repository-build.XXXXXX")
remote=/var/tmp/osq-repo-build
remote_created=0
cleanup() {
  local primary=$? cleanup_status=0
  trap - EXIT HUP INT TERM
  if [[ "$remote_created" -eq 1 ]] && ! "$builder_exec" rm -rf "$remote" >/dev/null; then
    printf 'OSQ_E_REPOSITORY_BUILD_CLEANUP: builder workspace cleanup failed\n' >&2
    cleanup_status=65
  fi
  rm -rf "$work"
  if [[ "$primary" -ne 0 ]]; then exit "$primary"; fi
  exit "$cleanup_status"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

"$builder_exec" rm -rf "$remote"
remote_created=1
"$builder_exec" mkdir -m 700 "$remote"
COPYFILE_DISABLE=1 tar --no-xattrs -cf - -C "$repo_root" \
  packages scripts/repo/build-guest.sh scripts/repo/prepare-codex.py scripts/repo/prepare-agy.py |
  "$builder_exec" tar -xf - -C "$remote"
"$builder_exec" mkdir -p "$remote/config/packages" "$remote/public"
"$builder_exec" tee "$remote/config/versions.lock" < "$lock_file" >/dev/null
"$builder_exec" tee "$remote/config/packages/mirror.list" < "$repo_root/config/packages/mirror.list" >/dev/null
"$builder_exec" tee "$remote/public/osq-repo-signing-public.gpg" < "$public_key" >/dev/null
"$builder_exec" chmod 644 "$remote/public/osq-repo-signing-public.gpg"
"$builder_exec" bash "$remote/scripts/repo/build-guest.sh" "$remote" "$refresh"
mkdir -m 700 "$work/unsigned"
"$builder_exec" tar -cf - -C "$remote/out" repository repository-v1 repository-v2 \
  osq-repo-keyring-path.txt signing-fingerprint.txt keyring-sha256.txt signing-epoch.txt |
  tar -xf - -C "$work/unsigned"
"$signer_run" --operation sign --epoch "$(value OSQ_REPO_SIGNING_EPOCH)" --fingerprint "$fingerprint" \
  --private "$secret_key" --unsigned "$work/unsigned" --output "$work/signed"

keyring_path=$(cat "$work/unsigned/osq-repo-keyring-path.txt")
keyring_package=$work/signed/repository/$keyring_path
for name in repository repository-v1 repository-v2; do
  bash "$verify" --repository "$work/signed/$name" --keyring-package "$keyring_package" --fingerprint "$fingerprint"
done
mkdir -p "$work/signed/repository/compat"
cp -a "$work/signed/repository-v1" "$work/signed/repository/compat/v1"
cp -a "$work/signed/repository-v2" "$work/signed/repository/compat/v2"
find "$work/signed/repository/compat" -print0 | xargs -0 touch -h -t 202607170000.00

publish=$work/publish
mkdir -p "$publish/contracts" "$publish/reports"
mv "$work/signed/repository" "$publish/repository"
mv "$work/signed/repository-v1" "$publish/repository-v1"
mv "$work/signed/repository-v2" "$publish/repository-v2"
for file in osq-repo-keyring-path.txt signing-fingerprint.txt keyring-sha256.txt signing-epoch.txt; do
  cp "$work/unsigned/$file" "$publish/$file"
done
cp "$publish/osq-repo-keyring-path.txt" "$publish/contracts/osq-repo-keyring-path.txt"
cp "$publish/repository/provenance.json" "$publish/reports/repository-provenance.json"
python3 - "$publish/repository-ready" "$fingerprint" "$(value OSQ_REPO_SIGNING_EPOCH)" <<'PY'
import json, pathlib, sys
pathlib.Path(sys.argv[1]).write_text(json.dumps({
    "schema_version": 1, "status": "READY", "signing_fingerprint": sys.argv[2],
    "signing_epoch": int(sys.argv[3]), "verified_signature_count": 6,
}, sort_keys=True) + "\n", encoding="utf-8")
PY

backup=$work/backup
mkdir "$backup"
targets=(repository repository-v1 repository-v2 osq-repo-keyring-path.txt signing-fingerprint.txt keyring-sha256.txt signing-epoch.txt repository-ready)
for target in "${targets[@]}"; do
  [[ ! -e "$repo_root/out/$target" && ! -L "$repo_root/out/$target" ]] || mv "$repo_root/out/$target" "$backup/$target"
done
for directory in contracts reports; do
  mkdir -p "$repo_root/out/$directory"
done
for target in "${targets[@]}"; do
  [[ "$target" == repository-ready ]] && continue
  mv "$publish/$target" "$repo_root/out/$target"
done
cp "$publish/contracts/osq-repo-keyring-path.txt" "$repo_root/out/contracts/osq-repo-keyring-path.txt"
cp "$publish/reports/repository-provenance.json" "$repo_root/out/reports/repository-provenance.json"
mv "$publish/repository-ready" "$repo_root/out/repository-ready"
rm -rf "$backup"
printf 'OSQ: signed repository published after signer deletion and six public signature checks; fingerprint %s epoch %s keyring SHA-256 %s\n' \
  "$(cat "$repo_root/out/signing-fingerprint.txt")" "$(cat "$repo_root/out/signing-epoch.txt")" \
  "$(cat "$repo_root/out/keyring-sha256.txt")"
if [[ "$refresh" == 1 ]]; then
  printf 'OSQ: refresh output verified; review and adopt the emitted public fingerprint/checksum\n'
fi
