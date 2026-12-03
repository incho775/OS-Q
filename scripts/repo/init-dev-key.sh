#!/usr/bin/env bash
set -Eeuo pipefail
IFS=$'\n\t'

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)
lock=$repo_root/config/versions.lock
signer=$repo_root/scripts/signer/run.sh
secrets=$repo_root/out/secrets
secret_key=$secrets/osq-repo-signing-private.asc
public_key=$secrets/osq-repo-signing-public.gpg
fingerprint_file=$secrets/osq-repo-key-fingerprint.txt
value() { awk -F= -v key="$1" '$1==key {print substr($0, index($0, "=") + 1)}' "$lock"; }
epoch=$(value OSQ_REPO_SIGNING_EPOCH)
umask 077
[[ ! -L "$secrets" ]] || { printf 'OSQ_E_SECRET_PERMISSIONS: out/secrets must not be a symlink\n' >&2; exit 65; }
mkdir -p "$secrets"
chmod 700 "$secrets"
[[ $(stat -f '%Lp' "$secrets") == 700 ]] || { printf 'OSQ_E_SECRET_PERMISSIONS: out/secrets must be 0700\n' >&2; exit 65; }

require_secret_file() {
  [[ -f "$1" && ! -L "$1" && $(stat -f '%Lp' "$1") == 600 ]] || {
    printf 'OSQ_E_SECRET_PERMISSIONS: signer material must be a 0600 regular file\n' >&2; exit 65;
  }
}
workspace=$(mktemp -d "$secrets/.signer-key-init.XXXXXX")
result=$workspace/result
cleanup() { rm -rf "$workspace"; }
trap cleanup EXIT HUP INT TERM

if [[ -e "$secret_key" ]]; then
  require_secret_file "$secret_key"
  if [[ -e "$public_key" && -e "$fingerprint_file" ]]; then
    require_secret_file "$public_key"
    require_secret_file "$fingerprint_file"
    fingerprint=$(tr -d '\n' < "$fingerprint_file")
    [[ "$fingerprint" =~ ^[0-9A-F]{40}$ ]] || { printf 'OSQ_E_KEY_IDENTITY: stored fingerprint invalid\n' >&2; exit 65; }
    printf 'OSQ: development signing key and public companion already exist\n'
    exit 0
  fi
  expected_fingerprint=$(value OSQ_REPO_KEY_FINGERPRINT)
  if [[ -e "$fingerprint_file" ]]; then
    require_secret_file "$fingerprint_file"
    expected_fingerprint=$(tr -d '\n' < "$fingerprint_file")
  fi
  [[ "$expected_fingerprint" =~ ^[0-9A-F]{40}$ && ! -e "$public_key" ]] || {
    printf 'OSQ_E_KEY_IDENTITY: partial public-key migration state\n' >&2; exit 65;
  }
  "$signer" --operation migrate --epoch "$epoch" --private "$secret_key" --output "$result"
  fingerprint=$(tr -d '\n' < "$result/fingerprint")
  [[ "$fingerprint" =~ ^[0-9A-F]{40}$ && "$fingerprint" == "$expected_fingerprint" ]] || {
    printf 'OSQ_E_KEY_IDENTITY: migrated fingerprint does not match existing expectation\n' >&2; exit 65;
  }
  chmod 600 "$result/osq-repo-signing-public.gpg" "$result/fingerprint"
  mv "$result/osq-repo-signing-public.gpg" "$public_key"
  if [[ ! -e "$fingerprint_file" ]]; then mv "$result/fingerprint" "$fingerprint_file"; fi
  printf 'OSQ: migrated existing development key through a deleted ephemeral signer; fingerprint %s\n' "$fingerprint"
  exit 0
fi

[[ ! -e "$public_key" && ! -e "$fingerprint_file" ]] || {
  printf 'OSQ_E_KEY_IDENTITY: public material exists without key material\n' >&2; exit 65;
}
"$signer" --operation keygen --epoch "$epoch" --output "$result"
fingerprint=$(tr -d '\n' < "$result/fingerprint")
[[ "$fingerprint" =~ ^[0-9A-F]{40}$ ]] || { printf 'OSQ_E_KEY_IDENTITY: generated fingerprint invalid\n' >&2; exit 65; }
chmod 600 "$result/osq-repo-signing-private.asc" "$result/osq-repo-signing-public.gpg" "$result/fingerprint"
mv "$result/osq-repo-signing-private.asc" "$secret_key"
mv "$result/osq-repo-signing-public.gpg" "$public_key"
mv "$result/fingerprint" "$fingerprint_file"
printf 'OSQ: created development signing key only after ephemeral signer deletion; fingerprint %s epoch %s\n' \
  "$fingerprint" "$epoch"
printf 'OSQ: update OSQ_REPO_KEY_FINGERPRINT only after reviewing this actual fingerprint\n'
