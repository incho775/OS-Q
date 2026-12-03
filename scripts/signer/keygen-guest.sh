#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

mode=$1
nonce=$2
epoch=${3:-}
[[ "$nonce" =~ ^[0-9a-f]{20}$ ]] || { printf 'OSQ_E_SIGNER_GUEST: nonce grammar\n' >&2; exit 65; }
[[ $(stat -f -c %T /run) == tmpfs ]] || { printf 'OSQ_E_SIGNER_GUEST: /run is not tmpfs\n' >&2; exit 65; }
[[ $(awk 'NR > 1 {count++} END {print count + 0}' /proc/swaps) -eq 0 ]] || {
  printf 'OSQ_E_SIGNER_GUEST: swap must be empty\n' >&2; exit 65;
}
ulimit -c 0
[[ $(ulimit -c) == 0 ]] || { printf 'OSQ_E_SIGNER_GUEST: core dumps are enabled\n' >&2; exit 65; }
workspace=/run/osq-signer-$nonce
export HOME=$workspace/home TMPDIR=$workspace/tmp GNUPGHOME=$workspace/gnupg
umask 077
mkdir -p "$workspace"
printf 'OSQ_SIGNER_SECURITY tmpfs=tmpfs swap=0 core=0\n' > "$workspace/security.status"

case "$mode" in
  generate)
    [[ "$epoch" =~ ^[0-9]+$ ]] || { printf 'OSQ_E_SIGNER_GUEST: epoch grammar\n' >&2; exit 65; }
    [[ ! -e "$HOME" && ! -e "$TMPDIR" && ! -e "$GNUPGHOME" ]]
    mkdir -m 700 "$HOME" "$TMPDIR" "$GNUPGHOME"
    creation_date=$(date -u -d "@$epoch" +%Y-%m-%d)
    gpg --batch --quiet --generate-key <<EOF
Key-Type: eddsa
Key-Curve: ed25519
Key-Usage: sign
Name-Real: OS-Q Development Repository
Name-Email: repository@os-q.invalid
Expire-Date: 0
Creation-Date: $creation_date
%no-protection
%commit
EOF
    fingerprint=$(gpg --batch --with-colons --list-secret-keys repository@os-q.invalid |
      awk -F: '$1=="fpr" {print $10; exit}')
    [[ "$fingerprint" =~ ^[0-9A-F]{40}$ ]] || { printf 'OSQ_E_KEY_IDENTITY: generated fingerprint invalid\n' >&2; exit 65; }
    printf '%s\n' "$fingerprint" > "$workspace/fingerprint"
    gpg --batch --export "$fingerprint" > "$workspace/public.gpg"
    ;;
  migrate)
    [[ "$epoch" =~ ^[0-9]+$ ]] || { printf 'OSQ_E_SIGNER_GUEST: epoch grammar\n' >&2; exit 65; }
    [[ ! -e "$HOME" && ! -e "$TMPDIR" && ! -e "$GNUPGHOME" ]]
    mkdir -m 700 "$HOME" "$TMPDIR" "$GNUPGHOME"
    material=$workspace/material.asc
    cat > "$material"
    chmod 600 "$material"
    gpg --batch --quiet --import "$material"
    rm -f "$material"
    fingerprint=$(gpg --batch --with-colons --list-secret-keys repository@os-q.invalid |
      awk -F: '$1=="fpr" {print $10; exit}')
    [[ "$fingerprint" =~ ^[0-9A-F]{40}$ ]] || { printf 'OSQ_E_KEY_IDENTITY: migrated fingerprint invalid\n' >&2; exit 65; }
    printf '%s\n' "$fingerprint" > "$workspace/fingerprint"
    gpg --batch --export "$fingerprint" > "$workspace/public.gpg"
    ;;
  export-private)
    [[ -f "$workspace/fingerprint" ]]
    fingerprint=$(cat "$workspace/fingerprint")
    gpg --batch --armor --export-secret-keys "$fingerprint"
    ;;
  export-public)
    [[ -f "$workspace/public.gpg" ]]
    cat "$workspace/public.gpg"
    ;;
  fingerprint)
    [[ -f "$workspace/fingerprint" ]]
    cat "$workspace/fingerprint"
    ;;
  *) printf 'OSQ_E_SIGNER_GUEST: unsupported key operation\n' >&2; exit 64 ;;
esac
