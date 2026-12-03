#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

mode=$1
nonce=$2
epoch=${3:-}
expected_fingerprint=${4:-}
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
  prepare)
    [[ ! -e "$HOME" && ! -e "$TMPDIR" && ! -e "$GNUPGHOME" ]]
    mkdir -m 700 "$HOME" "$TMPDIR" "$GNUPGHOME" "$workspace/unsigned" "$workspace/signed"
    ;;
  sign)
    [[ "$epoch" =~ ^[0-9]+$ && "$expected_fingerprint" =~ ^[0-9A-F]{40}$ ]] || {
      printf 'OSQ_E_SIGNER_GUEST: signing identity grammar\n' >&2; exit 65;
    }
    material=$workspace/material.asc
    cat > "$material"
    chmod 600 "$material"
    gpg --batch --quiet --import "$material"
    rm -f "$material"
    fingerprint=$(gpg --batch --with-colons --list-secret-keys repository@os-q.invalid |
      awk -F: '$1=="fpr" {print $10; exit}')
    [[ "$fingerprint" == "$expected_fingerprint" ]] || {
      printf 'OSQ_E_KEY_IDENTITY: signing key does not match lock\n' >&2; exit 65;
    }
    export SOURCE_DATE_EPOCH=$epoch TZ=UTC LC_ALL=C
    for name in repository-v1 repository-v2 repository; do
      source=$workspace/unsigned/$name
      destination=$workspace/signed/$name
      [[ -f "$source/dists/osq/Release" && ! -e "$source/dists/osq/InRelease" && ! -e "$source/dists/osq/Release.gpg" ]] || {
        printf 'OSQ_E_SIGNER_GUEST: unsigned repository shape\n' >&2; exit 65;
      }
      mv "$source" "$destination"
      gpg --batch --yes --quiet --faked-system-time "${epoch}!" --local-user "$fingerprint" \
        --digest-algo SHA256 --clearsign --output "$destination/dists/osq/InRelease" \
        "$destination/dists/osq/Release"
      gpg --batch --yes --quiet --faked-system-time "${epoch}!" --local-user "$fingerprint" \
        --digest-algo SHA256 --detach-sign --output "$destination/dists/osq/Release.gpg" \
        "$destination/dists/osq/Release"
      find "$destination" -print0 | xargs -0 touch -h -d "@$epoch"
    done
    ;;
  export)
    [[ -f "$workspace/signed/repository/dists/osq/InRelease" ]]
    tar -cf - -C "$workspace/signed" repository repository-v1 repository-v2
    ;;
  *) printf 'OSQ_E_SIGNER_GUEST: unsupported signing operation\n' >&2; exit 64 ;;
esac
