#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)
builder_exec=$repo_root/scripts/builder/exec.sh
lock=$repo_root/config/versions.lock
value() { awk -F= -v key="$1" '$1==key {print substr($0, index($0, "=") + 1)}' "$lock"; }

[[ ${OSQ_BUILDER_INSTANCE:-osq-m1-builder} == osq-m1-builder ]] || {
  printf 'OSQ_E_BUILDER_IDENTITY: G004 requires osq-m1-builder\n' >&2; exit 65;
}
"$repo_root/scripts/contracts/materialize-keyring-path.sh"
"$repo_root/scripts/contracts/validate.py"
"$repo_root/scripts/host/check.sh" --require-ready
"$repo_root/scripts/builder/health.sh"
bash "$repo_root/scripts/repo/build.sh"

remote=/var/tmp/osq-image-build
if "$builder_exec" sudo findmnt -rn -o TARGET | grep -Fqx "$remote/mnt"; then
  printf 'OSQ_E_BUILDER_DIRTY: stale G004 mount at %s/mnt\n' "$remote" >&2
  exit 65
fi
"$builder_exec" sudo rm -rf "$remote"
"$builder_exec" mkdir -m 700 "$remote"

temporary=$(mktemp -d "${TMPDIR:-/tmp}/osq-image-input.XXXXXX")
trap 'rm -rf "$temporary"' EXIT
source_revision=$(git -C "$repo_root" rev-parse --verify HEAD 2>/dev/null || printf 'uncommitted-initial-tree')
input_digest=$(
  cd "$repo_root"
  find config packages scripts/image scripts/repo scripts/signer scripts/builder/package-lock-guest.sh \
    builder/lima/osq-signer.yaml -type f -print0 |
    LC_ALL=C sort -z | xargs -0 shasum -a 256 | shasum -a 256 | awk '{print $1}'
)
printf '%s\n' "$source_revision" > "$temporary/source-revision.txt"
printf '%s\n' "$input_digest" > "$temporary/input-set-sha256.txt"
"$builder_exec" bash -lc 'printf "%s|%s|%s|%s\n" "$(uname -m)" "$(. /etc/os-release; printf %s "$ID:$VERSION_ID")" "$(mmdebstrap --version | head -1)" "$(systemd-detect-virt)"' \
  > "$temporary/builder-identity.txt"

COPYFILE_DISABLE=1 tar --no-xattrs -cf - -C "$repo_root" \
  config packages scripts/image/build-guest.sh -C "$repo_root/out" repository \
  osq-repo-keyring-path.txt signing-fingerprint.txt signing-epoch.txt \
  -C "$temporary" source-revision.txt input-set-sha256.txt builder-identity.txt |
  "$builder_exec" tar -xf - -C "$remote"

"$builder_exec" sudo env OSQ_EXPECTED_BUILDER_IDENTITY='aarch64|debian:13|mmdebstrap 1.5.7|apple' \
  bash "$remote/scripts/image/build-guest.sh" "$remote"

version=$(value PRODUCT_VERSION)
destination=$repo_root/out/artifacts/$version
rm -rf "$destination"
mkdir -p "$repo_root/out/artifacts" "$repo_root/out/reports" "$repo_root/out/logs"
raw_name=osq-$version-arm64.raw
"$builder_exec" tar --exclude="$version/$raw_name" -cf - -C "$remote/out/artifacts" "$version" |
  tar -xf - -C "$repo_root/out/artifacts"
zstd --decompress --sparse --no-progress "$destination/$raw_name.zst" -o "$destination/$raw_name"
chmod 0444 "$destination/osq-$version-arm64.raw"
cp "$destination/reproducibility-input-vector.json" "$repo_root/out/reports/g004-reproducibility-input-vector.json"
cp "$destination/finalization.log" "$repo_root/out/logs/g004-finalization.log"
"$builder_exec" sudo rm -rf "$remote"
printf 'OSQ: G004 release built at out/artifacts/%s\n' "$version"
