#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)
temporary=$(mktemp -d "${TMPDIR:-/tmp}/osq-builder-tests.XXXXXX")
trap 'rm -rf "$temporary"' EXIT
lock=$temporary/versions.lock
packages=$temporary/builder.list
fixture_image_sha512=$(printf fixture | shasum -a 512 | awk '{print $1}')
sed -e 's|^LIMA_ASSET_URL=.*|LIMA_ASSET_URL=https://fixtures.invalid/lima-1.1.1-Darwin-arm64.tar.gz|' \
  -e 's|^BUILDER_IMAGE_URL=.*|BUILDER_IMAGE_URL=https://fixtures.invalid/debian-13-arm64.qcow2|' \
  -e 's|^BUILDER_IMAGE_CHECKSUM_MANIFEST_URL=.*|BUILDER_IMAGE_CHECKSUM_MANIFEST_URL=https://fixtures.invalid/SHA512SUMS|' \
  -e "s|^BUILDER_IMAGE_PUBLISHED_SHA512=.*|BUILDER_IMAGE_PUBLISHED_SHA512=$fixture_image_sha512|" \
  -e 's|^MMDEBSTRAP_ARTIFACT_URL=.*|MMDEBSTRAP_ARTIFACT_URL=https://fixtures.invalid/mmdebstrap.deb|' \
  "$repo_root/config/versions.lock" > "$lock"
for name in mmdebstrap debootstrap apt-utils dpkg-dev gnupg gpgv e2fsprogs zstd jq util-linux make patch; do
  printf '%s|1.0-1|arm64|%064d\n' "$name" 0 >> "$packages"
done
tools=$temporary/tools
mkdir -p "$tools"
for command in xcode-select xcrun pkgutil xcodebuild swift sysctl; do
  ln -s fake-tool "$tools/$command"
done
cat > "$tools/fake-tool" <<'SH'
#!/usr/bin/env bash
case "$(basename "$0"):$*" in
  'xcode-select:-p') echo /Library/Developer/CommandLineTools ;;
  'xcrun:--sdk macosx --show-sdk-path') echo /fixture/MacOSX.sdk ;;
  'xcrun:--sdk macosx --show-sdk-build-version') echo 26A000 ;;
  'pkgutil:'*) echo 'version: 26.0' ;;
  'xcodebuild:-version') echo 'Xcode 26.0' ;;
  'swift:--version') echo 'Swift version 6.2' ;;
  'swift:'*) exit 0 ;;
  'sysctl:-n hw.memsize') echo 17179869184 ;;
  *) exit 1 ;;
esac
SH
chmod +x "$tools/fake-tool"
limactl=$temporary/limactl
calls=$temporary/lima-calls
cat > "$limactl" <<SH
#!/usr/bin/env bash
printf '%s\n' "\$*" >> "$calls"
case "\$1" in
  --version) echo 'limactl version 1.1.1' ;;
  list) echo osq-m1-builder ;;
  delete) exit 0 ;;
  *) exit 0 ;;
esac
SH
chmod +x "$limactl"
receipt=$temporary/receipt.json
printf '{"asset_url":"https://fixtures.invalid/lima-1.1.1-Darwin-arm64.tar.gz","sha256":"%s"}\n' \
  "$(awk -F= '$1=="LIMA_SHA256"{print $2}' "$lock")" > "$receipt"
health=$temporary/health
cat > "$health" <<'SH'
#!/usr/bin/env bash
printf 'OSQ: fixture builder is aarch64 Debian 13; pinned packages and ext4 lifecycle PASS\n'
SH
chmod +x "$health"
image=$temporary/debian-13-arm64.qcow2
printf fixture > "$image"
image_receipt=$temporary/image-receipt.json
python3 - "$image_receipt" "$image" "$lock" <<'PY'
import hashlib, json, pathlib, sys
lock = dict(line.split("=", 1) for line in pathlib.Path(sys.argv[3]).read_text().splitlines()
            if line and not line.startswith("#"))
content = pathlib.Path(sys.argv[2]).read_bytes()
pathlib.Path(sys.argv[1]).write_text(json.dumps({
    "builder_image_ref": lock["BUILDER_IMAGE_REF"],
    "cache_path": sys.argv[2],
    "source_url": lock["BUILDER_IMAGE_URL"],
    "checksum_manifest_url": lock["BUILDER_IMAGE_CHECKSUM_MANIFEST_URL"],
    "published_sha512": hashlib.sha512(content).hexdigest(),
    "sha512_provenance": "debian_published",
    "derived_sha256": hashlib.sha256(content).hexdigest(),
    "derived_sha256_provenance": "derived_after_published_sha512_verification",
}) + "\n", encoding="utf-8")
PY
report=$temporary/bootstrap.json
common_env=(
  OSQ_LOCK_FILE="$lock"
  OSQ_BUILDER_PACKAGE_LOCK="$packages"
  OSQ_LIMACTL="$limactl"
  OSQ_LIMA_RECEIPT="$receipt"
  OSQ_LIMA_INSTALL_ROOT="$temporary/lima-install"
  OSQ_BOOTSTRAP_REPORT="$report"
  OSQ_EXPECTED_MACOS="$(sw_vers -productVersion)"
  OSQ_BUILDER_CONFIG="$temporary/osq-builder.yaml"
  OSQ_BUILDER_IMAGE_RECEIPT="$image_receipt"
  OSQ_BUILDER_IMAGE_ACQUIRE_COMMAND="$health"
  OSQ_BUILDER_PROVISION_COMMAND="$health"
  OSQ_BUILDER_HEALTH_COMMAND="$health"
  PATH="$tools:/usr/bin:/bin:/usr/sbin:/sbin"
)
env "${common_env[@]}" "$repo_root/scripts/host/bootstrap.sh" >/dev/null
env "${common_env[@]}" "$repo_root/scripts/host/bootstrap.sh" >/dev/null
python3 - "$report" <<'PY'
import json, sys
value = json.load(open(sys.argv[1], encoding="utf-8"))
assert value["ready"] is True
assert value["host"]["architecture"] == "arm64"
assert value["builder"] == {"required_architecture": "aarch64", "required_os": "Debian GNU/Linux 13", "vm_type": "vz"}
assert len(value["immutable_inputs"]["builder_packages"]) == 12
PY
[[ $(grep -c '^list ' "$calls") == 2 ]]
[[ $(grep -c '^start ' "$calls" || true) == 0 ]]

bad_lock=$temporary/bad.lock
grep -v '^BUILDER_IMAGE_URL=' "$lock" > "$bad_lock"
if env "${common_env[@]}" OSQ_LOCK_FILE="$bad_lock" "$repo_root/scripts/host/check.sh" --inputs-only --require-ready 2>"$temporary/bad.err"; then
  printf 'BS-002 expected incomplete lock failure\n' >&2; exit 1
fi
grep -F 'OSQ_E_PIN_MISSING: BUILDER_IMAGE_URL' "$temporary/bad.err" >/dev/null

incomplete_packages=$temporary/incomplete-builder.list
grep -v '^gpgv|' "$packages" > "$incomplete_packages"
if env "${common_env[@]}" OSQ_BUILDER_PACKAGE_LOCK="$incomplete_packages" \
  "$repo_root/scripts/host/check.sh" --inputs-only --require-ready 2>"$temporary/incomplete-packages.err"; then
  printf 'BS-002 expected immutable package input failure\n' >&2; exit 1
fi
grep -F 'OSQ_E_PIN_MISSING: builder package gpgv' "$temporary/incomplete-packages.err" >/dev/null

image_source=$temporary/image-source.qcow2
printf fixture-image > "$image_source"
image_sha512=$(shasum -a 512 "$image_source" | awk '{print $1}')
image_lock=$temporary/image.lock
sed -e "s|^BUILDER_IMAGE_PUBLISHED_SHA512=.*|BUILDER_IMAGE_PUBLISHED_SHA512=$image_sha512|" "$lock" > "$image_lock"
image_tools=$temporary/image-tools
mkdir "$image_tools"
cat > "$image_tools/curl" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
output=
url=${!#}
while (( $# )); do
  case "$1" in
    -o|--output) output=$2; shift 2 ;;
    *) shift ;;
  esac
done
if [[ "$url" == */SHA512SUMS ]]; then
  printf '%s  %s\n' "$OSQ_FIXTURE_SHA512" 'debian-13-arm64.qcow2' > "$output"
else
  cp "$OSQ_FIXTURE_IMAGE" "$output"
  printf 'image\n' >> "$OSQ_FIXTURE_FETCHES"
fi
SH
chmod +x "$image_tools/curl"
image_cache=$temporary/image-cache
image_env=(
  OSQ_LOCK_FILE="$image_lock"
  OSQ_BUILDER_IMAGE_CACHE="$image_cache"
  OSQ_FIXTURE_IMAGE="$image_source"
  OSQ_FIXTURE_SHA512="$image_sha512"
  OSQ_FIXTURE_FETCHES="$temporary/image-fetches"
  PATH="$image_tools:$PATH"
)
env "${image_env[@]}" "$repo_root/scripts/host/acquire-builder-image.sh" >/dev/null
python3 - "$image_cache/receipt.json" <<'PY'
import json, pathlib, sys
path = pathlib.Path(sys.argv[1])
value = json.loads(path.read_text())
assert value["sha512_provenance"] == "debian_published"
assert value["derived_sha256_provenance"] == "derived_after_published_sha512_verification"
value["derived_sha256"] = "0" * 64
path.write_text(json.dumps(value) + "\n")
PY
env "${image_env[@]}" "$repo_root/scripts/host/acquire-builder-image.sh" >/dev/null
[[ $(wc -l < "$temporary/image-fetches" | tr -d ' ') == 2 ]]

tampered_receipt=$temporary/tampered-image-receipt.json
cp "$image_cache/receipt.json" "$tampered_receipt"
python3 - "$tampered_receipt" <<'PY'
import json, pathlib, sys
path = pathlib.Path(sys.argv[1])
value = json.loads(path.read_text())
value["derived_sha256"] = "0" * 64
path.write_text(json.dumps(value) + "\n")
PY
if OSQ_LOCK_FILE="$image_lock" OSQ_BUILDER_IMAGE_RECEIPT="$tampered_receipt" \
  OSQ_LIMACTL="$limactl" OSQ_BUILDER_CONFIG="$temporary/tampered.yaml" \
  "$repo_root/scripts/builder/create.sh" >/dev/null 2>"$temporary/tampered.err"; then
  printf 'BS-002 expected derived image digest failure\n' >&2; exit 1
fi
grep -F 'OSQ_E_BUILDER_IMAGE_CACHE' "$temporary/tampered.err" >/dev/null

bad_sha_lock=$temporary/bad-sha.lock
sed 's|^BUILDER_IMAGE_PUBLISHED_SHA512=.*|BUILDER_IMAGE_PUBLISHED_SHA512=00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000|' \
  "$image_lock" > "$bad_sha_lock"
if env "${image_env[@]}" OSQ_LOCK_FILE="$bad_sha_lock" OSQ_BUILDER_IMAGE_CACHE="$temporary/bad-image-cache" \
  "$repo_root/scripts/host/acquire-builder-image.sh" >/dev/null 2>"$temporary/bad-sha.err"; then
  printf 'BS-002 expected published image SHA-512 failure\n' >&2; exit 1
fi
grep -F 'OSQ_E_BUILDER_IMAGE_MANIFEST' "$temporary/bad-sha.err" >/dev/null

dry=$(env OSQ_DRY_RUN=1 OSQ_LIMACTL="$limactl" "$repo_root/scripts/builder/delete.sh")
[[ "$dry" == *"delete --force osq-m1-builder"* ]]
if env OSQ_DRY_RUN=1 OSQ_BUILDER_INSTANCE=other-vm OSQ_LIMACTL="$limactl" \
  "$repo_root/scripts/builder/delete.sh" 2>"$temporary/delete.err"; then
  printf 'BS-006 expected identity guard failure\n' >&2; exit 1
fi
grep -F 'OSQ_E_BUILDER_IDENTITY' "$temporary/delete.err" >/dev/null

guest_calls=$temporary/guest-calls
guest_script=$temporary/guest-script
fake_exec=$temporary/builder-exec
cat > "$fake_exec" <<SH
#!/usr/bin/env bash
printf '%s\n' "\$*" >> "$guest_calls"
if [[ "\$1" == tee ]]; then cat >/dev/null; fi
if [[ "\$1" == sudo ]]; then cat > "$guest_script"; fi
SH
chmod +x "$fake_exec"
OSQ_BUILDER_PACKAGE_LOCK="$packages" OSQ_BUILDER_EXEC="$fake_exec" \
  "$repo_root/scripts/builder/health.sh" >/dev/null
grep -F 'sudo bash -s -- /tmp/osq-builder-packages.lock' "$guest_calls" >/dev/null
grep -F '[[ $(uname -m) == aarch64 ]]' "$guest_script" >/dev/null
grep -F '[[ ${ID:-} == debian && ${VERSION_ID:-} == 13 ]]' "$guest_script" >/dev/null
grep -F 'losetup --find --show' "$guest_script" >/dev/null
grep -F 'fsck.ext4 -fn' "$guest_script" >/dev/null
cat > "$fake_exec" <<'SH'
#!/usr/bin/env bash
exit 1
SH
if OSQ_BUILDER_PACKAGE_LOCK="$packages" OSQ_BUILDER_EXEC="$fake_exec" \
  "$repo_root/scripts/builder/health.sh" >/dev/null 2>&1; then
  printf 'BS-005 expected builder privilege failure propagation\n' >&2; exit 1
fi

printf 'OSQ: BS-001 BS-002 BS-003 BS-004 BS-005 BS-006 PASS\n'
