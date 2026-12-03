#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)
instance=${OSQ_BUILDER_INSTANCE:-osq-m1-builder}
[[ "$instance" == osq-m1-builder ]] || { printf 'OSQ_E_BUILDER_IDENTITY: expected osq-m1-builder\n' >&2; exit 65; }
lock_file=${OSQ_LOCK_FILE:-$repo_root/config/versions.lock}
limactl=${OSQ_LIMACTL:-$repo_root/out/tools/lima/bin/limactl}
rendered=${OSQ_BUILDER_CONFIG:-$repo_root/out/builder/osq-builder.yaml}
mkdir -p "$(dirname "$rendered")"
image_receipt=${OSQ_BUILDER_IMAGE_RECEIPT:-$repo_root/out/cache/builder-image/receipt.json}
IFS='|' read -r image_path image_sha < <(python3 - "$image_receipt" "$lock_file" <<'PY'
import hashlib, json, pathlib, sys
receipt = json.load(open(sys.argv[1], encoding="utf-8"))
lock = {}
for raw in pathlib.Path(sys.argv[2]).read_text(encoding="utf-8").splitlines():
    if raw and not raw.startswith("#"):
        key, value = raw.split("=", 1)
        lock[key] = value
path = pathlib.Path(receipt["cache_path"])
sha512 = hashlib.sha512()
sha256 = hashlib.sha256()
with path.open("rb") as source:
    while chunk := source.read(1024 * 1024):
        sha512.update(chunk)
        sha256.update(chunk)
valid = receipt.get("builder_image_ref") == lock.get("BUILDER_IMAGE_REF")
valid &= receipt.get("source_url") == lock.get("BUILDER_IMAGE_URL")
valid &= receipt.get("checksum_manifest_url") == lock.get("BUILDER_IMAGE_CHECKSUM_MANIFEST_URL")
valid &= receipt.get("published_sha512") == lock.get("BUILDER_IMAGE_PUBLISHED_SHA512") == sha512.hexdigest()
valid &= receipt.get("derived_sha256") == sha256.hexdigest()
valid &= receipt.get("sha512_provenance") == "debian_published"
valid &= receipt.get("derived_sha256_provenance") == "derived_after_published_sha512_verification"
if not valid:
    raise SystemExit("OSQ_E_BUILDER_IMAGE_CACHE: receipt or cached image does not match lock")
print(str(path) + "|" + sha256.hexdigest())
PY
)
[[ -f "$image_path" && "$image_sha" =~ ^[0-9a-f]{64}$ ]] || { printf 'OSQ_E_BUILDER_IMAGE_CACHE: verified cached image required\n' >&2; exit 65; }
sed -e "s|@BUILDER_IMAGE_PATH@|$image_path|g" -e "s|@BUILDER_IMAGE_SHA256@|$image_sha|g" \
  "$repo_root/builder/lima/osq-builder.yaml" > "$rendered"
if "$limactl" list --format '{{.Name}}' 2>/dev/null | grep -Fxq "$instance"; then
  printf 'OSQ: builder %s already exists\n' "$instance"
  exit 0
fi
"$limactl" start --name "$instance" "$rendered"
