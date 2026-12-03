#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)
lock_file=${OSQ_LOCK_FILE:-$repo_root/config/versions.lock}
cache_root=${OSQ_BUILDER_IMAGE_CACHE:-$repo_root/out/cache/builder-image}
receipt=${OSQ_BUILDER_IMAGE_RECEIPT:-$cache_root/receipt.json}
case "$cache_root" in
  "$repo_root/out/cache/builder-image"|"${TMPDIR:-/tmp}"/*|/tmp/*) ;;
  *) printf 'OSQ_E_BUILDER_IMAGE_CACHE_PATH: refusing %s\n' "$cache_root" >&2; exit 65 ;;
esac
value() { awk -F= -v key="$1" '$1==key {print substr($0, index($0, "=") + 1)}' "$lock_file"; }
ref=$(value BUILDER_IMAGE_REF)
url=$(value BUILDER_IMAGE_URL)
published_sha512=$(value BUILDER_IMAGE_PUBLISHED_SHA512)
manifest_url=$(value BUILDER_IMAGE_CHECKSUM_MANIFEST_URL)
filename=${url##*/}
[[ -n "$ref" && "$url" == https://* && "$manifest_url" == https://* && "$published_sha512" =~ ^[0-9a-f]{128}$ ]] || {
  printf 'OSQ_E_PIN_MISSING: complete Debian image SHA-512 binding required\n' >&2; exit 65;
}
mkdir -p "$cache_root"
image=$cache_root/$filename
if [[ -f "$image" && -f "$receipt" ]] && python3 - "$receipt" "$image" "$ref" "$url" "$manifest_url" "$published_sha512" <<'PY'
import hashlib, json, pathlib, sys
receipt, image, ref, url, manifest, published = sys.argv[1:]
value = json.load(open(receipt, encoding="utf-8"))
path = pathlib.Path(image)
valid = value.get("builder_image_ref") == ref and value.get("cache_path") == str(path)
valid &= value.get("source_url") == url and value.get("checksum_manifest_url") == manifest
valid &= value.get("published_sha512") == published and value.get("sha512_provenance") == "debian_published"
valid &= value.get("derived_sha256_provenance") == "derived_after_published_sha512_verification"
if valid:
    sha512 = hashlib.sha512()
    sha256 = hashlib.sha256()
    with path.open("rb") as source:
        while chunk := source.read(1024 * 1024):
            sha512.update(chunk)
            sha256.update(chunk)
    valid = sha512.hexdigest() == published and value.get("derived_sha256") == sha256.hexdigest()
raise SystemExit(0 if valid else 1)
PY
then
  printf 'OSQ: verified Debian builder image already cached\n'
  exit 0
fi
temporary=$(mktemp -d "${TMPDIR:-/tmp}/osq-builder-image.XXXXXX")
trap 'rm -rf "$temporary"' EXIT
curl_args=(--fail --location --retry 4 --retry-all-errors --proto '=https' --tlsv1.2 --ipv4)
curl "${curl_args[@]}" -o "$temporary/SHA512SUMS" "$manifest_url"
manifest_digest=$(awk -v file="$filename" '$2==file {print $1}' "$temporary/SHA512SUMS")
[[ "$manifest_digest" == "$published_sha512" ]] || { printf 'OSQ_E_BUILDER_IMAGE_MANIFEST: published SHA-512 mismatch\n' >&2; exit 65; }
curl "${curl_args[@]}" -o "$temporary/$filename" "$url"
actual_sha512=$(shasum -a 512 "$temporary/$filename" | awk '{print $1}')
[[ "$actual_sha512" == "$published_sha512" ]] || { printf 'OSQ_E_BUILDER_IMAGE_SHA512: expected %s got %s\n' "$published_sha512" "$actual_sha512" >&2; exit 65; }
derived_sha256=$(shasum -a 256 "$temporary/$filename" | awk '{print $1}')
mv "$temporary/$filename" "$image"
python3 - "$receipt" "$image" "$ref" "$url" "$manifest_url" "$published_sha512" "$derived_sha256" <<'PY'
import datetime, json, pathlib, sys
receipt, image, ref, url, manifest, sha512, sha256 = sys.argv[1:]
value = {
    "builder_image_ref": ref,
    "cache_path": image,
    "source_url": url,
    "checksum_manifest_url": manifest,
    "published_sha512": sha512,
    "sha512_provenance": "debian_published",
    "derived_sha256": sha256,
    "derived_sha256_provenance": "derived_after_published_sha512_verification",
    "verified_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
}
pathlib.Path(receipt).write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")
PY
printf 'OSQ: cached Debian builder image after published SHA-512 verification\n'
