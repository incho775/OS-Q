#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)
lock_file=${OSQ_LOCK_FILE:-$repo_root/config/versions.lock}
install_root=${OSQ_LIMA_INSTALL_ROOT:-$repo_root/out/tools/lima}
case "$install_root" in
  "$repo_root/out/tools/lima"|"${TMPDIR:-/tmp}"/*|/tmp/*) ;;
  *) printf 'OSQ_E_LIMA_INSTALL_PATH: refusing %s\n' "$install_root" >&2; exit 65 ;;
esac
limactl=${OSQ_LIMACTL:-$install_root/bin/limactl}
receipt=${OSQ_LIMA_RECEIPT:-$install_root/receipt.json}
value() { awk -F= -v key="$1" '$1==key {print substr($0, index($0, "=") + 1)}' "$lock_file"; }
asset_url=$(value LIMA_ASSET_URL)
asset_format=$(value LIMA_ASSET_FORMAT)
asset_sha=$(value LIMA_SHA256)
version=$(value LIMA_VERSION)
[[ -n "$asset_url" && "$asset_format" == tar.gz && "$asset_sha" =~ ^[0-9a-f]{64}$ && -n "$version" ]] || {
  printf 'OSQ_E_PIN_MISSING: complete Lima asset binding required\n' >&2; exit 65;
}
if [[ -x "$limactl" && -f "$receipt" ]] && python3 - "$receipt" "$asset_url" "$asset_sha" <<'PY'
import json, sys
value = json.load(open(sys.argv[1], encoding="utf-8"))
raise SystemExit(0 if value == {"asset_url": sys.argv[2], "sha256": sys.argv[3]} else 1)
PY
then
  printf 'OSQ: pinned Lima already installed\n'
  exit 0
fi
temporary=$(mktemp -d "${TMPDIR:-/tmp}/osq-lima.XXXXXX")
trap 'rm -rf "$temporary"' EXIT
archive=$temporary/lima.tar.gz
curl --fail --location --proto '=https' --tlsv1.2 --output "$archive" "$asset_url"
actual=$(shasum -a 256 "$archive" | awk '{print $1}')
[[ "$actual" == "$asset_sha" ]] || { printf 'OSQ_E_LIMA_DIGEST: expected %s got %s\n' "$asset_sha" "$actual" >&2; exit 65; }
if tar -tzf "$archive" | grep -Eq '(^/|(^|/)\.\.(/|$))'; then
  printf 'OSQ_E_LIMA_ARCHIVE: unsafe archive path\n' >&2
  exit 65
fi
staged=$temporary/staged
mkdir -p "$staged"
tar -xzf "$archive" -C "$staged"
candidate=$(find "$staged" -type f -path '*/bin/limactl' -perm -u+x -print -quit)
[[ -n "$candidate" ]] || { printf 'OSQ_E_LIMA_ARCHIVE: bin/limactl missing\n' >&2; exit 65; }
payload_root=${candidate%/bin/limactl}
mkdir -p "$(dirname "$install_root")"
new_root="$install_root.new.$$"
rm -rf "$new_root"
cp -R "$payload_root" "$new_root"
python3 - "$new_root/receipt.json" "$asset_url" "$asset_sha" <<'PY'
import json, pathlib, sys
pathlib.Path(sys.argv[1]).write_text(json.dumps({"asset_url": sys.argv[2], "sha256": sys.argv[3]}, sort_keys=True) + "\n", encoding="utf-8")
PY
rm -rf "$install_root"
mv "$new_root" "$install_root"
printf 'OSQ: installed pinned Lima %s project-locally\n' "$version"
