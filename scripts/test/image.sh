#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)
builder_exec=$repo_root/scripts/builder/exec.sh
lock=$repo_root/config/versions.lock
value() { awk -F= -v key="$1" '$1==key {print substr($0, index($0, "=") + 1)}' "$lock"; }
fail() { printf 'OSQ_E_IMAGE_TEST_ASSERT: %s\n' "$*" >&2; exit 1; }
if ( [[ 1 -eq 2 ]] || fail 'assertion self-test sentinel' ) >/dev/null 2>&1; then
  fail 'assertion self-test accepted a false condition'
fi
version=$(value PRODUCT_VERSION)
kernel_version=$(value KERNEL_VERSION)
artifact=$repo_root/out/artifacts/$version
temporary=$(mktemp -d "${TMPDIR:-/tmp}/osq-image-test.XXXXXX")
mkdir -p "$repo_root/out/logs" "$repo_root/out/reports"
cleanup() {
  for name in build-one.log build-two.log hashes-one hashes-two image-guest.log; do
    [[ -f "$temporary/$name" ]] && cp "$temporary/$name" "$repo_root/out/logs/IM-005-debug-$name"
  done
  rm -rf "$temporary"
}
trap cleanup EXIT

python3 "$repo_root/tests/repro/test_validate_repro.py" --repo-root "$repo_root" --log-dir "$repo_root/out/logs"

if ! make -C "$repo_root" build > "$temporary/build-one.log" 2>&1; then
  cat "$temporary/build-one.log" >&2; exit 1
fi
(cd "$artifact" && find . -maxdepth 1 -type f -print0 | sort -z | xargs -0 shasum -a 256) > "$temporary/hashes-one"
if ! make -C "$repo_root" build > "$temporary/build-two.log" 2>&1; then
  cat "$temporary/build-two.log" >&2; exit 1
fi
(cd "$artifact" && find . -maxdepth 1 -type f -print0 | sort -z | xargs -0 shasum -a 256) > "$temporary/hashes-two"
cmp "$temporary/hashes-one" "$temporary/hashes-two" || {
  diff -u "$temporary/hashes-one" "$temporary/hashes-two" >&2 || true
  exit 1
}

python3 - "$repo_root" "$artifact" <<'PY'
import importlib.util, json, pathlib, sys
root, artifact = map(pathlib.Path, sys.argv[1:])
spec = importlib.util.spec_from_file_location("contracts", root / "scripts/contracts/validate.py")
module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
manifest = json.loads((artifact / "artifact-manifest.json").read_text())
schema = json.loads((root / "config/schemas/artifact-manifest.v1.schema.json").read_text())
errors = module.schema_errors(manifest, schema, schema)
if errors: raise SystemExit("artifact manifest invalid: " + "; ".join(errors))
required = {"artifact-manifest.json", "build-report.json", "finalization.log", "package-lock.txt",
            "provenance.json", "reproducibility-input-vector.json", "SHA256SUMS", "dpkg-status", "fsck.log"}
missing = required - {path.name for path in artifact.iterdir()}
if missing: raise SystemExit(f"missing artifacts: {sorted(missing)}")
report = json.loads((artifact / "build-report.json").read_text())
if report["compressed_bytes"] > 1_000_000_000 or not report["snapshot_authenticated"]:
    raise SystemExit("build report policy failure")
if (artifact / "finalization.log").read_text().splitlines() != ["configure", "normalize", "unmount", "fsck -fn", "compress", "manifest and provenance", "final checksums"]:
    raise SystemExit("non-normative finalization sequence")
provenance = json.loads((artifact / "provenance.json").read_text())
if not provenance["upstream_packages"] or not provenance["osq_packages"]:
    raise SystemExit("incomplete package provenance")
PY
(cd "$artifact" && shasum -a 256 -c SHA256SUMS)

remote=/var/tmp/osq-image-tests
"$builder_exec" sudo rm -rf "$remote"
"$builder_exec" mkdir -m 700 "$remote"
COPYFILE_DISABLE=1 tar --no-xattrs -cf - -C "$repo_root/out" artifacts -C "$repo_root" scripts/test/image-guest.sh |
  "$builder_exec" tar -xf - -C "$remote"
"$builder_exec" sudo bash "$remote/scripts/test/image-guest.sh" "$remote" "$version" "$kernel_version" \
  > "$temporary/image-guest.log" 2>&1
"$builder_exec" cat "$remote/fsck-test.log" > "$repo_root/out/logs/IM-002.log"
"$builder_exec" cat "$remote/initramfs-contents.log" > "$repo_root/out/logs/IM-003.log"
"$builder_exec" cat "$remote/mutation-rejected.log" > "$repo_root/out/logs/IM-007.log"
"$builder_exec" sudo rm -rf "$remote"

cp "$temporary/build-one.log" "$repo_root/out/logs/IM-005-build-one.log"
cp "$temporary/build-two.log" "$repo_root/out/logs/IM-005-build-two.log"
cp "$temporary/hashes-one" "$repo_root/out/logs/IM-005-hashes-one.log"
cp "$temporary/hashes-two" "$repo_root/out/logs/IM-005-hashes-two.log"
cp "$temporary/image-guest.log" "$repo_root/out/logs/IM-004.log"
for id in IM-001 IM-006 RP-001 RP-002; do cp "$temporary/image-guest.log" "$repo_root/out/logs/$id.log"; done

python3 - "$repo_root/out/reports/g004-image-evidence.json" "$artifact" "$temporary/hashes-two" <<'PY'
import json, pathlib, sys
destination, artifact, hashes = map(pathlib.Path, sys.argv[1:])
records = []
for line in hashes.read_text().splitlines():
    digest, path = line.split(None, 1); records.append({"path": path, "sha256": digest})
report = json.loads((artifact / "build-report.json").read_text())
value = {"schema_version": 1, "result": "PASS", "same_key_complete_builds": "byte-identical",
         "tests": {key: "PASS" for key in ["BS-007", "IM-001", "IM-002", "IM-003", "IM-004", "IM-005", "IM-006", "IM-007", "RP-001", "RP-002"]},
         "raw_bytes": report["raw_bytes"], "compressed_bytes": report["compressed_bytes"],
         "hashes": records, "logs": ["out/logs/IM-001.log", "out/logs/IM-002.log", "out/logs/IM-003.log", "out/logs/IM-004.log", "out/logs/IM-005-build-one.log", "out/logs/IM-005-build-two.log", "out/logs/IM-006.log", "out/logs/IM-007.log", "out/logs/RP-001.log", "out/logs/RP-002.log"]}
destination.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")
PY
printf 'OSQ: BS-007 IM-001 IM-002 IM-003 IM-004 IM-005 IM-006 IM-007 RP-001 RP-002 PASS\n'
