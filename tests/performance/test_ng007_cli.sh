#!/usr/bin/env bash
set -Eeuo pipefail
IFS=$'\n\t'

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)
cd "$repo_root"
fixture=$(mktemp -d out/artifacts/ng007-cli.XXXXXX)
runner=vm-runner/.build/debug/osq-vm

cleanup() {
  case "$fixture" in "$repo_root"/out/artifacts/ng007-cli.*|out/artifacts/ng007-cli.*) rm -rf "$fixture" ;; esac
}
trap cleanup EXIT HUP INT TERM

python3 - "$fixture" <<'PY'
import hashlib, json, pathlib, sys
directory=pathlib.Path(sys.argv[1])
values={"kernel":b"kernel", "initramfs":b"initramfs", "disk.raw":b"disk"}
for name,data in values.items():
    (directory/name).write_bytes(data)
def record(name):
    data=values[name]
    return {"path":(directory/name).as_posix(),"bytes":len(data),"sha256":hashlib.sha256(data).hexdigest()}
manifest={
    "schema_version":1,"product":"OS-Q","version":"ng007","architecture":"arm64",
    "artifacts":{"kernel":record("kernel"),"initramfs":record("initramfs"),"base_disk":record("disk.raw")},
    "kernel_command_line":"root=/dev/vda console=hvc0",
    "repository_share":{"tag":"osq-repo","mount_path":"/run/osq/repo","apt_source":"file:/run/osq/repo","read_only":True},
    "base_disk_policy":{"finalized_mode":"read-only","stateful_boot_mode":"named-disposable-full-copy"},
    "build_input_set_sha256":"a"*64,
}
(directory/"artifact-manifest.json").write_text(json.dumps(manifest,sort_keys=True)+"\n")
PY
chmod 0644 "$fixture/disk.raw"
swift build --package-path vm-runner -c debug >/dev/null
if "$runner" --preflight-only --manifest "$fixture/artifact-manifest.json" >/dev/null 2>"$fixture/stderr"; then
  status=0
else
  status=$?
fi
[[ $status -eq 65 ]] || { printf 'NG007 CLI exit mismatch: %s\n' "$status" >&2; exit 1; }
[[ $(cat "$fixture/stderr") == 'OSQ_E_VALIDATION: base disk must be a regular non-symlink file with mode 0444' ]] || { printf 'NG007 CLI diagnostic mismatch\n' >&2; exit 1; }
chmod 0444 "$fixture/disk.raw"
"$runner" --preflight-only --manifest "$fixture/artifact-manifest.json" >/dev/null 2>"$fixture/valid.stderr"
[[ ! -s "$fixture/valid.stderr" ]] || { printf 'NG007 valid preflight stderr\n' >&2; exit 1; }
printf 'OSQ: NG-007 CLI writable-base preflight PASS\n'
