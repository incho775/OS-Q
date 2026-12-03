#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

fail() {
  printf 'OSQ_E_VM_TEST_ASSERT: %s\n' "$*" >&2
  exit 1
}

if ( [[ 1 -eq 2 ]] || fail 'assertion self-test sentinel' ) >/dev/null 2>&1; then
  fail 'assertion self-test accepted a false condition'
fi
repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)
cd "$repo_root"
mkdir -p out/logs
swift run --package-path vm-runner osq-vm-tests
swift build --package-path vm-runner -c debug
swift build --package-path vm-runner -c release
runtime_tmp=${TMPDIR:-/tmp}
before_init=$(find "$runtime_tmp" -maxdepth 1 -type d -name 'osq-init.*' -print 2>/dev/null | LC_ALL=C sort)
before_disposable=$(find out/vm/disposable -maxdepth 1 -type f -name '*.raw' -print 2>/dev/null | LC_ALL=C sort || true)
rm -f out/logs/g006-require-ssh.report.json
if ./scripts/vm/run.sh --require-ssh --run-report out/logs/g006-require-ssh.report.json >/dev/null 2>out/logs/g006-require-ssh.log; then
  ssh_status=0
else
  ssh_status=$?
fi
after_init=$(find "$runtime_tmp" -maxdepth 1 -type d -name 'osq-init.*' -print 2>/dev/null | LC_ALL=C sort)
after_disposable=$(find out/vm/disposable -maxdepth 1 -type f -name '*.raw' -print 2>/dev/null | LC_ALL=C sort || true)
[[ $ssh_status -eq 64 ]] || fail 'NG-009 exit code'
[[ $(cat out/logs/g006-require-ssh.log) == 'OSQ_E_SSH_KEY_REQUIRED' ]] || fail 'NG-009 diagnostic'
[[ ! -e out/logs/g006-require-ssh.report.json && "$before_init" == "$after_init" && "$before_disposable" == "$after_disposable" ]] || fail 'NG-009 resource residue'

fixed_runner_root=/tmp/osq-g008-runner-source
runner_bin_rel=$(cd "$repo_root/vm-runner" && swift build -c release --show-bin-path | sed "s|^$(pwd -P)/||")
fixed_runner=$fixed_runner_root/vm-runner/$runner_bin_rel/osq-vm
prebuilt_log=out/logs/g008-prebuilt-runner.log
prebuilt_lock_receipt=out/logs/g008-prebuilt-lock-receipt.json
prebuilt_second_lock_receipt=out/logs/g008-prebuilt-second-lock-receipt.json
prebuilt_source_manifest=out/logs/g008-prebuilt-source-manifest.json
prebuilt_source_receipt=out/logs/g008-prebuilt-source-receipt.json
fixed_runner_owned=0
cleanup_fixed_runner() {
  if [[ $fixed_runner_owned -eq 1 ]]; then
    python3 tests/g008/validate_rehearsal.py --release-runner-lock \
      --lock-receipt "$prebuilt_lock_receipt" >>"$prebuilt_log" 2>&1 || return 1
    fixed_runner_owned=0
    rm -f "$prebuilt_lock_receipt" "$prebuilt_second_lock_receipt" \
      "$prebuilt_source_manifest" "$prebuilt_source_receipt"
  fi
}
trap cleanup_fixed_runner EXIT HUP INT TERM
rm -f "$prebuilt_lock_receipt" "$prebuilt_second_lock_receipt" \
  "$prebuilt_source_manifest" "$prebuilt_source_receipt"
python3 tests/g008/validate_rehearsal.py --acquire-runner-lock --owner-pid "$$" \
  --receipt "$prebuilt_lock_receipt" > /dev/null
fixed_runner_owned=1
python3 scripts/test/source-tree.py snapshot --root . --output "$prebuilt_source_manifest" > /dev/null
python3 tests/g008/validate_rehearsal.py --stage-runner-source "$repo_root" \
  --source-manifest "$prebuilt_source_manifest" --destination "$fixed_runner_root" \
  --lock-receipt "$prebuilt_lock_receipt" --receipt "$prebuilt_source_receipt" > /dev/null
mkdir -p "$(dirname "$fixed_runner")"
cp -p "vm-runner/$runner_bin_rel/osq-vm" "$fixed_runner"
fixed_runner_sha=$(shasum -a 256 "$fixed_runner" | awk '{print $1}')
unset OSQ_PREBUILT_RUNNER OSQ_PREBUILT_RUNNER_SHA256
expect_prebuilt_65() {
  local label=$1
  shift
  if env "$@" ./scripts/vm/run.sh --require-ssh > /dev/null 2>"$prebuilt_log"; then
    fail "$label unexpectedly passed"
  else
    local result=$?
    [[ $result -eq 65 ]] || fail "$label exit code"
  fi
}
expect_prebuilt_65 'unpaired prebuilt path' OSQ_PREBUILT_RUNNER="$fixed_runner"
expect_prebuilt_65 'unpaired prebuilt digest' OSQ_PREBUILT_RUNNER_SHA256="$fixed_runner_sha"
expect_prebuilt_65 'relative prebuilt path' OSQ_PREBUILT_RUNNER=relative/osq-vm OSQ_PREBUILT_RUNNER_SHA256="$fixed_runner_sha"
expect_prebuilt_65 'other absolute prebuilt path' OSQ_PREBUILT_RUNNER="$repo_root/vm-runner/$runner_bin_rel/osq-vm" OSQ_PREBUILT_RUNNER_SHA256="$fixed_runner_sha"
expect_prebuilt_65 'wrong prebuilt digest' OSQ_PREBUILT_RUNNER="$fixed_runner" OSQ_PREBUILT_RUNNER_SHA256="$(printf '0%.0s' {1..64})"
chmod 0644 "$fixed_runner"
expect_prebuilt_65 'non-executable prebuilt runner' OSQ_PREBUILT_RUNNER="$fixed_runner" OSQ_PREBUILT_RUNNER_SHA256="$fixed_runner_sha"
rm -f "$fixed_runner"
ln -s "$repo_root/vm-runner/$runner_bin_rel/osq-vm" "$fixed_runner"
expect_prebuilt_65 'symlink prebuilt runner' OSQ_PREBUILT_RUNNER="$fixed_runner" OSQ_PREBUILT_RUNNER_SHA256="$fixed_runner_sha"
rm -f "$fixed_runner"
cp -p "vm-runner/$runner_bin_rel/osq-vm" "$fixed_runner"
runner_before_second_acquire=$(shasum -a 256 "$fixed_runner" | awk '{print $1}')
if python3 tests/g008/validate_rehearsal.py --acquire-runner-lock --owner-pid "$$" \
  --receipt "$prebuilt_second_lock_receipt" > /dev/null 2>"$prebuilt_log"; then
  fail 'second fixed runner lock unexpectedly passed'
else
  [[ $? -eq 65 ]] || fail 'second fixed runner lock exit code'
fi
[[ ! -e "$prebuilt_second_lock_receipt" && -d /tmp/osq-g008-runner-source.lock ]] || fail 'second lock acquisition changed ownership'
[[ $(shasum -a 256 "$fixed_runner" | awk '{print $1}') == "$runner_before_second_acquire" ]] || fail 'second lock acquisition changed runner'
rm -f out/logs/g008-prebuilt-run.report.json
if env OSQ_PREBUILT_RUNNER="$fixed_runner" OSQ_PREBUILT_RUNNER_SHA256="$fixed_runner_sha" \
  ./scripts/vm/run.sh --require-ssh --run-report out/logs/g008-prebuilt-run.report.json > /dev/null 2>"$prebuilt_log"; then
  prebuilt_status=0
else
  prebuilt_status=$?
fi
[[ $prebuilt_status -eq 64 ]] || fail 'valid prebuilt runner preflight exit code'
[[ $(cat "$prebuilt_log") == 'OSQ_E_SSH_KEY_REQUIRED' && ! -e out/logs/g008-prebuilt-run.report.json ]] || fail 'valid prebuilt runner did not reach no-VM CLI preflight'
cleanup_fixed_runner
[[ ! -e "$fixed_runner_root" && ! -L "$fixed_runner_root" \
  && ! -e /tmp/osq-g008-runner-source.lock && ! -L /tmp/osq-g008-runner-source.lock \
  && ! -e "$prebuilt_lock_receipt" && ! -e "$prebuilt_second_lock_receipt" \
  && ! -e "$prebuilt_source_manifest" && ! -e "$prebuilt_source_receipt" ]] || fail 'prebuilt lock lifecycle left residue'
trap - EXIT HUP INT TERM
forbidden_rosetta_symbol='install''Rosetta'
if grep -rn "$forbidden_rosetta_symbol" vm-runner/Sources >/dev/null; then
  fail 'G007 runner references a Rosetta installation API'
fi
grep -F 'VZLinuxRosettaDirectoryShare.availability' vm-runner/Sources/OSQVMCore/VirtualMachine.swift >/dev/null || fail 'G007 host availability probe'
grep -F 'device.share = try VZLinuxRosettaDirectoryShare()' vm-runner/Sources/OSQVMCore/VirtualMachine.swift >/dev/null || fail 'G007 Rosetta share attachment'
grep -F 'public static let virtioFSTag = "osq-rosetta"' vm-runner/Sources/OSQVMCore/RunnerModel.swift >/dev/null || fail 'G007 fixed VirtioFS tag'
grep -F 'public static let kernelOptInFlag = "osq.rosetta=1"' vm-runner/Sources/OSQVMCore/RunnerModel.swift >/dev/null || fail 'G007 kernel opt-in flag'
./scripts/contracts/validate.py >/dev/null
bash -n scripts/vm/run.sh scripts/test/vm.sh
printf 'OSQ: VM-001 VM-002 VM-003 VM-010 VM-011 NG-008 NG-009 G007-HOST UNIT PASS\n'
