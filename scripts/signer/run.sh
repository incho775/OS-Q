#!/usr/bin/env bash
set -Eeuo pipefail
IFS=$'\n\t'

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)
operation=
epoch=
fingerprint=
material=
unsigned=
output=
while (( $# )); do
  case "$1" in
    --operation) operation=${2:-}; shift 2 ;;
    --epoch) epoch=${2:-}; shift 2 ;;
    --fingerprint) fingerprint=${2:-}; shift 2 ;;
    --private) material=${2:-}; shift 2 ;;
    --unsigned) unsigned=${2:-}; shift 2 ;;
    --output) output=${2:-}; shift 2 ;;
    *) printf 'OSQ_E_SIGNER_USAGE: unknown argument\n' >&2; exit 64 ;;
  esac
done
case "$operation" in keygen|migrate|sign) ;; *) printf 'OSQ_E_SIGNER_USAGE: operation\n' >&2; exit 64 ;; esac
[[ "$epoch" =~ ^[0-9]+$ && -n "$output" ]] || { printf 'OSQ_E_SIGNER_USAGE: epoch/output\n' >&2; exit 64; }
if [[ "$operation" == migrate || "$operation" == sign ]]; then
  [[ -f "$material" && ! -L "$material" ]] || { printf 'OSQ_E_SIGNER_INPUT: key material\n' >&2; exit 65; }
  [[ $(stat -f '%Lp' "$material") == 600 ]] || { printf 'OSQ_E_SIGNER_INPUT: key material mode\n' >&2; exit 65; }
fi
if [[ "$operation" == sign ]]; then
  [[ "$fingerprint" =~ ^[0-9A-F]{40}$ ]] || { printf 'OSQ_E_SIGNER_INPUT: fingerprint\n' >&2; exit 65; }
  [[ -d "$unsigned" && ! -L "$unsigned" ]] || { printf 'OSQ_E_SIGNER_INPUT: unsigned repository root\n' >&2; exit 65; }
  for name in repository repository-v1 repository-v2; do
    [[ -f "$unsigned/$name/dists/osq/Release" && ! -e "$unsigned/$name/dists/osq/InRelease" \
      && ! -e "$unsigned/$name/dists/osq/Release.gpg" ]] || {
      printf 'OSQ_E_SIGNER_INPUT: repository is not unsigned\n' >&2; exit 65;
    }
  done
fi
[[ ! -e "$output" && ! -L "$output" ]] || { printf 'OSQ_E_SIGNER_OUTPUT: output already exists\n' >&2; exit 65; }

lock_file=${OSQ_LOCK_FILE:-$repo_root/config/versions.lock}
limactl=${OSQ_LIMACTL:-$repo_root/out/tools/lima/bin/limactl}
lima_home=${OSQ_LIMA_HOME:-${LIMA_HOME:-$HOME/.lima}}
state_root=${OSQ_SIGNER_STATE_ROOT:-$repo_root/out/signer}
report_root=${OSQ_SIGNER_REPORT_ROOT:-$repo_root/out/reports}
image_receipt=${OSQ_BUILDER_IMAGE_RECEIPT:-$repo_root/out/cache/builder-image/receipt.json}
template=$repo_root/builder/lima/osq-signer.yaml
signer_top=$repo_root/config/packages/signer.top-level
signer_list=$repo_root/config/packages/signer.list
builder_list=$repo_root/config/packages/builder.list
package_guest=$repo_root/scripts/builder/package-lock-guest.sh
exec_signer=$repo_root/scripts/signer/exec.sh
render=$repo_root/scripts/signer/render-config.py
receipt_validator=$repo_root/scripts/signer/validate-lifecycle.py
atomic_publish=$repo_root/scripts/signer/atomic-publish.py
if [[ ${OSQ_SIGNER_TESTING:-0} == 1 && -n ${OSQ_SIGNER_RECEIPT_VALIDATOR:-} ]]; then
  receipt_validator=$OSQ_SIGNER_RECEIPT_VALIDATOR
fi
value() { awk -F= -v key="$1" '$1==key {print substr($0, index($0, "=") + 1)}' "$lock_file"; }
sha256() { shasum -a 256 "$1" | awk '{print $1}'; }

[[ -f "$lock_file" && ! -L "$lock_file" ]] || { printf 'OSQ_E_SIGNER_INPUT: lock\n' >&2; exit 65; }
[[ "$state_root" != / && "$state_root" != "$HOME" && ${#state_root} -gt 8 ]] || {
  printf 'OSQ_E_SIGNER_STATE: unsafe state root\n' >&2; exit 65;
}
for path in "$template" "$signer_top" "$signer_list" "$builder_list" "$package_guest" "$atomic_publish"; do
  [[ -f "$path" && ! -L "$path" ]] || { printf 'OSQ_E_SIGNER_INPUT: required signer input\n' >&2; exit 65; }
done
expected_lima=$(value LIMA_VERSION)
actual_lima=$($limactl --version | awk '{print $NF}')
[[ "$expected_lima" == 1.1.1 && "$actual_lima" == "$expected_lima" ]] || {
  printf 'OSQ_E_SIGNER_LIMA: locked Lima 1.1.1 is required\n' >&2; exit 65;
}
mkdir -p "$state_root/locks" "$state_root/pending" "$state_root/configs" "$report_root"
lock_dir=$state_root/locks/signer.lock
if ! mkdir "$lock_dir" 2>/dev/null; then
  printf 'OSQ_E_SIGNER_LOCK: signer lock exists; run signer recovery only after ownership review\n' >&2
  exit 65
fi
chmod 700 "$lock_dir"

nonce_index=0
next_nonce() {
  local candidate
  if [[ ${OSQ_SIGNER_TESTING:-0} == 1 && -n ${OSQ_SIGNER_NONCES:-} ]]; then
    IFS=',' read -r -a candidates <<< "$OSQ_SIGNER_NONCES"
    (( nonce_index < ${#candidates[@]} )) || return 1
    candidate=${candidates[$nonce_index]}
    nonce_index=$((nonce_index + 1))
  else
    candidate=$(python3 -c 'import secrets; print(secrets.token_hex(10))')
  fi
  REPLY=$candidate
}
prefix=k
[[ "$operation" == sign ]] && prefix=r
nonce=
instance_name=
for _attempt in 1 2 3 4 5; do
  next_nonce || break
  nonce=$REPLY
  [[ "$nonce" =~ ^[0-9a-f]{20}$ ]] || {
    rm -rf "$lock_dir"
    printf 'OSQ_E_SIGNER_NONCE: invalid 80-bit nonce\n' >&2
    exit 65
  }
  candidate=osqs-$prefix-$nonce
  candidate_pending=$state_root/pending/$candidate
  candidate_config=$state_root/configs/$candidate.yaml
  candidate_report=$report_root/signer-$operation-$nonce.json
  if ! "$limactl" list --format '{{.Name}}' | grep -Fxq "$candidate" \
    && [[ ! -e "$candidate_pending" && ! -L "$candidate_pending" \
      && ! -e "$candidate_config" && ! -L "$candidate_config" \
      && ! -e "$candidate_report" && ! -L "$candidate_report" ]]; then
    instance_name=$candidate
    break
  fi
done
[[ "$instance_name" =~ ^osqs-[kr]-[0-9a-f]{20}$ ]] || {
  rm -rf "$lock_dir"
  printf 'OSQ_E_SIGNER_COLLISION: five signer names unavailable\n' >&2; exit 65;
}

pending=$state_root/pending/$instance_name
config=$state_root/configs/$instance_name.yaml
instance_dir=$lima_home/$instance_name
mkdir -m 700 "$pending"
config_sha256=$(printf '%064d' 0)
image_sha256=$(printf '%064d' 0)
image_sha512=$(printf '%0128d' 0)
subset_sha256=$(sha256 "$signer_list")
hostagent_pid=
actual_instance_dir=$instance_dir
actual_vm_type=vz
actual_arch=aarch64
instance_json_sha256=$(printf '%064d' 0)
start_attempted=0
private_builder_transfer_count=0
tmpfs_check=FAIL
swap_check=FAIL
core_check=FAIL

write_owner() {
  python3 - "$lock_dir/owner.json" "$operation" "$nonce" "$instance_name" "${hostagent_pid:-}" \
    "$config_sha256" "$image_sha256" "$image_sha512" "$subset_sha256" "$actual_instance_dir" \
    "$actual_vm_type" "$actual_arch" "$instance_json_sha256" <<'PY'
import json, pathlib, sys
path = pathlib.Path(sys.argv[1])
temporary = path.with_suffix(".tmp")
temporary.write_text(json.dumps({
    "schema_version": 1, "operation": sys.argv[2], "nonce": sys.argv[3],
    "instance_name": sys.argv[4], "hostagent_pid": sys.argv[5], "status": "OWNED",
    "config_sha256": sys.argv[6], "image_sha256": sys.argv[7],
    "image_sha512": sys.argv[8], "subset_sha256": sys.argv[9],
    "instance_dir": sys.argv[10], "vm_type": sys.argv[11], "architecture": sys.argv[12],
    "instance_json_sha256": sys.argv[13],
}, sort_keys=True) + "\n", encoding="utf-8")
temporary.chmod(0o600)
temporary.replace(path)
PY
}
capture_actual_instance() {
  local expected_pid=${1:-} listing=$lock_dir/list.json normalized=$lock_dir/instance.json fields
  "$limactl" list --json > "$listing" || return 1
  fields=$(python3 - "$listing" "$normalized" "$instance_name" "$instance_dir" "$expected_pid" <<'PY'
import json, pathlib, sys
source, destination, expected_name, expected_dir, expected_pid = sys.argv[1:]
entries = [json.loads(line) for line in pathlib.Path(source).read_text(encoding="utf-8").splitlines() if line]
matches = [entry for entry in entries if entry.get("name") == expected_name]
if len(matches) != 1:
    raise SystemExit(1)
entry = matches[0]
required = {"name": expected_name, "dir": expected_dir, "vmType": "vz", "arch": "aarch64"}
if any(entry.get(key) != value for key, value in required.items()):
    raise SystemExit("OSQ_E_SIGNER_OWNERSHIP: actual Lima instance binding mismatch")
pid = entry.get("hostAgentPID")
if not isinstance(pid, int) or pid <= 0:
    raise SystemExit("OSQ_E_SIGNER_OWNERSHIP: actual hostagent PID missing")
if expected_pid and str(pid) != expected_pid:
    raise SystemExit("OSQ_E_SIGNER_OWNERSHIP: actual hostagent PID mismatch")
normalized = {**required, "hostAgentPID": pid}
path = pathlib.Path(destination)
path.write_text(json.dumps(normalized, sort_keys=True) + "\n", encoding="utf-8")
path.chmod(0o600)
print(f"{expected_dir}|{pid}|vz|aarch64")
PY
) || return 1
  IFS='|' read -r actual_instance_dir hostagent_pid actual_vm_type actual_arch <<< "$fields"
  instance_json_sha256=$(sha256 "$normalized")
  rm -f "$listing"
}
write_owner

cleanup() {
  local primary_status=$? cleanup_status=0 final_status=FAIL receipt_status=0 output_published=0
  local delete_check=FAIL list_check=FAIL dir_check=FAIL diffdisk_check=FAIL pid_check=FAIL
  trap - EXIT HUP INT TERM
  set +e
  if [[ "$start_attempted" -eq 1 ]]; then
    if [[ ! "$hostagent_pid" =~ ^[1-9][0-9]*$ ]]; then
      for candidate_pid in "$instance_dir/ha.pid" "$instance_dir/hostagent.pid"; do
        if [[ -f "$candidate_pid" ]]; then hostagent_pid=$(tr -d '[:space:]' < "$candidate_pid"); break; fi
      done
      write_owner || cleanup_status=65
    fi
    before_list=$($limactl list --format '{{.Name}}' 2>/dev/null)
    before_list_status=$?
    if [[ "$before_list_status" -ne 0 ]]; then
      cleanup_status=65
    elif grep -Fxq "$instance_name" <<< "$before_list"; then
      if [[ "$cleanup_status" -eq 0 ]] \
        && capture_actual_instance "$hostagent_pid" >/dev/null 2>&1 \
        && write_owner \
        && "$limactl" delete --force "$instance_name" >/dev/null 2>&1; then
        delete_check=PASS
      else
        cleanup_status=65
      fi
    elif [[ ! -e "$instance_dir" && ! -L "$instance_dir" ]]; then
      delete_check=PASS
    elif [[ "$cleanup_status" -eq 0 ]] \
      && "$limactl" delete --force "$instance_name" >/dev/null 2>&1; then
      delete_check=PASS
    else
      cleanup_status=65
    fi
    attempts=60
    [[ ${OSQ_SIGNER_TESTING:-0} == 1 && ${OSQ_SIGNER_ABSENCE_ATTEMPTS:-} =~ ^[1-9][0-9]*$ ]] && \
      attempts=$OSQ_SIGNER_ABSENCE_ATTEMPTS
    for ((attempt=1; attempt<=attempts; attempt++)); do
      list_check=FAIL; dir_check=FAIL; diffdisk_check=FAIL; pid_check=FAIL
      list_output=$($limactl list --format '{{.Name}}' 2>/dev/null)
      list_status=$?
      [[ "$list_status" -eq 0 ]] && ! grep -Fxq "$instance_name" <<< "$list_output" && list_check=PASS
      [[ ! -e "$instance_dir" && ! -L "$instance_dir" ]] && dir_check=PASS
      [[ ! -e "$instance_dir/diffdisk" && ! -e "$instance_dir/diffdisk.qcow2" ]] && diffdisk_check=PASS
      if [[ "$hostagent_pid" =~ ^[1-9][0-9]*$ ]]; then
        ! kill -0 "$hostagent_pid" 2>/dev/null && pid_check=PASS
      elif [[ "$list_check:$dir_check" == PASS:PASS ]]; then
        pid_check=PASS
      fi
      [[ "$list_check:$dir_check:$diffdisk_check:$pid_check" == PASS:PASS:PASS:PASS ]] && break
      (( attempt < attempts )) && sleep 0.5
    done
    [[ "$list_check:$dir_check:$diffdisk_check:$pid_check" == PASS:PASS:PASS:PASS ]] || cleanup_status=65
  else
    delete_check=PASS; list_check=PASS; dir_check=PASS; diffdisk_check=PASS; pid_check=PASS
  fi
  if [[ "$primary_status" -eq 0 && "$cleanup_status" -eq 0 \
    && "$tmpfs_check:$swap_check:$core_check" == PASS:PASS:PASS ]]; then
    final_status=PASS
  elif [[ "$primary_status" -eq 0 ]]; then
    cleanup_status=65
  fi
  if [[ "$final_status" != PASS ]]; then
    rm -rf "$pending"
  fi
  receipt=$lock_dir/lifecycle.json
  python3 - "$receipt" "$operation" "$nonce" "$instance_name" "$config_sha256" "$image_sha256" \
    "$image_sha512" "$subset_sha256" "$tmpfs_check" "$swap_check" "$core_check" \
    "$private_builder_transfer_count" "$delete_check" "$list_check" "$dir_check" \
    "$diffdisk_check" "$pid_check" "$primary_status" "$cleanup_status" "$final_status" <<'PY'
import json, pathlib, sys
(path, operation, nonce, name, config_sha, image_sha, image_sha512, subset_sha,
 tmpfs_check, swap_check, core_check, transfer_count, delete_check, list_check, dir_check, diffdisk_check, pid_check,
 primary_status, cleanup_status, status) = sys.argv[1:]
value = {
    "schema_version": 1, "operation": operation, "nonce": nonce, "instance_name": name,
    "config_sha256": config_sha, "image_sha256": image_sha, "image_sha512": image_sha512,
    "subset_sha256": subset_sha, "tmpfs_check": tmpfs_check, "swap_check": swap_check,
    "core_check": core_check,
    "private_builder_transfer_count": int(transfer_count), "delete_check": delete_check,
    "list_absence_check": list_check, "instance_dir_absence_check": dir_check,
    "diffdisk_absence_check": diffdisk_check, "hostagent_pid_absence_check": pid_check,
    "primary_status": int(primary_status), "cleanup_status": int(cleanup_status), "status": status,
}
destination = pathlib.Path(path)
destination.parent.mkdir(parents=True, exist_ok=True)
temporary = destination.with_suffix(destination.suffix + ".tmp")
temporary.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")
temporary.chmod(0o600)
temporary.replace(destination)
PY
  receipt_status=$?
  if [[ "$final_status" == PASS && "$receipt_status" -eq 0 ]]; then
    "$receipt_validator" "$receipt" >/dev/null || receipt_status=65
  fi
  if [[ "$final_status" == PASS && "$cleanup_status" -eq 0 && "$receipt_status" -eq 0 ]]; then
    mkdir -p "$(dirname "$output")"
    chmod -R go-rwx "$pending"
    if python3 "$atomic_publish" "$pending" "$output" >/dev/null 2>&1 \
      && [[ ! -e "$pending" && ! -L "$pending" && -d "$output" ]]; then
      output_published=1
    else
      cleanup_status=65
    fi
  fi
  if [[ "$final_status" == PASS && "$cleanup_status" -eq 0 && "$receipt_status" -eq 0 ]]; then
    final_receipt=$report_root/signer-$operation-$nonce.json
    if ! python3 - "$receipt" "$final_receipt" <<'PY'
import os, sys
source, destination = sys.argv[1:]
os.link(source, destination, follow_symlinks=False)
os.unlink(source)
PY
    then
      cleanup_status=65
    fi
  fi
  if [[ "$cleanup_status" -eq 0 && "$receipt_status" -eq 0 ]]; then
    rm -f "$config" "$lock_dir/instance.json"
    rm -rf "$lock_dir"
  else
    if [[ "$output_published" -eq 1 ]]; then rm -rf "$output"; fi
    printf 'OSQ_E_SIGNER_CLEANUP: owned signer residue retained for exact recovery\n' >&2
    exit 65
  fi
  if [[ "$primary_status" -ne 0 ]]; then exit "$primary_status"; fi
  [[ "$final_status" == PASS ]] || exit 65
  exit 0
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

IFS='|' read -r image_sha256 image_sha512 config_sha256 < <(
  "$render" --template "$template" --receipt "$image_receipt" --lock "$lock_file" --output "$config"
)
write_owner
start_attempted=1
"$limactl" start --name "$instance_name" "$config"
capture_actual_instance || { printf 'OSQ_E_SIGNER_LIFECYCLE: actual instance binding unavailable\n' >&2; exit 65; }
write_owner

"$exec_signer" "$instance_name" sudo tee /run/package-lock-guest.sh < "$package_guest" >/dev/null
"$exec_signer" "$instance_name" sudo tee /run/signer.top-level < "$signer_top" >/dev/null
"$exec_signer" "$instance_name" sudo tee /run/signer.list < "$signer_list" >/dev/null
"$exec_signer" "$instance_name" sudo tee /run/builder.list < "$builder_list" >/dev/null
"$exec_signer" "$instance_name" sudo bash /run/package-lock-guest.sh provision-subset \
  "$(value DEBIAN_SNAPSHOT_URI)" "$(value DEBIAN_SUITE)" \
  "$(value DEBIAN_INRELEASE_SHA256)" "$(value DEBIAN_RELEASE_SHA256)" \
  "$(value DEBIAN_PACKAGES_ARM64_SHA256)" "$(value DEBIAN_PACKAGES_ALL_SHA256)" \
  /run/signer.top-level /run/signer.list /run/builder.list

if [[ "$operation" == keygen || "$operation" == migrate ]]; then
  "$exec_signer" "$instance_name" sudo tee /run/keygen-guest.sh < "$repo_root/scripts/signer/keygen-guest.sh" >/dev/null
  if [[ "$operation" == keygen ]]; then
    "$exec_signer" "$instance_name" sudo bash /run/keygen-guest.sh generate "$nonce" "$epoch"
  else
    "$exec_signer" "$instance_name" sudo bash /run/keygen-guest.sh migrate "$nonce" "$epoch" < "$material"
  fi
  if [[ "$operation" == keygen ]]; then
    "$exec_signer" "$instance_name" sudo bash /run/keygen-guest.sh export-private "$nonce" > "$pending/osq-repo-signing-private.asc"
    chmod 600 "$pending/osq-repo-signing-private.asc"
  fi
  "$exec_signer" "$instance_name" sudo bash /run/keygen-guest.sh export-public "$nonce" > "$pending/osq-repo-signing-public.gpg"
  "$exec_signer" "$instance_name" sudo bash /run/keygen-guest.sh fingerprint "$nonce" > "$pending/fingerprint"
  chmod 600 "$pending/osq-repo-signing-public.gpg" "$pending/fingerprint"
else
  "$exec_signer" "$instance_name" sudo tee /run/sign-guest.sh < "$repo_root/scripts/signer/sign-guest.sh" >/dev/null
  "$exec_signer" "$instance_name" sudo bash /run/sign-guest.sh prepare "$nonce"
  COPYFILE_DISABLE=1 tar --no-xattrs -cf - -C "$unsigned" \
    repository/dists repository-v1/dists repository-v2/dists |
    "$exec_signer" "$instance_name" sudo tar -xf - -C "/run/osq-signer-$nonce/unsigned"
  "$exec_signer" "$instance_name" sudo bash /run/sign-guest.sh sign "$nonce" "$epoch" "$fingerprint" < "$material"
  for name in repository repository-v1 repository-v2; do
    cp -a "$unsigned/$name" "$pending/$name"
    rm -rf "$pending/$name/dists"
  done
  "$exec_signer" "$instance_name" sudo bash /run/sign-guest.sh export "$nonce" | tar -xf - -C "$pending"
fi
security_status=$($exec_signer "$instance_name" sudo cat "/run/osq-signer-$nonce/security.status")
if [[ "$security_status" == 'OSQ_SIGNER_SECURITY tmpfs=tmpfs swap=0 core=0' ]]; then
  tmpfs_check=PASS
  swap_check=PASS
  core_check=PASS
else
  printf 'OSQ_E_SIGNER_SECURITY: guest security marker mismatch\n' >&2
  exit 65
fi
