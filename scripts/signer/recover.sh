#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)
limactl=${OSQ_LIMACTL:-$repo_root/out/tools/lima/bin/limactl}
lima_home=${OSQ_LIMA_HOME:-${LIMA_HOME:-$HOME/.lima}}
state_root=${OSQ_SIGNER_STATE_ROOT:-$repo_root/out/signer}
lock_file=${OSQ_LOCK_FILE:-$repo_root/config/versions.lock}
image_receipt=${OSQ_BUILDER_IMAGE_RECEIPT:-$repo_root/out/cache/builder-image/receipt.json}
signer_list=$repo_root/config/packages/signer.list
render=$repo_root/scripts/signer/render-config.py
lock_dir=$state_root/locks/signer.lock
owner=$lock_dir/owner.json
[[ -f "$owner" && ! -L "$owner" && $(stat -f '%Lp' "$owner") == 600 ]] || {
  printf 'OSQ_E_SIGNER_RECOVERY: 0600 regular non-symlink owned receipt required\n' >&2; exit 65;
}
owner_fields=$(python3 - "$owner" <<'PY'
import json, re, sys
value = json.load(open(sys.argv[1], encoding="utf-8"))
required = {"schema_version", "operation", "nonce", "instance_name", "hostagent_pid", "status",
            "config_sha256", "image_sha256", "image_sha512", "subset_sha256", "instance_dir",
            "vm_type", "architecture", "instance_json_sha256"}
if set(value) != required or value["schema_version"] != 1 or value["status"] != "OWNED":
    raise SystemExit("OSQ_E_SIGNER_RECOVERY: ownership receipt contract")
prefix = "r" if value["operation"] == "sign" else "k"
if value["operation"] not in {"keygen", "migrate", "sign"} or not re.fullmatch(r"[0-9a-f]{20}", value["nonce"]):
    raise SystemExit("OSQ_E_SIGNER_RECOVERY: ownership identity")
if value["instance_name"] != f"osqs-{prefix}-{value['nonce']}":
    raise SystemExit("OSQ_E_SIGNER_RECOVERY: instance identity")
if value["hostagent_pid"] and not re.fullmatch(r"[1-9][0-9]*", value["hostagent_pid"]):
    raise SystemExit("OSQ_E_SIGNER_RECOVERY: hostagent PID")
for key in ("config_sha256", "image_sha256", "subset_sha256"):
    if not re.fullmatch(r"[0-9a-f]{64}", value[key]):
        raise SystemExit("OSQ_E_SIGNER_RECOVERY: digest binding")
if not re.fullmatch(r"[0-9a-f]{128}", value["image_sha512"]):
    raise SystemExit("OSQ_E_SIGNER_RECOVERY: image digest binding")
if not re.fullmatch(r"[0-9a-f]{64}", value["instance_json_sha256"]):
    raise SystemExit("OSQ_E_SIGNER_RECOVERY: instance JSON binding")
if value["vm_type"] != "vz" or value["architecture"] != "aarch64":
    raise SystemExit("OSQ_E_SIGNER_RECOVERY: VM binding")
print("|".join((value["operation"], value["nonce"], value["instance_name"], value["hostagent_pid"],
                value["config_sha256"], value["image_sha256"], value["image_sha512"], value["subset_sha256"],
                value["instance_dir"], value["vm_type"], value["architecture"], value["instance_json_sha256"])))
PY
)
IFS='|' read -r operation nonce instance_name hostagent_pid config_sha256 image_sha256 image_sha512 subset_sha256 \
  owner_instance_dir owner_vm_type owner_arch instance_json_sha256 <<< "$owner_fields"
[[ "$instance_name" =~ ^osqs-[kr]-[0-9a-f]{20}$ ]] || { printf 'OSQ_E_SIGNER_RECOVERY: signer identity\n' >&2; exit 65; }
instance_dir=$lima_home/$instance_name
[[ "$owner_instance_dir" == "$instance_dir" ]] || { printf 'OSQ_E_SIGNER_RECOVERY: instance directory binding\n' >&2; exit 65; }
config=$state_root/configs/$instance_name.yaml
[[ -f "$signer_list" && ! -L "$signer_list" ]] || { printf 'OSQ_E_SIGNER_RECOVERY: signer list missing\n' >&2; exit 65; }
[[ $(shasum -a 256 "$signer_list" | awk '{print $1}') == "$subset_sha256" ]] || {
  printf 'OSQ_E_SIGNER_RECOVERY: signer subset drift\n' >&2; exit 65;
}
if [[ -e "$config" || -L "$config" ]]; then
  [[ -f "$config" && ! -L "$config" && $(stat -f '%Lp' "$config") == 600 ]] || {
    printf 'OSQ_E_SIGNER_RECOVERY: signer config type/mode\n' >&2; exit 65;
  }
  [[ $(shasum -a 256 "$config" | awk '{print $1}') == "$config_sha256" ]] || {
    printf 'OSQ_E_SIGNER_RECOVERY: signer config drift\n' >&2; exit 65;
  }
  recovery_template=$config
else
  recovery_template=$repo_root/builder/lima/osq-signer.yaml
fi
recovery_config=$lock_dir/recovery-render.yaml
IFS='|' read -r verified_image_sha256 verified_image_sha512 verified_config_sha256 < <(
  "$render" --template "$recovery_template" --receipt "$image_receipt" --lock "$lock_file" --output "$recovery_config"
)
rm -f "$recovery_config"
[[ "$verified_image_sha256" == "$image_sha256" && "$verified_image_sha512" == "$image_sha512" ]] || {
  printf 'OSQ_E_SIGNER_RECOVERY: verified base image drift\n' >&2; exit 65;
}
[[ "$verified_config_sha256" == "$config_sha256" ]] || {
  printf 'OSQ_E_SIGNER_RECOVERY: rendered signer config drift\n' >&2; exit 65;
}
instance_json=$lock_dir/instance.json
if [[ -e "$instance_json" || -L "$instance_json" ]]; then
  [[ -f "$instance_json" && ! -L "$instance_json" && $(stat -f '%Lp' "$instance_json") == 600 ]] || {
    printf 'OSQ_E_SIGNER_RECOVERY: instance JSON type/mode\n' >&2; exit 65;
  }
  [[ $(shasum -a 256 "$instance_json" | awk '{print $1}') == "$instance_json_sha256" ]] || {
    printf 'OSQ_E_SIGNER_RECOVERY: instance JSON drift\n' >&2; exit 65;
  }
fi
list_output=$($limactl list --format '{{.Name}}') || {
  printf 'OSQ_E_SIGNER_RECOVERY: Lima name list unavailable\n' >&2; exit 65;
}
if grep -Fxq "$instance_name" <<< "$list_output"; then
  current_list=$lock_dir/current-list.json
  "$limactl" list --json > "$current_list" || { printf 'OSQ_E_SIGNER_RECOVERY: Lima JSON unavailable\n' >&2; exit 65; }
  if ! python3 - "$current_list" "$instance_name" "$owner_instance_dir" "$hostagent_pid" "$owner_vm_type" "$owner_arch" <<'PY'
import json, pathlib, sys
path, name, directory, pid, vm_type, arch = sys.argv[1:]
entries = [json.loads(line) for line in pathlib.Path(path).read_text(encoding="utf-8").splitlines() if line]
matches = [entry for entry in entries if entry.get("name") == name]
if len(matches) != 1:
    raise SystemExit("OSQ_E_SIGNER_RECOVERY: exact active instance missing")
entry = matches[0]
if entry.get("dir") != directory or str(entry.get("hostAgentPID")) != pid \
        or entry.get("vmType") != vm_type or entry.get("arch") != arch:
    raise SystemExit("OSQ_E_SIGNER_RECOVERY: active instance ownership mismatch")
PY
  then
    rm -f "$current_list"
    exit 65
  fi
  rm -f "$current_list"
  "$limactl" delete --force "$instance_name" || { printf 'OSQ_E_SIGNER_RECOVERY: delete failed\n' >&2; exit 65; }
elif [[ -e "$instance_dir" || -L "$instance_dir" ]]; then
  [[ -d "$instance_dir" && ! -L "$instance_dir" ]] || {
    printf 'OSQ_E_SIGNER_RECOVERY: owned instance directory type mismatch\n' >&2; exit 65;
  }
  "$limactl" delete --force "$instance_name" || { printf 'OSQ_E_SIGNER_RECOVERY: residue delete failed\n' >&2; exit 65; }
fi
attempts=60
[[ ${OSQ_SIGNER_TESTING:-0} == 1 && ${OSQ_SIGNER_ABSENCE_ATTEMPTS:-} =~ ^[1-9][0-9]*$ ]] && \
  attempts=$OSQ_SIGNER_ABSENCE_ATTEMPTS
absent=0
for ((attempt=1; attempt<=attempts; attempt++)); do
  list_output=$($limactl list --format '{{.Name}}' 2>/dev/null) || list_output=$instance_name
  if ! grep -Fxq "$instance_name" <<< "$list_output" \
    && [[ ! -e "$instance_dir" && ! -L "$instance_dir" ]] \
    && [[ ! -e "$instance_dir/diffdisk" && ! -e "$instance_dir/diffdisk.qcow2" ]] \
    && { [[ -z "$hostagent_pid" ]] || ! kill -0 "$hostagent_pid" 2>/dev/null; }; then
    absent=1
    break
  fi
  (( attempt < attempts )) && sleep 0.5
done
[[ "$absent" -eq 1 ]] || { printf 'OSQ_E_SIGNER_RECOVERY: owned lifecycle residue\n' >&2; exit 65; }
pending=$state_root/pending/$instance_name
rm -rf "$pending"
rm -f "$config"
rm -rf "$lock_dir"
printf 'OSQ: recovered exact owned signer %s; unrelated instances untouched\n' "$instance_name"
