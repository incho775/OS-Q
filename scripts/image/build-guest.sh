#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

workspace=$1
lock=$workspace/config/versions.lock
value() { awk -F= -v key="$1" '$1==key {print substr($0, index($0, "=") + 1)}' "$lock"; }
fail() { printf 'OSQ_E_IMAGE_BUILD: %s\n' "$*" >&2; exit 65; }
digest() { sha256sum "$1" | awk '{print $1}'; }

version=$(value PRODUCT_VERSION)
architecture=$(value TARGET_ARCHITECTURE)
suite=$(value DEBIAN_SUITE)
snapshot=$(value DEBIAN_SNAPSHOT_URI)
epoch=$(value OSQ_REPO_SIGNING_EPOCH)
kernel_version=$(value KERNEL_VERSION)
expected_fingerprint=$(value OSQ_REPO_KEY_FINGERPRINT)
expected_identity=${OSQ_EXPECTED_BUILDER_IDENTITY:?builder identity gate missing}
actual_identity="$(uname -m)|$(. /etc/os-release; printf %s "$ID:$VERSION_ID")|$(mmdebstrap --version | head -1)|$(systemd-detect-virt)"
[[ "$architecture" == arm64 && "$suite" == trixie ]] || fail 'locked target must be Debian trixie arm64'
[[ "$snapshot" =~ ^https://snapshot\.debian\.org/archive/debian/[0-9]{8}T[0-9]{6}Z/$ ]] || fail 'snapshot is not immutable'
[[ "$actual_identity" == "$expected_identity" && "$(cat "$workspace/builder-identity.txt")" == "$expected_identity" ]] || fail "builder identity mismatch: $actual_identity"
[[ "$(cat "$workspace/signing-fingerprint.txt")" == "$expected_fingerprint" ]] || fail 'repository signing identity mismatch'
[[ "$(cat "$workspace/signing-epoch.txt")" == "$epoch" ]] || fail 'repository signing epoch mismatch'
[[ ! -e "$workspace/rootfs" && ! -e "$workspace/disk.raw" ]] || fail 'builder workspace is not clean'
[[ $(findmnt -rn -o TARGET | grep -Fxc "$workspace/mnt" || true) == 0 ]] || fail 'builder workspace has a stale mount'

export SOURCE_DATE_EPOCH=$epoch TZ=UTC LC_ALL=C
work=$workspace/work
rootfs=$workspace/rootfs
artifact_dir=$workspace/out/artifacts/$version
mkdir -p "$work" "$artifact_dir"

# RP-001: authenticate and bind the exact Debian snapshot metadata before mmdebstrap.
curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 \
  -o "$work/InRelease" "${snapshot}dists/${suite}/InRelease"
[[ $(digest "$work/InRelease") == "$(value DEBIAN_INRELEASE_SHA256)" ]] || fail 'InRelease digest mismatch'
gpgv --keyring /usr/share/keyrings/debian-archive-keyring.gpg --output "$work/Release" "$work/InRelease" >/dev/null 2>&1 || fail 'Debian InRelease signature invalid'
[[ $(digest "$work/Release") == "$(value DEBIAN_RELEASE_SHA256)" ]] || fail 'authenticated Release digest mismatch'
for arch in arm64 all; do
  curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 \
    -o "$work/Packages-$arch.xz" "${snapshot}dists/${suite}/main/binary-${arch}/Packages.xz"
  expected_key=DEBIAN_PACKAGES_${arch^^}_SHA256
  [[ $(digest "$work/Packages-$arch.xz") == "$(value "$expected_key")" ]] || fail "$arch Packages digest mismatch"
  xz -dc "$work/Packages-$arch.xz" > "$work/Packages-$arch"
done

mapfile -t requested < <(awk '!/^#/ && NF {print}' "$workspace/config/packages/image.top-level")
(( ${#requested[@]} > 0 )) || fail 'empty image package input set'
include=$(IFS=,; printf '%s' "${requested[*]}")
mmdebstrap --architectures=arm64 --variant=minbase --components=main \
  --include="$include" --aptopt='Acquire::Check-Valid-Until "false";' \
  --aptopt='APT::Install-Recommends "false";' \
  "$suite" "$rootfs" \
  "deb [arch=arm64 signed-by=/usr/share/keyrings/debian-archive-keyring.gpg check-valid-until=no] $snapshot $suite main"

keyring_path=$(cat "$workspace/osq-repo-keyring-path.txt")
[[ "$keyring_path" == "pool/main/o/osq-repo-keyring/osq-repo-keyring_$(value OSQ_REPO_KEYRING_VERSION)_$(value OSQ_REPO_KEYRING_ARCHITECTURE).deb" ]] || fail 'keyring path is not the literal lock-derived value'
[[ ! "$keyring_path" =~ [*?\[] ]] || fail 'keyring path contains a glob'
keyring_deb=$workspace/repository/$keyring_path
[[ -f "$keyring_deb" && $(digest "$keyring_deb") == "$(value OSQ_REPO_KEYRING_SHA256)" ]] || fail 'repository keyring package lock mismatch'
base_deb=$(find "$workspace/repository/pool" -type f -name "osq-base_$(value OSQ_BASE_VERSION)_all.deb")
dev_deb=$(find "$workspace/repository/pool" -type f -name "osq-dev-tools_$(value OSQ_DEV_TOOLS_VERSION)_all.deb")
compat_deb=$(find "$workspace/repository/pool" -type f -name "osq-compat-fixtures_$(value OSQ_COMPAT_FIXTURES_VERSION)_arm64.deb")
mapfile -t codex_debs < <(find "$workspace/repository/pool" -type f -name "osq-codex_$(value OSQ_CODEX_VERSION)_arm64.deb" | LC_ALL=C sort)
[[ ${#codex_debs[@]} == 1 && ! -L ${codex_debs[0]} ]] || fail 'osq-codex package missing or ambiguous'
codex_deb=${codex_debs[0]}
mapfile -t agy_debs < <(find "$workspace/repository/pool" -type f -name "osq-agy_$(value OSQ_AGY_VERSION)_arm64.deb" | LC_ALL=C sort)
[[ ${#agy_debs[@]} == 1 && ! -L ${agy_debs[0]} ]] || fail 'osq-agy package missing or ambiguous'
agy_deb=${agy_debs[0]}
[[ -f "$base_deb" && -f "$dev_deb" && -f "$compat_deb" ]] || fail 'required OS-Q packages missing'
dpkg --root="$rootfs" --admindir="$rootfs/var/lib/dpkg" --install \
  "$keyring_deb" "$base_deb" "$dev_deb" "$compat_deb" "$codex_deb" "$agy_deb"

# The runtime trust boundary is the single signed read-only OS-Q file source.
# Remove every mmdebstrap-created Debian source so APT cannot fall back upstream.
while IFS= read -r source_file; do
  [[ "$source_file" == "$rootfs/etc/apt/sources.list.d/osq.sources" ]] || rm -f "$source_file"
done < <(find "$rootfs/etc/apt" -xdev \( -type f -o -type l \) \
  \( -name '*.list' -o -name '*.sources' \) -print | LC_ALL=C sort)
mapfile -t runtime_sources < <(find "$rootfs/etc/apt" -xdev \( -type f -o -type l \) \
  \( -name '*.list' -o -name '*.sources' \) -print)
[[ ${#runtime_sources[@]} == 1 && ${runtime_sources[0]} == "$rootfs/etc/apt/sources.list.d/osq.sources" ]] || \
  fail 'runtime APT source isolation failed'

chroot "$rootfs" /usr/sbin/useradd --create-home --shell /bin/bash developer
chroot "$rootfs" /usr/bin/passwd --lock developer
# admin keeps useradd's locked "!" password; LightDM logs it in automatically.
chroot "$rootfs" /usr/sbin/useradd --create-home --shell /bin/bash admin
install -d -m 0755 "$rootfs/run/osq/repo"
# UTF-8 locales for the desktop. The locales package owns /etc/locale.conf
# (/etc/default/locale links to it) and writes it empty, so LANG is set here.
printf '%s\n' 'en_US.UTF-8 UTF-8' 'ko_KR.UTF-8 UTF-8' > "$rootfs/etc/locale.gen"
chroot "$rootfs" /usr/sbin/locale-gen >/dev/null
printf 'LANG=en_US.UTF-8\n' > "$rootfs/etc/locale.conf"
systemctl --root="$rootfs" preset-all >/dev/null
systemctl --root="$rootfs" --global preset-all >/dev/null
install -d -m 0755 "$rootfs/etc/systemd/system/getty.target.wants"
ln -sfn /lib/systemd/system/serial-getty@.service "$rootfs/etc/systemd/system/getty.target.wants/serial-getty@hvc0.service"
systemctl --root="$rootfs" enable lightdm.service >/dev/null
systemctl --root="$rootfs" set-default graphical.target >/dev/null

# RP-002: every installed upstream package maps to the authenticated index and
# a freshly downloaded .deb whose identity and SHA-256 are checked.
python3 - "$rootfs" "$work/Packages-arm64" "$work/Packages-all" "$snapshot" "$work/upstream-provenance.json" <<'PY'
import hashlib, json, pathlib, subprocess, sys, time, urllib.request
root, arm, all_index, snapshot, destination = sys.argv[1:]
indexes = {}
for index in (arm, all_index):
    for paragraph in pathlib.Path(index).read_text(encoding="utf-8").split("\n\n"):
        fields = {}
        for line in paragraph.splitlines():
            if ": " in line and not line.startswith((" ", "\t")):
                key, value = line.split(": ", 1); fields[key] = value
        if all(key in fields for key in ("Package", "Version", "Architecture", "Filename", "SHA256")):
            indexes[(fields["Package"], fields["Version"], fields["Architecture"])] = fields
status = pathlib.Path(root, "var/lib/dpkg/status").read_text(encoding="utf-8")
records, download_dir = [], pathlib.Path(root).parent / "verified-debs"
download_dir.mkdir()
for paragraph in status.split("\n\n"):
    fields = {}
    for line in paragraph.splitlines():
        if ": " in line and not line.startswith((" ", "\t")):
            key, value = line.split(": ", 1); fields[key] = value
    if fields.get("Status") != "install ok installed" or fields.get("Package", "").startswith("osq-"):
        continue
    key = (fields["Package"], fields["Version"], fields["Architecture"])
    record = indexes.get(key) or indexes.get((fields["Package"], fields["Version"], "all"))
    if record is None:
        raise SystemExit(f"OSQ_E_IMAGE_BUILD: no authenticated index row for {key}")
    target = download_dir / (fields["Package"] + ".deb")
    actual = ""
    for attempt in range(4):
        try:
            with urllib.request.urlopen(snapshot + record["Filename"], timeout=60) as source, target.open("wb") as output:
                while chunk := source.read(1024 * 1024):
                    output.write(chunk)
            actual = hashlib.sha256(target.read_bytes()).hexdigest()
            if actual == record["SHA256"]:
                break
            target.unlink(missing_ok=True)
            if attempt == 3:
                raise SystemExit(f"OSQ_E_IMAGE_BUILD: .deb digest mismatch for {fields['Package']}")
            time.sleep(attempt + 1)
        except OSError:
            target.unlink(missing_ok=True)
            if attempt == 3:
                raise
            time.sleep(attempt + 1)
    def deb_field(name):
        return subprocess.check_output(["dpkg-deb", "-f", str(target), name], text=True).strip()
    if (deb_field("Package"), deb_field("Version"), deb_field("Architecture")) != key:
        raise SystemExit(f"OSQ_E_IMAGE_BUILD: .deb identity mismatch for {key}")
    records.append({"name": key[0], "version": key[1], "architecture": key[2],
                    "sha256": actual, "upstream_uri": snapshot + record["Filename"],
                    "source_package": record.get("Source", key[0]).split(" ", 1)[0],
                    "license_reference": f"/usr/share/doc/{key[0]}/copyright",
                    "verification_result": "authenticated Release/Packages and downloaded .deb SHA-256/identity verified"})
pathlib.Path(destination).write_text(json.dumps(records, indent=2, sort_keys=True) + "\n")
PY

dpkg-query --admindir="$rootfs/var/lib/dpkg" -W -f='${Package}|${Version}|${Architecture}|${db:Status-Status}\n' | LC_ALL=C sort > "$artifact_dir/package-lock.txt"
cp "$rootfs/var/lib/dpkg/status" "$artifact_dir/dpkg-status"
mapfile -t kernels < <(find "$rootfs/boot" -maxdepth 1 -type f -name 'vmlinuz-*' | LC_ALL=C sort)
(( ${#kernels[@]} == 1 )) || fail 'expected exactly one installed kernel'
kernel=${kernels[0]}
kernel_abi=${kernel##*/vmlinuz-}
initramfs=$rootfs/boot/initrd.img-$kernel_abi
[[ -f "$initramfs" ]] || fail 'initramfs for locked kernel missing'
[[ $(dpkg-query --admindir="$rootfs/var/lib/dpkg" -W -f='${Version}' "linux-image-$kernel_abi") == "$kernel_version" ]] || fail 'installed kernel package version differs from lock'
[[ "linux-image-$kernel_abi" == "$(value KERNEL_PACKAGE)" ]] || fail 'installed kernel package name differs from lock'
python3 - "$work/upstream-provenance.json" "$(value KERNEL_PACKAGE)" "$kernel_version" "$(value KERNEL_SHA256)" <<'PY' || fail 'kernel .deb digest differs from lock'
import json, sys
path, name, version, sha256 = sys.argv[1:]
rows = [row for row in json.load(open(path)) if row["name"] == name and row["version"] == version]
raise SystemExit(0 if len(rows) == 1 and rows[0]["sha256"] == sha256 else 1)
PY
cp "$kernel" "$artifact_dir/kernel-$kernel_version-arm64"
cp "$initramfs" "$artifact_dir/initramfs-$kernel_version-arm64"

# Approved volatile-state normalization is deliberately narrow and auditable.
: > "$rootfs/etc/machine-id"
rm -f "$rootfs/var/lib/dbus/machine-id" "$rootfs/etc/ssh/ssh_host_"* "$rootfs/var/log/"* "$rootfs/var/log/apt/"* 2>/dev/null || true
rm -rf "$rootfs/var/lib/apt/lists/"* "$rootfs/var/cache/apt/archives/"* "$rootfs/tmp/"* "$rootfs/var/tmp/"*
find "$rootfs" -xdev -print0 | xargs -0 touch -h -d "@$epoch"

raw=$artifact_dir/osq-$version-arm64.raw
canonical_rootfs=$workspace/canonical-rootfs
mkdir "$canonical_rootfs"
tar --sort=name --numeric-owner -cf - -C "$rootfs" . |
  tar --numeric-owner --same-owner -xf - -C "$canonical_rootfs"
truncate -s 3G "$raw"
E2FSPROGS_FAKE_TIME=$epoch mkfs.ext4 -q -F -L OSQ_ROOT -U 4f53512d-0001-4000-8000-000000000001 \
  -E lazy_itable_init=0,lazy_journal_init=0,hash_seed=4f53512d-0001-4000-8000-000000000001 \
  -d "$canonical_rootfs" "$raw"

finalization_log=$artifact_dir/finalization.log
printf '%s\n' configure normalize > "$finalization_log"
# The canonical ext4 is populated without mounting. This is the normative
# unmount barrier: prove that neither the rootfs nor raw artifact is mounted
# before integrity checking, and make no later filesystem mutation.
if findmnt -rn -o SOURCE,TARGET | grep -F "$workspace" >/dev/null; then fail 'workspace is still mounted before integrity checks'; fi
printf '%s\n' unmount >> "$finalization_log"
E2FSPROGS_FAKE_TIME=$epoch fsck.ext4 -fn "$raw" > "$artifact_dir/fsck.log" 2>&1
printf '%s\n' 'fsck -fn' >> "$finalization_log"
zstd --threads=1 -19 --no-progress -f "$raw" -o "$raw.zst"
printf '%s\n' compress >> "$finalization_log"

python3 - "$workspace" "$artifact_dir" "$version" "$kernel_version" <<'PY'
import hashlib, json, pathlib, sys
workspace, output = map(pathlib.Path, sys.argv[1:3])
version, kernel_version = sys.argv[3:5]
def sha(path): return hashlib.sha256(path.read_bytes()).hexdigest()
def artifact(name):
    path = output / name
    return {"path": f"out/artifacts/{version}/{name}", "bytes": path.stat().st_size, "sha256": sha(path)}
raw_name = f"osq-{version}-arm64.raw"
manifest = {"schema_version": 1, "product": "OS-Q", "version": version, "architecture": "arm64",
 "artifacts": {"kernel": artifact(f"kernel-{kernel_version}-arm64"),
               "initramfs": artifact(f"initramfs-{kernel_version}-arm64"),
               "base_disk": artifact(raw_name)},
 "kernel_command_line": "root=/dev/vda console=hvc0 fsck.mode=skip",
 "repository_share": {"tag": "osq-repo", "mount_path": "/run/osq/repo", "apt_source": "file:/run/osq/repo", "read_only": True},
 "base_disk_policy": {"finalized_mode": "read-only", "stateful_boot_mode": "named-disposable-full-copy"},
 "build_input_set_sha256": (workspace / "input-set-sha256.txt").read_text().strip()}
(output / "artifact-manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
upstream = json.loads((workspace / "work/upstream-provenance.json").read_text())
osq = [record for record in json.loads((workspace / "repository/provenance.json").read_text())
       if not record["upstream_uri"].startswith("https://snapshot.debian.org/")]  # mirror rows are not installed
(output / "provenance.json").write_text(json.dumps({"schema_version": 1, "upstream_packages": upstream, "osq_packages": osq}, indent=2, sort_keys=True) + "\n")
vector = {"schema_version": 1, "versions_lock_sha256": sha(workspace / "config/versions.lock"),
 "builder_identity": (workspace / "builder-identity.txt").read_text().strip(),
 "source_revision": (workspace / "source-revision.txt").read_text().strip(),
 "normalized_build_epoch": int((workspace / "signing-epoch.txt").read_text()),
 "configuration_package_input_sha256": (workspace / "input-set-sha256.txt").read_text().strip(),
 "development_signing_key_fingerprint": (workspace / "signing-fingerprint.txt").read_text().strip(),
 "development_signing_epoch": int((workspace / "signing-epoch.txt").read_text()),
 "tools": {"mmdebstrap": "1.5.7", "e2fsprogs": "1.47.2", "zstd": "1.5.7"}}
(output / "reproducibility-input-vector.json").write_text(json.dumps(vector, indent=2, sort_keys=True) + "\n")
report = {"schema_version": 1, "result": "PASS", "builder_identity": vector["builder_identity"],
 "snapshot_authenticated": True, "package_debs_verified": len(upstream), "osq_packages_installed": ["osq-repo-keyring", "osq-base", "osq-dev-tools", "osq-compat-fixtures", "osq-codex", "osq-agy"],
 "raw_bytes": (output / raw_name).stat().st_size, "compressed_bytes": (output / (raw_name + ".zst")).stat().st_size}
(output / "build-report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
PY
printf '%s\n' 'manifest and provenance' >> "$finalization_log"
printf '%s\n' 'final checksums' >> "$finalization_log"
(cd "$artifact_dir" && find . -maxdepth 1 -type f ! -name SHA256SUMS -printf '%f\0' | sort -z | xargs -0 sha256sum) > "$artifact_dir/SHA256SUMS"
chmod 0444 "$raw"
[[ $(stat -c '%a' "$raw") == 444 ]] || fail 'final raw disk is not read-only'
[[ $(stat -c '%s' "$raw.zst") -le 1000000000 ]] || fail 'compressed image exceeds 1,000,000,000 bytes'
rm -rf "$rootfs" "$canonical_rootfs" "$work" "$workspace/verified-debs"
printf 'OSQ: real mmdebstrap/ext4 image finalized\n'
