#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

workspace=$1
expected_fingerprint=$2
expected_epoch=$3
codex_url=$4
codex_sha256=$5
agy_url=$6
agy_sha256=$7
log=$workspace/repository-tests.log
: > "$log"
exec > >(tee -a "$log") 2>&1

new_root() {
  local root=$1 repo=$2
  rm -rf "$root"
  mkdir -p "$root/etc/apt" "$root/var/lib/apt/lists/partial" "$root/var/lib/dpkg" \
    "$root/var/cache/apt/archives/partial" "$root/usr/share/keyrings"
  : > "$root/var/lib/dpkg/status"
  local keyring_deb
  keyring_deb=$(find "$repo/pool" -name 'osq-repo-keyring_*.deb' -type f)
  [[ $(printf '%s\n' "$keyring_deb" | wc -l) == 1 ]] || return 1
  dpkg-deb -x "$keyring_deb" "$root/bootstrap"
  cp "$root/bootstrap/usr/share/keyrings/osq-dev-archive-keyring.gpg" "$root/usr/share/keyrings/"
  local actual
  actual=$(gpg --batch --with-colons --show-keys "$root/usr/share/keyrings/osq-dev-archive-keyring.gpg" |
    awk -F: '$1=="fpr" {print $10; exit}')
  [[ "$actual" == "$expected_fingerprint" ]]
  printf 'deb [arch=arm64 signed-by=%s] file:%s osq main\n' \
    "$root/usr/share/keyrings/osq-dev-archive-keyring.gpg" "$repo" > "$root/etc/apt/sources.list"
}

apt_cmd() {
  local root=$1
  shift
  apt-get -o Dir::State="$root/var/lib/apt" \
    -o Dir::State::status="$root/var/lib/dpkg/status" \
    -o Dir::Cache="$root/var/cache/apt" \
    -o Dir::Etc="$root/etc/apt" \
    -o Dir::Etc::sourcelist="$root/etc/apt/sources.list" \
    -o Dir::Etc::sourceparts=- \
    -o APT::Architecture=arm64 -o APT::Architectures::=arm64 \
    -o Acquire::Languages=none -o Acquire::AllowInsecureRepositories=false \
    -o Acquire::AllowDowngradeToInsecureRepositories=false -o Debug::NoLocking=1 \
    -o DPkg::Options::="--root=$root" -o DPkg::Options::="--admindir=$root/var/lib/dpkg" \
    -o DPkg::Options::=--force-script-chrootless "$@"
}

repo_v1=$workspace/repository-v1
repo_v2=$workspace/repository-v2
repo_current=$workspace/repository
root=$workspace/apt-root
new_root "$root" "$repo_v1"
apt_cmd "$root" update
printf 'RP-003 PASS: signed InRelease accepted with only exported development public key\n'
[[ $(wc -l < "$root/etc/apt/sources.list") == 1 ]]
grep -F "file:$repo_v1" "$root/etc/apt/sources.list" >/dev/null
if grep -E 'https?://' "$root/etc/apt/sources.list" >/dev/null; then exit 1; fi
printf 'RP-004 PASS: isolated file repository is the only configured origin\n'

for provenance_repo in "$repo_v1" "$repo_current"; do
python3 - "$provenance_repo" "$codex_url" "$codex_sha256" "$agy_url" "$agy_sha256" <<'PY'
import hashlib, json, pathlib, subprocess, sys
repo = pathlib.Path(sys.argv[1])
records = json.loads((repo / "provenance.json").read_text())
required = {"name", "version", "architecture", "sha256", "upstream_uri", "source_package", "license_reference", "verification_result"}
assert records
for record in records:
    if record["name"] == "osq-codex":
        assert set(record) == required | {"upstream_sha256"}
        assert record["upstream_uri"] == sys.argv[2] and record["upstream_sha256"] == sys.argv[3]
    elif record["name"] == "osq-agy":
        assert set(record) == required | {"upstream_sha256"}
        assert record["upstream_uri"] == sys.argv[4] and record["upstream_sha256"] == sys.argv[5]
    elif record["upstream_uri"].startswith("https://snapshot.debian.org/archive/debian/"):
        assert set(record) == required and record["verification_result"].startswith("Locked Debian snapshot")
    else:
        assert set(record) == required and record["upstream_uri"].startswith("local://packages/")
    assert record["source_package"] and record["license_reference"] and record["verification_result"]
    matches = [p for p in repo.glob("pool/**/*.deb") if subprocess.check_output(["dpkg-deb", "-f", str(p), "Package"], text=True).strip() == record["name"]]
    matches = [p for p in matches if subprocess.check_output(["dpkg-deb", "-f", str(p), "Version"], text=True).strip() == record["version"]]
    assert len(matches) == 1 and hashlib.sha256(matches[0].read_bytes()).hexdigest() == record["sha256"]
PY
done
grep -F '"upstream_uri": "https://snapshot.debian.org/archive/debian/' "$repo_current/provenance.json" >/dev/null
printf 'RP-005 PASS: complete package provenance matches repository bytes\n'

# The approved Debian subset resolves and verifies from the signed OS-Q
# repository alone, starting from an empty package database.
mirror_root=$workspace/apt-mirror-root
new_root "$mirror_root" "$repo_current"
apt_cmd "$mirror_root" update
apt_cmd "$mirror_root" --download-only -y install git jq less nano rsync unzip zip > "$workspace/mirror-download.log"
grep -Fx 'Download complete and in download only mode' "$workspace/mirror-download.log" >/dev/null
printf 'RP-MIRROR PASS: approved Debian subset resolves from the signed OS-Q repository\n'

mapfile -t codex_debs < <(find "$repo_v1/pool" -name 'osq-codex_*.deb' -type f | LC_ALL=C sort)
[[ ${#codex_debs[@]} == 1 && ! -L ${codex_debs[0]} ]] || exit 1
codex_deb=${codex_debs[0]}
[[ $(dpkg-deb -f "$codex_deb" Package) == osq-codex ]]
[[ $(dpkg-deb -f "$codex_deb" Version) == 0.1.0-dev2 ]]
[[ $(dpkg-deb -f "$codex_deb" Architecture) == arm64 ]]
codex_root=$workspace/codex-package
dpkg-deb --extract "$codex_deb" "$codex_root"
[[ $("$codex_root/usr/lib/osq/codex/codex" --version) == 'codex-cli 0.146.1' ]]
[[ $(stat -c '%a' "$codex_root/usr/lib/osq/codex/codex") == 755 ]]
[[ $(cat "$codex_root/usr/bin/codex") == $'#!/bin/sh\nexec /usr/lib/osq/codex/codex --config '\''cli_auth_credentials_store="keyring"'\'' "$@"' ]]
for binary in osq-codexd osq-codex-launch osq-codex-broker osq-codex-approval-fixture; do
  [[ $(stat -c '%a:%u:%g' "$codex_root/usr/lib/osq/$binary") == 755:0:0 ]]
  [[ $(head -c 4 "$codex_root/usr/lib/osq/$binary" | od -An -tx1 | tr -d ' \n') == 7f454c46 ]]
done
# Nothing but the pinned CLI directory and the four compiled programs may ship here.
[[ $(find "$codex_root/usr/lib/osq" -mindepth 1 -maxdepth 1 | LC_ALL=C sort | tr '\n' ' ') == \
  "$codex_root/usr/lib/osq/codex $codex_root/usr/lib/osq/osq-codex-approval-fixture $codex_root/usr/lib/osq/osq-codex-broker $codex_root/usr/lib/osq/osq-codex-launch $codex_root/usr/lib/osq/osq-codexd " ]]
[[ $(stat -c '%a:%u:%g' "$codex_root/usr/lib/systemd/user/osq-codexd.socket") == 644:0:0 ]]
[[ $(stat -c '%a:%u:%g' "$codex_root/usr/lib/systemd/user/osq-codexd.service") == 644:0:0 ]]
[[ $(stat -c '%a:%u:%g' "$codex_root/usr/lib/systemd/user-preset/90-osq-codex.preset") == 644:0:0 ]]
grep -Fx 'ListenStream=%t/osq-codexd.sock' "$codex_root/usr/lib/systemd/user/osq-codexd.socket" >/dev/null
grep -Fx 'SocketMode=0600' "$codex_root/usr/lib/systemd/user/osq-codexd.socket" >/dev/null
[[ $(cat "$codex_root/usr/lib/systemd/user-preset/90-osq-codex.preset") == $'enable osq-codexd.socket\ndisable osq-codexd.service' ]]
printf 'RP-CX-001 PASS: signed osq-codex package runs pinned ARM64 CLI\n'

agy_debs=$(find "$repo_current/pool" -name 'osq-agy_*.deb' -type f | LC_ALL=C sort)
[[ -n $agy_debs && $(printf '%s\n' "$agy_debs" | wc -l) == 1 ]]
agy_deb=$agy_debs
[[ $(dpkg-deb -f "$agy_deb" Architecture) == arm64 ]]
[[ $(dpkg-deb -f "$agy_deb" Depends) == 'ca-certificates (= 20250419), dbus (= 1.16.2-2), gnome-keyring (= 48.0-1), libc6 (= 2.41-12+deb13u3), libpam-gnome-keyring (= 48.0-1)' ]]
agy_root=$workspace/agy-package-check
rm -rf "$agy_root"
mkdir -p "$agy_root"
dpkg-deb -x "$agy_deb" "$agy_root"
[[ ! -L "$agy_root/usr/lib/osq/agy/agy" && -x "$agy_root/usr/lib/osq/agy/agy" ]]
[[ $(stat -c '%a' "$agy_root/usr/lib/osq/agy/agy") == 755 ]]
[[ $("$agy_root/usr/lib/osq/agy/agy" --version) == '1.5.14' ]]
for binary in osq-agyd osq-agy-launch osq-agy-broker; do
  [[ ! -L "$agy_root/usr/lib/osq/$binary" && -x "$agy_root/usr/lib/osq/$binary" ]]
  [[ $(stat -c '%a' "$agy_root/usr/lib/osq/$binary") == 755 ]]
done
python3 - "$agy_root" <<'PY'
import pathlib, struct, sys
root = pathlib.Path(sys.argv[1])
for name in ("osq-agyd", "osq-agy-launch", "osq-agy-broker"):
    data = (root / "usr/lib/osq" / name).read_bytes()
    assert data[:4] == b"\x7fELF" and data[4] == 2 and data[5] == 1
    assert struct.unpack_from("<H", data, 18)[0] == 183
assert sorted(p.name for p in (root / "usr/lib/osq").iterdir()) == [
    "agy", "osq-agy-broker", "osq-agy-launch", "osq-agyd",
]
PY
[[ ! -L "$agy_root/usr/bin/agy" && $(stat -c '%a' "$agy_root/usr/bin/agy") == 755 ]]
[[ ! -L "$agy_root/usr/bin/agy-login" && $(stat -c '%a' "$agy_root/usr/bin/agy-login") == 755 ]]
[[ $(cat "$agy_root/usr/bin/agy") == $'#!/bin/sh\nexec /usr/lib/osq/agy/agy "$@"' ]]
[[ $(cat "$agy_root/usr/bin/agy-login") == $'#!/bin/sh\nexec /usr/lib/osq/agy/agy acp --login' ]]
[[ $(stat -c '%a' "$agy_root/etc/osq-agy/settings.json") == 644 ]]
[[ $(stat -c '%a' "$agy_root/etc/sudoers.d/osq-agy") == 440 ]]
[[ $(cat "$agy_root/etc/sudoers.d/osq-agy") == 'admin ALL=(root) NOPASSWD:NOSETENV: /usr/lib/osq/osq-agy-broker ""' ]]
/usr/sbin/visudo -cf "$agy_root/etc/sudoers.d/osq-agy" >/dev/null
[[ $(stat -c '%a' "$agy_root/usr/share/osq-agy/allowed-services") == 644 ]]
[[ $(cat "$agy_root/usr/share/osq-agy/allowed-services") == 'fstrim.service' ]]
[[ $(stat -c '%a' "$agy_root/usr/share/osq-agy/broker-request.schema.json") == 644 ]]
[[ $(stat -c '%a' "$agy_root/usr/share/osq-agy/task-result.schema.json") == 644 ]]
[[ $(stat -c '%a' "$agy_root/usr/share/applications/osq-agy.desktop") == 644 ]]
[[ $(stat -c '%a' "$agy_root/usr/share/doc/osq-agy/runtime-source.sha256") == 644 ]]
[[ $(stat -c '%a' "$agy_root/usr/share/doc/osq-agy/upstream-provenance.json") == 644 ]]
grep -Fx 'ListenStream=%t/osq-agyd.sock' "$agy_root/usr/lib/systemd/user/osq-agyd.socket" >/dev/null
grep -Fx 'SocketMode=0600' "$agy_root/usr/lib/systemd/user/osq-agyd.socket" >/dev/null
grep -Fx 'ExecStart=/usr/lib/osq/osq-agyd' "$agy_root/usr/lib/systemd/user/osq-agyd.service" >/dev/null
[[ $(cat "$agy_root/usr/lib/systemd/user-preset/90-osq-agy.preset") == $'enable osq-agyd.socket\ndisable osq-agyd.service' ]]
printf 'RP-AGY-001 PASS: signed osq-agy package runs pinned ARM64 CLI\n'

keyring_deb=$(find "$repo_v1/pool" -name 'osq-repo-keyring_*.deb' -type f)
[[ $(dpkg-deb -f "$keyring_deb" Package) == osq-repo-keyring ]]
[[ $(dpkg-deb -f "$keyring_deb" Version) == 0.1.0-dev1 ]]
[[ $(dpkg-deb -f "$keyring_deb" Architecture) == all ]]

DEBIAN_FRONTEND=noninteractive apt_cmd "$root" -y install osq-repo-keyring osq-upgrade-fixture
[[ $(/bin/sh "$root/usr/bin/osq-upgrade-fixture") == v1 ]]
installed_fingerprint=$(cat "$root/usr/share/doc/osq-repo-keyring/key-fingerprint")
[[ "$installed_fingerprint" == "$expected_fingerprint" ]]
sed -i "s|file:$repo_v1|file:$repo_v2|" "$root/etc/apt/sources.list"
apt_cmd "$root" update
DEBIAN_FRONTEND=noninteractive apt_cmd "$root" -y upgrade
[[ $(/bin/sh "$root/usr/bin/osq-upgrade-fixture") == v2 ]]
DEBIAN_FRONTEND=noninteractive apt_cmd "$root" -y purge osq-upgrade-fixture
[[ ! -e "$root/usr/bin/osq-upgrade-fixture" ]]
if grep -q '^Package: osq-upgrade-fixture$' "$root/var/lib/dpkg/status"; then exit 1; fi
printf 'RP-006 CP-001 PASS: keyring bootstrap and signed v1/install/v2/upgrade/remove lifecycle\n'

DEBIAN_FRONTEND=noninteractive apt_cmd "$root" -y install osq-multi-dep
for package in osq-dependency-a osq-dependency-b osq-multi-dep; do
  dpkg-query --admindir="$root/var/lib/dpkg" -W -f='${db:Status-Abbrev}\n' "$package" | grep -E '^ii' >/dev/null
done
[[ $(/bin/sh "$root/usr/bin/osq-multi-dep") == 'osq-multi-dep 1.0.0-1' ]]
printf 'CP-008 PASS: multiple dependencies resolved solely from OS-Q repository\n'

DEBIAN_FRONTEND=noninteractive apt_cmd "$root" -y install osq-dev-tools osq-compat-fixtures
[[ -x "$root/usr/bin/osq-dev-info" ]]
[[ $(/bin/sh "$root/usr/bin/osq-dev-info" | cut -d= -f1 | paste -sd, -) == os,kernel,root,home,shares,rosetta ]]
[[ $(dpkg-query --admindir="$root/var/lib/dpkg" -W -f='${Version}' osq-base) == 0.1.0-dev8 ]]
[[ $(dpkg-query --admindir="$root/var/lib/dpkg" -W -f='${Version}' osq-dev-tools) == 0.1.0-dev8 ]]
[[ $(dpkg-query --admindir="$root/var/lib/dpkg" -W -f='${Version}' osq-compat-fixtures) == 0.1.0-dev1 ]]
[[ $(cat "$root/etc/hosts") == $'127.0.0.1 localhost\n127.0.1.1 osq\n\n::1 localhost ip6-localhost ip6-loopback\nff02::1 ip6-allnodes\nff02::2 ip6-allrouters' ]]
grep -Fx 'What=osq-repo' "$root/etc/systemd/system/run-osq-repo.mount" >/dev/null
grep -Fx 'Where=/run/osq/repo' "$root/etc/systemd/system/run-osq-repo.mount" >/dev/null
grep -Fx 'Options=ro,nosuid,nodev,noexec' "$root/etc/systemd/system/run-osq-repo.mount" >/dev/null
grep -Fx 'URIs: file:/run/osq/repo' "$root/etc/apt/sources.list.d/osq.sources" >/dev/null
grep -Fx 'Signed-By: /usr/share/keyrings/osq-dev-archive-keyring.gpg' "$root/etc/apt/sources.list.d/osq.sources" >/dev/null
[[ $(cat "$root/etc/systemd/logind.conf.d/10-osq-power-key.conf") == $'[Login]\nHandlePowerKey=poweroff' ]]
linger=$root/var/lib/systemd/linger
[[ -d "$linger" && ! -L "$linger" && $(stat -c '%a:%u:%g' "$linger") == 755:0:0 ]]
[[ -z $(find "$linger" -mindepth 1 -print -quit) ]]
[[ ! -e "$root/etc/systemd/system/systemd-logind.service.d/10-osq-read-only-root.conf" ]]
[[ $(cat "$root/etc/sudoers.d/osq-developer") == $'developer ALL=(root) NOPASSWD: /usr/bin/systemd-run --quiet --collect --no-block --unit\\=osq-poweroff --on-active\\=1s --timer-property\\=AccuracySec\\=100ms /usr/bin/systemctl --no-block poweroff\ndeveloper ALL=(root) NOPASSWD: /usr/lib/osq/osq-compat-root cp-001\ndeveloper ALL=(root) NOPASSWD: /usr/lib/osq/osq-compat-root cp-007\ndeveloper ALL=(root) NOPASSWD: /usr/lib/osq/osq-compat-root cp-008' ]]
[[ $(stat -c '%a:%u:%g' "$root/etc/sudoers.d/osq-developer") == 440:0:0 ]]
visudo -cf "$root/etc/sudoers.d/osq-developer" >/dev/null
for script in osq-init-ssh osq-ready osq-compat-root; do
  [[ $(stat -c '%a:%u:%g' "$root/usr/lib/osq/$script") == 755:0:0 ]]
  sh -n "$root/usr/lib/osq/$script"
done
helper=$root/usr/lib/osq/osq-compat-root
if "$helper" unknown > "$workspace/helper-unknown.log" 2>&1; then exit 1; else helper_status=$?; fi
[[ "$helper_status" == 64 ]]
if "$helper" cp-001 extra > "$workspace/helper-extra.log" 2>&1; then exit 1; else helper_status=$?; fi
[[ "$helper_status" == 64 ]]
helper_test_root=$workspace/helper-negative
mkdir -p "$helper_test_root/etc/apt/sources.list.d" "$helper_test_root/run/osq/repo"
sed -e "s|^canonical_source=.*|canonical_source=$helper_test_root/etc/apt/sources.list.d/osq.sources|" \
  -e "s|^apt_configuration_root=.*|apt_configuration_root=$helper_test_root/etc/apt|" \
  -e "s|^temporary_source=.*|temporary_source=$helper_test_root/run/osq/osq-compat.sources|" \
  -e "s|^repository_root=.*|repository_root=$helper_test_root/run/osq/repo|" \
  "$helper" > "$helper_test_root/osq-compat-root"
chmod 0755 "$helper_test_root/osq-compat-root"
printf 'tampered\n' > "$helper_test_root/etc/apt/sources.list.d/osq.sources"
if "$helper_test_root/osq-compat-root" cp-007 > "$workspace/helper-tamper.log" 2>&1; then exit 1; else helper_status=$?; fi
[[ "$helper_status" == 65 ]]
grep -F 'canonical_source_tampered' "$workspace/helper-tamper.log" >/dev/null
rm "$helper_test_root/etc/apt/sources.list.d/osq.sources"
printf 'target\n' > "$helper_test_root/source-target"
ln -s "$helper_test_root/source-target" "$helper_test_root/etc/apt/sources.list.d/osq.sources"
if "$helper_test_root/osq-compat-root" cp-007 > "$workspace/helper-symlink.log" 2>&1; then exit 1; else helper_status=$?; fi
[[ "$helper_status" == 65 ]]
grep -F 'canonical_source_not_regular' "$workspace/helper-symlink.log" >/dev/null
if grep -F 'rosetta-activate' "$root/etc/sudoers.d/osq-developer" >/dev/null; then exit 1; fi
grep -Fx 'ConditionKernelCommandLine=osq.rosetta=1' "$root/etc/systemd/system/osq-rosetta.service" >/dev/null
grep -Fx 'ExecStart=/usr/lib/osq/osq-compat-root rosetta-activate' "$root/etc/systemd/system/osq-rosetta.service" >/dev/null
grep -Fx 'enable osq-rosetta.service' "$root/usr/lib/systemd/system-preset/90-osq.preset" >/dev/null
grep -F -- "--credentials yes --preserve yes --fix-binary yes" "$helper" >/dev/null
grep -F "mount -t virtiofs -o ro,nosuid,nodev osq-rosetta" "$helper" >/dev/null
grep -F "for flag in P O C F" "$helper" >/dev/null
grep -F "magic 7f454c4602010100000000000000000002003e00" "$helper" >/dev/null
grep -F "mask fffffffffffefe00fffffffffffffffffeffffff" "$helper" >/dev/null
if grep -F "mount -t virtiofs -o ro,nosuid,nodev,noexec osq-rosetta" "$helper" >/dev/null; then exit 1; fi
if grep -F '@FIXTURE_' "$helper" >/dev/null; then exit 1; fi

compat_root=$root/usr/lib/osq/compat/x86_64
[[ $(stat -c '%a:%u:%g' "$compat_root/static/busybox") == 755:0:0 ]]
[[ $(stat -c '%a:%u:%g' "$compat_root/dynamic/bin/hello") == 755:0:0 ]]
[[ $(sha256sum "$compat_root/static/busybox" | awk '{print $1}') == 4575a4dfc5486e6d89e5256916b1f01756d98010d372a067c94fa14b7eec60a7 ]]
[[ $(sha256sum "$compat_root/dynamic/bin/hello" | awk '{print $1}') == bfda3fef063414535d116a04689caf300568e0691318bcf255f932930508311b ]]
[[ $(sha256sum "$compat_root/dynamic/lib/ld-linux-x86-64.so.2" | awk '{print $1}') == 438c546d8e8cc48496bf3a95f753051afd9db66a629a74e31a9ded71586b56e0 ]]
[[ $(sha256sum "$compat_root/dynamic/lib/libc.so.6" | awk '{print $1}') == fa430b8f298f817a266046af84a77533185ad6fc4406c7d3787b5a0a0c207826 ]]
fixture_docs=$root/usr/share/doc/osq-compat-fixtures
grep -Fx 'busybox-static|1:1.37.0-6+b8|amd64|73efc773b070ea220c5d7cb2d12206ec235c46b03a9ad133d1f6a7ca62201e41' "$fixture_docs/fixture-lock.txt" >/dev/null
grep -Fx 'hello|2.10-5|amd64|4536aabbb75ec21ffe161099ee4b97274945770bdb0682e25ec322421211ca5e' "$fixture_docs/fixture-lock.txt" >/dev/null
grep -Fx 'libc6|2.41-12+deb13u3|amd64|8ffd13165b9ee3f067e2ee670df718e48c1bdaa18676ac93d1de761dbbb3913c' "$fixture_docs/fixture-lock.txt" >/dev/null
for package in busybox hello libc6; do [[ -s "$fixture_docs/upstream/$package.copyright" ]]; done
python3 - "$fixture_docs/provenance.json" <<'PY'
import json, pathlib, sys
value = json.loads(pathlib.Path(sys.argv[1]).read_text())
assert value["packages_amd64_sha256"] == "3ab4e811cf4f3e5a335d382c58cc19d85f1abe7a4ef4689160ca1f637fa0e9b3"
assert [row["name"] for row in value["packages"]] == ["busybox-static", "hello", "libc6"]
assert all(row["architecture"] == "amd64" for row in value["packages"])
PY
grep -F '/usr/sbin/usermod --password NP developer' "$root/usr/lib/osq/osq-init-ssh" >/dev/null
grep -F "print \$2 }' /etc/shadow)\" = NP" "$root/usr/lib/osq/osq-ready" >/dev/null
grep -Fx 'Before=ssh.service' "$root/etc/systemd/system/osq-init.service" >/dev/null
grep -Fx 'After=network-online.target osq-init.service ssh.service' "$root/etc/systemd/system/osq-ready.service" >/dev/null
grep -Fx 'ConditionPathExists=/home/developer/.ssh/authorized_keys' \
  "$root/etc/systemd/system/ssh.service.d/10-osq-runtime-key.conf" >/dev/null
grep -Fx 'enable osq-init.service' "$root/usr/lib/systemd/system-preset/90-osq.preset" >/dev/null
grep -Fx 'enable osq-ready.service' "$root/usr/lib/systemd/system-preset/90-osq.preset" >/dev/null
if grep -q '^osq-init ' "$root/etc/fstab"; then exit 1; fi
if find "$root/root" "$root/home" -type f -name authorized_keys -print -quit 2>/dev/null | grep .; then exit 1; fi
if find "$root/etc/ssh" -type f -name 'ssh_host_*' -print -quit | grep .; then exit 1; fi
printf 'RP-006 PASS: osq-base and osq-dev-tools contents install and execute with fixed read-only transport\n'

for version in v1 v2; do
  diff -qr "$workspace/repository-$version" "$repo_current/compat/$version" >/dev/null
done
python3 - "$repo_current" <<'PY'
import pathlib, subprocess, sys
repo = pathlib.Path(sys.argv[1])
packages = (repo / "dists/osq/main/binary-arm64/Packages").read_text()
versions = sorted(line.split(": ", 1)[1] for line in packages.splitlines() if line.startswith("Version: ") and line.endswith(".0.0-1"))
assert "1.0.0-1" in versions and "2.0.0-1" in versions
fixtures = sorted(repo.glob("pool/main/o/osq-upgrade-fixture/*.deb"))
assert len(fixtures) == 2
assert {subprocess.check_output(["dpkg-deb", "-f", str(path), "Version"], text=True).strip() for path in fixtures} == {"1.0.0-1", "2.0.0-1"}
PY
printf 'RP-006 PASS: current repository embeds signed deterministic compat/v1 and compat/v2 snapshots\n'

tampered=$workspace/tampered-inrelease
cp -a "$repo_v2" "$tampered"
printf 'tamper\n' >> "$tampered/dists/osq/InRelease"
new_root "$workspace/tampered-root" "$tampered"
if apt_cmd "$workspace/tampered-root" update; then exit 1; fi
[[ ! -s "$workspace/tampered-root/var/lib/dpkg/status" ]]
printf 'NG-001 PASS: tampered InRelease rejected with no fallback\n'

tampered_detached=$workspace/tampered-release
cp -a "$repo_v2" "$tampered_detached"
rm "$tampered_detached/dists/osq/InRelease"
printf 'tamper\n' >> "$tampered_detached/dists/osq/Release.gpg"
new_root "$workspace/tampered-release-root" "$tampered_detached"
if apt_cmd "$workspace/tampered-release-root" update; then exit 1; fi
printf 'NG-001 PASS: tampered detached Release signature rejected\n'

corrupt=$workspace/corrupt-deb
cp -a "$repo_v2" "$corrupt"
corrupt_deb=$(find "$corrupt/pool" -name 'osq-upgrade-fixture_*.deb')
printf X | dd of="$corrupt_deb" bs=1 seek=32 conv=notrunc status=none
new_root "$workspace/corrupt-root" "$corrupt"
apt_cmd "$workspace/corrupt-root" update
if DEBIAN_FRONTEND=noninteractive apt_cmd "$workspace/corrupt-root" -y install osq-upgrade-fixture; then exit 1; fi
[[ ! -e "$workspace/corrupt-root/usr/bin/osq-upgrade-fixture" ]]
printf 'NG-002 PASS: corrupt deb rejected by signed index checksum before execution\n'

wrong=$workspace/wrong-arch
mkdir -p "$wrong/DEBIAN" "$wrong/usr/bin"
cat > "$wrong/DEBIAN/control" <<'EOF'
Package: osq-wrong-arch
Version: 1.0.0-1
Architecture: amd64
Maintainer: OS-Q Development <devnull@os-q.invalid>
Description: wrong architecture negative fixture
EOF
printf '#!/bin/sh\nexit 99\n' > "$wrong/usr/bin/osq-wrong-arch"
chmod 0755 "$wrong/usr/bin/osq-wrong-arch"
dpkg-deb --root-owner-group --build "$wrong" "$workspace/osq-wrong-arch_1.0.0-1_amd64.deb" >/dev/null
if dpkg --root="$root" --admindir="$root/var/lib/dpkg" --unpack "$workspace/osq-wrong-arch_1.0.0-1_amd64.deb"; then exit 1; fi
[[ ! -e "$root/usr/bin/osq-wrong-arch" ]]
printf 'NG-003 PASS: amd64 deb rejected on native arm64 dpkg path\n'

before=$(sha256sum "$root/var/lib/dpkg/status")
if DEBIAN_FRONTEND=noninteractive apt_cmd "$root" -y install osq-missing-dep-fixture; then exit 1; fi
after=$(sha256sum "$root/var/lib/dpkg/status")
[[ "$before" == "$after" ]]
printf 'NG-004 PASS: missing dependency rejected with package state unchanged\n'

for repo in "$repo_v1" "$repo_v2"; do
  for section in MD5Sum SHA1 SHA256 SHA512; do grep -Fx "$section:" "$repo/dists/osq/Release" >/dev/null; done
  for index in Packages Packages.gz Packages.xz; do grep -F " main/binary-arm64/$index" "$repo/dists/osq/Release" >/dev/null; done
  gpgv --keyring "$root/usr/share/keyrings/osq-dev-archive-keyring.gpg" "$repo/dists/osq/InRelease" >/dev/null
  gpgv --keyring "$root/usr/share/keyrings/osq-dev-archive-keyring.gpg" "$repo/dists/osq/Release.gpg" "$repo/dists/osq/Release" >/dev/null
done
[[ $(cat "$workspace/signing-epoch.txt") == "$expected_epoch" ]]
printf 'RP-003 PASS: Release has four digest sections and all three deterministic index forms\n'
