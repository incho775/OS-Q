#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

workspace=$1
version=$2
kernel_version=$3
artifact=$workspace/artifacts/$version
raw=$artifact/osq-$version-arm64.raw
mountpoint=$workspace/mnt
loop=
cleanup() {
  mountpoint -q "$mountpoint" && umount "$mountpoint" || true
  [[ -n ${loop:-} ]] && losetup -d "$loop" || true
}
trap cleanup EXIT

before=$(sha256sum "$raw" | awk '{print $1}')
[[ $(stat -c '%a' "$raw") == 444 ]]
fsck.ext4 -fn "$raw" > "$workspace/fsck-test.log" 2>&1
loop=$(losetup --find --show --read-only "$raw")
mkdir -p "$mountpoint"
mount -o ro,noload "$loop" "$mountpoint"

cmp "$mountpoint/var/lib/dpkg/status" "$artifact/dpkg-status"
grep -Fx 'PRETTY_NAME="OS-Q 0.1.0-dev"' "$mountpoint/etc/os-release"
grep -F 'OS-Q 0.1.0-dev' "$mountpoint/etc/issue"
[[ $(readlink "$mountpoint/etc/os-release") == ../usr/lib/os-release ]]
[[ -f "$mountpoint/usr/lib/os-release.debian" && -f "$mountpoint/etc/issue.debian" ]]
[[ $(grep -cx osq-base "$mountpoint/var/lib/dpkg/diversions") == 2 ]]
[[ $(cat "$mountpoint/etc/hostname") == osq ]]
[[ $(cat "$mountpoint/etc/hosts") == $'127.0.0.1 localhost\n127.0.1.1 osq\n\n::1 localhost ip6-localhost ip6-loopback\nff02::1 ip6-allnodes\nff02::2 ip6-allrouters' ]]
grep -Fx '/dev/vda / ext4 defaults,errors=remount-ro 0 1' "$mountpoint/etc/fstab"
if grep -qF 'osq-repo' "$mountpoint/etc/fstab"; then exit 1; fi
grep -Fx 'DHCP=yes' "$mountpoint/etc/systemd/network/20-osq.network"
grep -Fx 'SendRelease=no' "$mountpoint/etc/systemd/network/20-osq.network"
grep -Fx 'PasswordAuthentication no' "$mountpoint/etc/ssh/sshd_config.d/10-osq-secure.conf"
grep -Fx 'PermitRootLogin no' "$mountpoint/etc/ssh/sshd_config.d/10-osq-secure.conf"
grep -Fx 'AuthenticationMethods publickey' "$mountpoint/etc/ssh/sshd_config.d/10-osq-secure.conf"
grep -E '^developer:!:' "$mountpoint/etc/shadow"
[[ $(grep -c '^developer:' "$mountpoint/etc/passwd") == 1 ]]
[[ $(awk -F: '$1 == "developer" { print $3 ":" $4 ":" $7 }' "$mountpoint/etc/passwd") == 1000:1000:/bin/bash ]]
[[ $(stat -c '%a:%u:%g' "$mountpoint/home/developer") == 700:1000:1000 ]]
[[ $(awk -F: '$1 == "admin" { print $2 }' "$mountpoint/etc/shadow") == '!' ]]
[[ $(grep -c '^admin:' "$mountpoint/etc/passwd") == 1 ]]
[[ $(awk -F: '$1 == "admin" { print $3 ":" $4 ":" $7 }' "$mountpoint/etc/passwd") == 1001:1001:/bin/bash ]]
[[ $(stat -c '%a:%u:%g' "$mountpoint/home/admin") == 700:1001:1001 ]]
shadow_gid=$(awk -F: '$1 == "shadow" { print $3 }' "$mountpoint/etc/group")
[[ -n "$shadow_gid" && $(stat -c '%a:%u:%g' "$mountpoint/etc/shadow") == "640:0:$shadow_gid" ]]
if awk -F: '$4 ~ /(^|,)developer(,|$)/ { found = 1 } END { exit !found }' "$mountpoint/etc/group"; then exit 1; fi
if find "$mountpoint/root" "$mountpoint/home" -type f -name authorized_keys -print -quit | grep .; then exit 1; fi
if find "$mountpoint/etc/ssh" -type f -name 'ssh_host_*' -print -quit | grep .; then exit 1; fi
grep -Fx 'URIs: file:/run/osq/repo' "$mountpoint/etc/apt/sources.list.d/osq.sources"
mapfile -t apt_sources < <(find "$mountpoint/etc/apt" -xdev \( -type f -o -type l \) \
  \( -name '*.list' -o -name '*.sources' \) -print)
[[ ${#apt_sources[@]} == 1 && ${apt_sources[0]} == "$mountpoint/etc/apt/sources.list.d/osq.sources" ]]
if grep -R -E '^(deb |URIs: https?://)' "$mountpoint/etc/apt" >/dev/null; then exit 1; fi
grep -Fx 'Options=ro,nosuid,nodev,noexec' "$mountpoint/etc/systemd/system/run-osq-repo.mount"
for package in osq-repo-keyring osq-base osq-dev-tools osq-compat-fixtures osq-codex osq-agy; do
  [[ $(dpkg-query --admindir="$mountpoint/var/lib/dpkg" -W -f='${db:Status-Status}' "$package") == installed ]]
done
[[ $(dpkg-query --admindir="$mountpoint/var/lib/dpkg" -W -f='${Version}' dbus) == 1.16.2-2 ]]
[[ $(dpkg-query --admindir="$mountpoint/var/lib/dpkg" -W -f='${Version}' iproute2) == 6.15.0-1 ]]
[[ $(dpkg-query --admindir="$mountpoint/var/lib/dpkg" -W -f='${Version}' lightdm) == 1.32.0-6+b2 ]]
[[ $(dpkg-query --admindir="$mountpoint/var/lib/dpkg" -W -f='${Version}' lightdm-gtk-greeter) == 2.0.9-1+b2 ]]
[[ $(dpkg-query --admindir="$mountpoint/var/lib/dpkg" -W -f='${Version}' systemd-resolved) == 257.13-1~deb13u1 ]]
[[ $(dpkg-query --admindir="$mountpoint/var/lib/dpkg" -W -f='${Version}' xfce4) == 4.20.1 ]]
[[ $(dpkg-query --admindir="$mountpoint/var/lib/dpkg" -W -f='${Version}' xserver-xorg-core) == 2:21.1.16-1.3+deb13u3 ]]
[[ $(dpkg-query --admindir="$mountpoint/var/lib/dpkg" -W -f='${Version}' xserver-xorg-input-libinput) == 1.5.0-1 ]]
[[ -L "$mountpoint/etc/resolv.conf" && $(readlink "$mountpoint/etc/resolv.conf") == ../run/systemd/resolve/stub-resolv.conf ]]
[[ $(dpkg-query --admindir="$mountpoint/var/lib/dpkg" -W -f='${Version}' osq-base) == 0.1.0-dev8 ]]
[[ $(dpkg-query --admindir="$mountpoint/var/lib/dpkg" -W -f='${Version}' osq-dev-tools) == 0.1.0-dev8 ]]
[[ $(dpkg-query --admindir="$mountpoint/var/lib/dpkg" -W -f='${Version}' osq-compat-fixtures) == 0.1.0-dev1 ]]
[[ $(dpkg-query --admindir="$mountpoint/var/lib/dpkg" -W -f='${Version}' osq-codex) == 0.1.0-dev2 ]]
[[ $("$mountpoint/usr/lib/osq/codex/codex" --version) == 'codex-cli 0.146.1' ]]
[[ $(dpkg-query --admindir="$mountpoint/var/lib/dpkg" -W -f='${Version}' osq-agy) == 0.1.0-dev1 ]]
[[ $("$mountpoint/usr/lib/osq/agy/agy" --version) == '1.5.14' ]]
for binary in agy/agy osq-agyd osq-agy-launch osq-agy-broker; do
  [[ ! -L "$mountpoint/usr/lib/osq/$binary" && -x "$mountpoint/usr/lib/osq/$binary" ]]
  [[ $(stat -c '%a:%u:%g' "$mountpoint/usr/lib/osq/$binary") == 755:0:0 ]]
done
for wrapper in /usr/bin/agy /usr/bin/agy-login; do
  [[ ! -L "$mountpoint$wrapper" && $(stat -c '%a:%u:%g' "$mountpoint$wrapper") == 755:0:0 ]]
done
for file in \
  /etc/osq-agy/settings.json \
  /usr/share/osq-agy/allowed-services \
  /usr/share/osq-agy/broker-request.schema.json \
  /usr/share/osq-agy/task-result.schema.json \
  /usr/share/applications/osq-agy.desktop \
  /usr/share/doc/osq-agy/runtime-source.sha256 \
  /usr/share/doc/osq-agy/upstream-provenance.json; do
  [[ ! -L "$mountpoint$file" && $(stat -c '%a:%u:%g' "$mountpoint$file") == 644:0:0 ]]
done
[[ $(stat -c '%a:%u:%g' "$mountpoint/etc/sudoers.d/osq-agy") == 440:0:0 ]]
[[ $(stat -c '%a:%u:%g' "$mountpoint/usr/lib/osq/codex/codex") == 755:0:0 ]]
[[ $(sha256sum "$mountpoint/usr/share/doc/osq-codex/LICENSE" | awk '{print $1}') == d17f227e4df5da1600391338865ce0f3055211760a36688f816941d58232d8dc ]]
[[ $(sha256sum "$mountpoint/usr/share/doc/osq-codex/NOTICE" | awk '{print $1}') == 9d71575ecfd9a843fc1677b0efb08053c6ba9fd686a0de1a6f5382fd3c220915 ]]
[[ $(sha256sum "$mountpoint/usr/share/doc/osq-codex/codex-aarch64-unknown-linux-musl.sigstore" | awk '{print $1}') == f0589679aed801c68a5eb9bfd7cc7e2ba0156bc05b48c1712842a2cb86e7ceb8 ]]
for binary in osq-codexd osq-codex-launch osq-codex-broker osq-codex-approval-fixture; do
  [[ $(stat -c '%a:%u:%g' "$mountpoint/usr/lib/osq/$binary") == 755:0:0 ]]
done
# The guest's sudo is sudo-rs: its setuid binary, the OS-Q command link, sudoers, and PAM service.
[[ ! -e "$mountpoint/var/lib/dpkg/info/sudo.list" && -f "$mountpoint/var/lib/dpkg/info/sudo-rs.list" ]]
[[ -L "$mountpoint/usr/bin/sudo" && $(readlink "$mountpoint/usr/bin/sudo") == ../lib/cargo/bin/sudo ]]
[[ $(stat -c '%a:%u:%g' "$mountpoint/usr/lib/cargo/bin/sudo") == 4755:0:0 ]]
[[ $(stat -c '%a:%u:%g' "$mountpoint/etc/sudoers") == 440:0:0 ]]
[[ $(stat -c '%a:%u:%g' "$mountpoint/etc/pam.d/sudo") == 644:0:0 ]]
# Parsed by the guest's own sudo-rs, including the image's sudoers.d fragments.
chroot "$mountpoint" /usr/lib/cargo/bin/visudo -c >/dev/null
[[ $(stat -c '%a:%u:%g' "$mountpoint/usr/lib/systemd/user/osq-codexd.socket") == 644:0:0 ]]
[[ $(stat -c '%a:%u:%g' "$mountpoint/usr/lib/systemd/user/osq-codexd.service") == 644:0:0 ]]
[[ $(stat -c '%a:%u:%g' "$mountpoint/usr/lib/systemd/user-preset/90-osq-codex.preset") == 644:0:0 ]]
grep -Fx 'ListenStream=%t/osq-codexd.sock' "$mountpoint/usr/lib/systemd/user/osq-codexd.socket"
grep -Fx 'SocketMode=0600' "$mountpoint/usr/lib/systemd/user/osq-codexd.socket"
[[ $(cat "$mountpoint/usr/lib/systemd/user-preset/90-osq-codex.preset") == $'enable osq-codexd.socket\ndisable osq-codexd.service' ]]
[[ -L "$mountpoint/etc/systemd/user/sockets.target.wants/osq-codexd.socket" ]]
[[ $(readlink "$mountpoint/etc/systemd/user/sockets.target.wants/osq-codexd.socket") == /usr/lib/systemd/user/osq-codexd.socket ]]
[[ $(stat -c '%a:%u:%g' "$mountpoint/usr/lib/systemd/user/osq-agyd.socket") == 644:0:0 ]]
[[ $(stat -c '%a:%u:%g' "$mountpoint/usr/lib/systemd/user/osq-agyd.service") == 644:0:0 ]]
[[ $(stat -c '%a:%u:%g' "$mountpoint/usr/lib/systemd/user-preset/90-osq-agy.preset") == 644:0:0 ]]
grep -Fx 'ListenStream=%t/osq-agyd.sock' "$mountpoint/usr/lib/systemd/user/osq-agyd.socket"
grep -Fx 'SocketMode=0600' "$mountpoint/usr/lib/systemd/user/osq-agyd.socket"
grep -Fx 'ExecStart=/usr/lib/osq/osq-agyd' "$mountpoint/usr/lib/systemd/user/osq-agyd.service"
[[ $(cat "$mountpoint/usr/lib/systemd/user-preset/90-osq-agy.preset") == $'enable osq-agyd.socket\ndisable osq-agyd.service' ]]
[[ -L "$mountpoint/etc/systemd/user/sockets.target.wants/osq-agyd.socket" ]]
[[ $(readlink "$mountpoint/etc/systemd/user/sockets.target.wants/osq-agyd.socket") == /usr/lib/systemd/user/osq-agyd.socket ]]
[[ $(cat "$mountpoint/etc/sudoers.d/osq-developer") == $'developer ALL=(root) NOPASSWD: /usr/bin/systemd-run --quiet --collect --no-block --unit\\=osq-poweroff --on-active\\=1s --timer-property\\=AccuracySec\\=100ms /usr/bin/systemctl --no-block poweroff\ndeveloper ALL=(root) NOPASSWD: /usr/lib/osq/osq-compat-root cp-001\ndeveloper ALL=(root) NOPASSWD: /usr/lib/osq/osq-compat-root cp-007\ndeveloper ALL=(root) NOPASSWD: /usr/lib/osq/osq-compat-root cp-008' ]]
[[ $(stat -c '%a:%u:%g' "$mountpoint/etc/sudoers.d/osq-developer") == 440:0:0 ]]
visudo -cf "$mountpoint/etc/sudoers.d/osq-developer" >/dev/null
for script in osq-init-ssh osq-ready osq-compat-root; do
  [[ $(stat -c '%a:%u:%g' "$mountpoint/usr/lib/osq/$script") == 755:0:0 ]]
  sh -n "$mountpoint/usr/lib/osq/$script"
done
if grep -F 'rosetta-activate' "$mountpoint/etc/sudoers.d/osq-developer" >/dev/null; then exit 1; fi
grep -Fx 'ConditionKernelCommandLine=osq.rosetta=1' "$mountpoint/etc/systemd/system/osq-rosetta.service"
grep -Fx 'ExecStart=/usr/lib/osq/osq-compat-root rosetta-activate' "$mountpoint/etc/systemd/system/osq-rosetta.service"
[[ -L "$mountpoint/etc/systemd/system/multi-user.target.wants/osq-rosetta.service" ]]
if grep -F 'osq-rosetta' "$mountpoint/etc/fstab" >/dev/null; then exit 1; fi
grep -F 'for flag in P O C F' "$mountpoint/usr/lib/osq/osq-compat-root" >/dev/null
grep -F 'magic 7f454c4602010100000000000000000002003e00' "$mountpoint/usr/lib/osq/osq-compat-root" >/dev/null
grep -F 'mask fffffffffffefe00fffffffffffffffffeffffff' "$mountpoint/usr/lib/osq/osq-compat-root" >/dev/null

compat_root=$mountpoint/usr/lib/osq/compat/x86_64
[[ $(sha256sum "$compat_root/static/busybox" | awk '{print $1}') == 4575a4dfc5486e6d89e5256916b1f01756d98010d372a067c94fa14b7eec60a7 ]]
[[ $(sha256sum "$compat_root/dynamic/bin/hello" | awk '{print $1}') == bfda3fef063414535d116a04689caf300568e0691318bcf255f932930508311b ]]
[[ $(sha256sum "$compat_root/dynamic/lib/ld-linux-x86-64.so.2" | awk '{print $1}') == 438c546d8e8cc48496bf3a95f753051afd9db66a629a74e31a9ded71586b56e0 ]]
[[ $(sha256sum "$compat_root/dynamic/lib/libc.so.6" | awk '{print $1}') == fa430b8f298f817a266046af84a77533185ad6fc4406c7d3787b5a0a0c207826 ]]
grep -F '/usr/sbin/usermod --password NP developer' "$mountpoint/usr/lib/osq/osq-init-ssh" >/dev/null
grep -F "print \$2 }' /etc/shadow)\" = NP" "$mountpoint/usr/lib/osq/osq-ready" >/dev/null
grep -Fx 'Before=ssh.service' "$mountpoint/etc/systemd/system/osq-init.service"
grep -Fx 'After=network-online.target osq-init.service ssh.service' "$mountpoint/etc/systemd/system/osq-ready.service"
grep -Fx 'ConditionPathExists=/home/developer/.ssh/authorized_keys' \
  "$mountpoint/etc/systemd/system/ssh.service.d/10-osq-runtime-key.conf"
[[ -L "$mountpoint/etc/systemd/system/multi-user.target.wants/osq-init.service" ]]
[[ -L "$mountpoint/etc/systemd/system/multi-user.target.wants/osq-ready.service" ]]
[[ -L "$mountpoint/etc/systemd/system/getty.target.wants/serial-getty@hvc0.service" ]]
[[ -L "$mountpoint/etc/systemd/system/display-manager.service" ]]
[[ $(readlink "$mountpoint/etc/systemd/system/display-manager.service") == /usr/lib/systemd/system/lightdm.service ]]
[[ -L "$mountpoint/etc/systemd/system/default.target" ]]
[[ $(readlink "$mountpoint/etc/systemd/system/default.target") == /usr/lib/systemd/system/graphical.target ]]
[[ -f "$mountpoint/usr/share/xsessions/xfce.desktop" ]]
[[ -x "$mountpoint/usr/bin/xfce4-terminal" && -x "$mountpoint/usr/sbin/mkfs.ext4" ]]
grep -Fx 'autologin-user=admin' "$mountpoint/etc/lightdm/lightdm.conf.d/50-osq-autologin.conf"
[[ ! -e "$mountpoint/etc/systemd/system/home.mount" && -f "$mountpoint/etc/systemd/system/osq-state.service" ]]
[[ $(stat -c '%a:%u:%g' "$mountpoint/usr/lib/osq/osq-state") == 755:0:0 ]]
[[ $(readlink "$mountpoint/etc/systemd/system-generators/systemd-ssh-generator") == /dev/null ]]
grep -Fx 'blacklist cfg80211' "$mountpoint/etc/modprobe.d/osq-no-wireless.conf"
grep -q 'svg' "$mountpoint/usr/lib/aarch64-linux-gnu/gdk-pixbuf-2.0/2.10.0/loaders.cache"
grep -Fx 'Exec=/usr/lib/osq/osq-display-scale' "$mountpoint/etc/xdg/autostart/osq-display-scale.desktop"
xfconf_defaults=$mountpoint/etc/xdg/xfce4/xfconf/xfce-perchannel-xml
grep -F 'value="OS-Q"' "$xfconf_defaults/xfce4-panel.xml" >/dev/null
grep -F 'name="plugin-11" type="string" value="tasklist"' "$xfconf_defaults/xfce4-panel.xml" >/dev/null
grep -F 'name="workspace_count" type="int" value="1"' "$xfconf_defaults/xfwm4.xml" >/dev/null
[[ $(stat -c '%a:%u:%g' "$mountpoint/usr/lib/osq/osq-add-desktop") == 755:0:0 && -f "$mountpoint/usr/share/applications/osq-add-desktop.desktop" ]]
grep -F '/usr/share/backgrounds/osq/desktop-twill.jpg' "$xfconf_defaults/xfce4-desktop.xml" >/dev/null
grep -F '#111a23' "$xfconf_defaults/xfce4-terminal.xml" >/dev/null
[[ -s "$mountpoint/usr/share/backgrounds/osq/desktop-twill.jpg" && -s "$mountpoint/usr/share/osq/panel.css" ]]
[[ -x "$mountpoint/usr/bin/firefox-esr" && -x "$mountpoint/usr/bin/pipewire-pulse" && -x "$mountpoint/usr/bin/wireplumber" ]]
grep -Fx '  Option "NaturalScrolling" "false"' "$mountpoint/etc/X11/xorg.conf.d/40-osq-pointer.conf"
[[ -n $(find "$mountpoint/usr/share/fonts" -name 'NotoSansCJK*' -print -quit) ]]
[[ -x "$mountpoint/usr/bin/fcitx5" ]] && grep -Fx 'DefaultIM=hangul' "$mountpoint/home/admin/.config/fcitx5/profile"
grep -Fx 'export GTK_IM_MODULE=fcitx' "$mountpoint/etc/X11/Xsession.d/90osq-desktop"
for program in spice-vdagent mousepad git; do [[ -x "$mountpoint/usr/bin/$program" ]]; done
[[ -x "$mountpoint/usr/lib/systemd/system-generators/zram-generator" && -s "$mountpoint/usr/lib/locale/locale-archive" ]]
grep -Fx 'LANG=en_US.UTF-8' "$mountpoint/etc/locale.conf"
grep -Fx 'export MOZ_USE_XINPUT2=1' "$mountpoint/etc/X11/Xsession.d/90osq-desktop"
grep -F 'rm -rf "${XDG_CACHE_HOME:-$HOME/.cache}/fontconfig"' "$mountpoint/etc/X11/Xsession.d/90osq-desktop"
cmp "$mountpoint/etc/skel/.config/gtk-3.0/gtk.css" "$mountpoint/home/admin/.config/gtk-3.0/gtk.css"
[[ -x "$mountpoint/usr/lib/osq/osq-display-scale" && -d "$mountpoint/usr/share/themes/Default-xhdpi" && -x "$mountpoint/usr/bin/xfconf-query" ]]
if grep -q '^osq-init ' "$mountpoint/etc/fstab"; then exit 1; fi
[[ $(cat "$mountpoint/etc/systemd/logind.conf.d/10-osq-power-key.conf") == $'[Login]\nHandlePowerKey=poweroff' ]]
linger=$mountpoint/var/lib/systemd/linger
[[ -d "$linger" && ! -L "$linger" && $(stat -c '%a:%u:%g' "$linger") == 755:0:0 ]]
[[ -z $(find "$linger" -mindepth 1 -print -quit) ]]
[[ ! -e "$mountpoint/etc/systemd/system/systemd-logind.service.d/10-osq-read-only-root.conf" ]]

mapfile -t configs < <(find "$mountpoint/boot" -maxdepth 1 -type f -name 'config-*')
(( ${#configs[@]} == 1 ))
config=${configs[0]}
grep -Eq '^CONFIG_VIRTIO_BLK=(y|m)$' "$config"
grep -Eq '^CONFIG_VIRTIO_FS=(y|m)$' "$config"
grep -Eq '^CONFIG_BINFMT_MISC=(y|m)$' "$config"
grep -Eq '^CONFIG_EXT4_FS=(y|m)$' "$config"
lsinitramfs "$artifact/initramfs-$kernel_version-arm64" > "$workspace/initramfs-contents.log"
if grep -Fx 'CONFIG_VIRTIO_BLK=m' "$config" >/dev/null; then
  grep -Eq 'virtio_blk\.ko' "$workspace/initramfs-contents.log"
fi
if grep -Fx 'CONFIG_VIRTIO_FS=m' "$config" >/dev/null; then
  grep -Eq 'virtiofs\.ko' "$workspace/initramfs-contents.log"
fi
if grep -Fx 'CONFIG_EXT4_FS=m' "$config" >/dev/null; then
  grep -Eq 'ext4\.ko' "$workspace/initramfs-contents.log"
fi
file "$artifact/kernel-$kernel_version-arm64" | grep -E 'Linux kernel ARM64|ARM aarch64|Linux kernel arm64'

umount "$mountpoint"; losetup -d "$loop"; loop=
after=$(sha256sum "$raw" | awk '{print $1}')
[[ "$before" == "$after" ]]
if runuser -u nobody -- dd if=/dev/zero of="$raw" bs=1 count=1 conv=notrunc status=none 2>"$workspace/mutation-rejected.log"; then
  printf 'IM-007: read-only base accepted mutation\n' >&2; exit 1
fi
[[ $(sha256sum "$raw" | awk '{print $1}') == "$before" ]]
printf 'IM-002 IM-003 IM-004 IM-006 IM-007 RP-001 RP-002 PASS\n'
