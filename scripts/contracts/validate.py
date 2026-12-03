#!/usr/bin/env python3
"""Fail-closed WP0 lock, schema, fixture, and repository contract validator."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[2]
LOCK_PATH = ROOT / "config/versions.lock"
HEX64 = re.compile(r"^[0-9a-f]{64}$")
HEX128 = re.compile(r"^[0-9a-f]{128}$")
FINGERPRINT = re.compile(r"^[0-9A-F]{40}$")
PACKAGE_NAME = re.compile(r"^[a-z0-9][a-z0-9+.-]*$")
VERSION = re.compile(r"^[0-9][A-Za-z0-9.+:~_-]*$")
FORBIDDEN_FLOATING = re.compile(r"(^|[/:_.-])(stable|latest|current)([/:_.-]|$)", re.I)

SCHEMAS = {
    "artifact-manifest": "artifact-manifest.v1.schema.json",
    "metrics": "metrics.v1.schema.json",
    "test-summary": "test-summary.v1.schema.json",
    "repro-delta": "repro-delta.v1.schema.json",
}

FIXTURES = {
    "artifact-manifest": "artifact-manifest.json",
    "metrics": "metrics.json",
    "test-summary": "test-summary.json",
    "repro-delta": "repro-delta.json",
}

REQUIRED_LOCK_KEYS = {
    "LOCK_FORMAT_VERSION", "PRODUCT_VERSION", "TARGET_ARCHITECTURE",
    "DEBIAN_SUITE", "DEBIAN_SNAPSHOT_TIMESTAMP", "DEBIAN_SNAPSHOT_URI",
    "DEBIAN_INRELEASE_SHA256", "DEBIAN_RELEASE_SHA256",
    "DEBIAN_PACKAGES_ARM64_SHA256", "DEBIAN_PACKAGES_AMD64_SHA256",
    "DEBIAN_PACKAGES_ALL_SHA256",
    "MMDEBSTRAP_VERSION", "MMDEBSTRAP_SHA256", "KERNEL_PACKAGE",
    "KERNEL_VERSION", "KERNEL_SHA256", "BUILDER_IMAGE_REF",
    "BUILDER_IMAGE_URL", "BUILDER_IMAGE_FORMAT", "BUILDER_IMAGE_PUBLISHED_SHA512",
    "BUILDER_IMAGE_CHECKSUM_MANIFEST_URL",
    "LIMA_VERSION", "LIMA_SHA256",
    "CODEX_VERSION", "CODEX_RELEASE_TAG", "CODEX_TARGET", "CODEX_ASSET_URL",
    "CODEX_ASSET_SHA256", "CODEX_SIGSTORE_URL", "CODEX_SIGSTORE_SHA256",
    "CODEX_LICENSE_URL", "CODEX_LICENSE_SHA256",
    "CODEX_NOTICE_URL", "CODEX_NOTICE_SHA256", "CODEX_MANAGED_POLICY_VARIANT",
    "CODEX_BROKER_SCHEMA_SHA256", "CODEX_TASK_RESULT_SCHEMA_SHA256",
    "AGY_VERSION", "AGY_BUILD_ID", "AGY_TARGET", "AGY_ASSET_URL",
    "AGY_ASSET_SHA256", "AGY_ASSET_SHA512", "AGY_SETTINGS_SHA256",
    "AGY_BROKER_SCHEMA_SHA256", "AGY_TASK_RESULT_SCHEMA_SHA256",
    "VMWARE_FUSION_VERSION",
    "VMWARE_FUSION_BUILD", "VMWARE_KEYBOARD_PROFILE_VERSION",
    "VMWARE_KEYBOARD_PROFILE_SHA256",
    "ARTIFACT_MANIFEST_SCHEMA_VERSION", "METRICS_SCHEMA_VERSION",
    "TEST_SUMMARY_SCHEMA_VERSION", "REPRO_DELTA_SCHEMA_VERSION",
    "OSQ_REPO_KEY_FINGERPRINT", "OSQ_REPO_KEYRING_PACKAGE",
    "OSQ_REPO_KEYRING_VERSION", "OSQ_REPO_KEYRING_ARCHITECTURE",
    "OSQ_REPO_KEYRING_SHA256",
    "OSQ_REPO_SIGNING_EPOCH", "OSQ_BASE_VERSION", "OSQ_DEV_TOOLS_VERSION",
    "OSQ_COMPAT_FIXTURES_VERSION", "OSQ_CODEX_VERSION", "OSQ_AGY_VERSION",
    "OSQ_FIXTURE_V1_VERSION", "OSQ_FIXTURE_V2_VERSION",
    "AMD64_BUSYBOX_STATIC_VERSION", "AMD64_BUSYBOX_STATIC_DEB_SHA256",
    "AMD64_BUSYBOX_STATIC_PAYLOAD_SHA256", "AMD64_HELLO_VERSION",
    "AMD64_HELLO_DEB_SHA256", "AMD64_HELLO_PAYLOAD_SHA256",
    "AMD64_LIBC6_VERSION", "AMD64_LIBC6_DEB_SHA256",
    "AMD64_LIBC6_LOADER_SHA256", "AMD64_LIBC6_PAYLOAD_SHA256",
}

OPTIONAL_G002_LOCK_KEYS = {
    "LIMA_ASSET_URL", "LIMA_ASSET_FORMAT", "MMDEBSTRAP_ARTIFACT_URL",
    "MMDEBSTRAP_ARTIFACT_FORMAT",
}

BUILDER_TOP_LEVEL = {
    "apt-utils", "cargo", "curl", "debootstrap", "dpkg-dev", "e2fsprogs", "gnupg", "gpgv",
    "jq", "make", "mmdebstrap", "patch", "rustc", "util-linux", "zstd",
}

SIGNER_TOP_LEVEL = {"curl", "gnupg", "gpgv", "util-linux"}

REQUIRED_IMAGE_TOP_LEVEL = {
    "spice-vdagent": "0.22.1-4.1",
    "mousepad": "0.6.3-1",
    "git": "1:2.47.3-0+deb13u1",
    "locales": "2.41-12+deb13u3",
    "xfce4-notifyd": "0.9.7-2",
    "tumbler": "4.20.0-1",
    "gvfs": "1.57.2-2+deb13u1",
    "systemd-zram-generator": "1.2.1-2",
    "bash": "5.2.37-2+b9",
    "binfmt-support": "2.2.2-7+b1",
    "binutils": "2.44-3",
    "ca-certificates": "20250419",
    "coreutils": "9.7-3",
    "curl": "8.14.1-2+deb13u4",
    "dbus": "1.16.2-2",
    "e2fsprogs": "1.47.2-3+b11",
    "fcitx5": "5.1.12-2",
    "fcitx5-frontend-gtk3": "5.1.3-3",
    "fcitx5-hangul": "5.1.6-1",
    "firefox-esr": "140.12.0esr-1~deb13u1",
    "fonts-noto-cjk": "1:20240730+repack1-1",
    "gcc": "4:14.2.0-1",
    "initramfs-tools": "0.148.4",
    "iproute2": "6.15.0-1",
    "bubblewrap": "0.11.0-2+deb13u1",
    "gir1.2-gtk-3.0": "3.24.49-3",
    "gnome-keyring": "48.0-1",
    "libc6": "2.41-12+deb13u3",
    "libc6-dev": "2.41-12+deb13u3",
    "libpam-gnome-keyring": "48.0-1",
    "librsvg2-common": "2.60.0+dfsg-1",
    "lightdm": "1.32.0-6+b2",
    "lightdm-gtk-greeter": "2.0.9-1+b2",
    "linux-image-arm64": "6.12.94-1",
    "make": "4.4.1-2",
    "openssh-server": "1:10.0p1-7+deb13u4",
    "openssl": "3.5.6-1~deb13u2",
    "pipewire-audio": "1.4.2-1",
    "pkg-config": "1.8.1-4",
    "python3": "3.13.5-1",
    "python3-gi": "3.50.0-4+b1",
    "sudo-rs": "0.2.5-5+deb13u1",
    "systemd-resolved": "257.13-1~deb13u1",
    "systemd-timesyncd": "257.13-1~deb13u1",
    "xfce4": "4.20.1",
    "xfce4-screenshooter": "1.11.1-1",
    "xfce4-terminal": "1.1.4-1",
    "xserver-xorg-core": "2:21.1.16-1.3+deb13u3",
    "xserver-xorg-input-libinput": "1.5.0-1",
    "zlib1g-dev": "1:1.3.dfsg+really1.3.1-1+b1",
}


class ContractError(ValueError):
    pass


def reject_duplicate_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    value: dict[str, Any] = {}
    for key, item in pairs:
        if key in value:
            raise ContractError(f"duplicate JSON key: {key}")
        value[key] = item
    return value


def load_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=reject_duplicate_pairs)
    except (OSError, json.JSONDecodeError) as exc:
        raise ContractError(f"{path.relative_to(ROOT)}: invalid JSON: {exc}") from exc


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load_lock(path: Path = LOCK_PATH) -> dict[str, str]:
    values: dict[str, str] = {}
    for line_number, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.count("=") != 1:
            raise ContractError(f"{path.name}:{line_number}: expected KEY=VALUE")
        key, value = line.split("=", 1)
        if not re.fullmatch(r"[A-Z][A-Z0-9_]*", key) or not value or re.search(r"\s", value):
            raise ContractError(f"{path.name}:{line_number}: malformed key or value")
        if key in values:
            raise ContractError(f"{path.name}:{line_number}: duplicate key {key}")
        values[key] = value
    missing = sorted(REQUIRED_LOCK_KEYS - values.keys())
    extra = sorted(values.keys() - REQUIRED_LOCK_KEYS - OPTIONAL_G002_LOCK_KEYS)
    if missing or extra:
        raise ContractError(f"versions.lock key mismatch; missing={missing}, extra={extra}")
    if values["LOCK_FORMAT_VERSION"] != "1" or values["TARGET_ARCHITECTURE"] != "arm64":
        raise ContractError("versions.lock requires format 1 and target arm64")
    timestamp = values["DEBIAN_SNAPSHOT_TIMESTAMP"]
    if not re.fullmatch(r"[0-9]{8}T[0-9]{6}Z", timestamp):
        raise ContractError("DEBIAN_SNAPSHOT_TIMESTAMP is not immutable UTC basic format")
    uri = values["DEBIAN_SNAPSHOT_URI"]
    if timestamp not in uri or FORBIDDEN_FLOATING.search(uri):
        raise ContractError("DEBIAN_SNAPSHOT_URI must contain the timestamp and no moving alias")
    for key, value in values.items():
        if key.endswith("_SHA256") and not HEX64.fullmatch(value):
            raise ContractError(f"{key} must be a lowercase SHA-256")
    if not HEX128.fullmatch(values["BUILDER_IMAGE_PUBLISHED_SHA512"]):
        raise ContractError("BUILDER_IMAGE_PUBLISHED_SHA512 must be a lowercase SHA-512")
    if not HEX128.fullmatch(values["AGY_ASSET_SHA512"]):
        raise ContractError("AGY_ASSET_SHA512 must be a lowercase SHA-512")
    if values["BUILDER_IMAGE_FORMAT"] != "qcow2":
        raise ContractError("BUILDER_IMAGE_FORMAT must be qcow2")
    for key in ("MMDEBSTRAP_VERSION", "KERNEL_VERSION", "LIMA_VERSION", "OSQ_REPO_KEYRING_VERSION",
                "CODEX_VERSION", "AGY_VERSION", "VMWARE_FUSION_VERSION", "OSQ_BASE_VERSION",
                "OSQ_DEV_TOOLS_VERSION", "OSQ_COMPAT_FIXTURES_VERSION", "OSQ_CODEX_VERSION",
                "OSQ_AGY_VERSION", "OSQ_FIXTURE_V1_VERSION", "OSQ_FIXTURE_V2_VERSION",
                "AMD64_BUSYBOX_STATIC_VERSION", "AMD64_HELLO_VERSION", "AMD64_LIBC6_VERSION"):
        if not VERSION.fullmatch(values[key]) or FORBIDDEN_FLOATING.search(values[key]):
            raise ContractError(f"{key} must be an exact non-floating version")
    if not FINGERPRINT.fullmatch(values["OSQ_REPO_KEY_FINGERPRINT"]):
        raise ContractError("OSQ_REPO_KEY_FINGERPRINT must be a 40-digit uppercase fingerprint")
    if not values["OSQ_REPO_SIGNING_EPOCH"].isdigit() or int(values["OSQ_REPO_SIGNING_EPOCH"]) < 1_700_000_000:
        raise ContractError("OSQ_REPO_SIGNING_EPOCH must be an explicit Unix epoch")
    if values["OSQ_REPO_KEYRING_PACKAGE"] != "osq-repo-keyring":
        raise ContractError("keyring package identity is fixed to osq-repo-keyring")
    if values["OSQ_REPO_KEYRING_ARCHITECTURE"] not in {"all", "arm64"}:
        raise ContractError("keyring architecture must be all or arm64")
    codex = {
        "CODEX_VERSION": "0.146.1",
        "CODEX_RELEASE_TAG": "rust-v0.146.1",
        "CODEX_TARGET": "aarch64-unknown-linux-musl",
        "CODEX_ASSET_URL": "https://github.com/openai/codex/releases/download/rust-v0.146.1/codex-aarch64-unknown-linux-musl.tar.gz",
        "CODEX_ASSET_SHA256": "05de65ee7b6bd02038e720cc313941d5ec6794718e4261bd28fd83b93fe34d43",
        "CODEX_SIGSTORE_URL": "https://github.com/openai/codex/releases/download/rust-v0.146.1/codex-aarch64-unknown-linux-musl.sigstore",
        "CODEX_SIGSTORE_SHA256": "f0589679aed801c68a5eb9bfd7cc7e2ba0156bc05b48c1712842a2cb86e7ceb8",
        "CODEX_LICENSE_URL": "https://raw.githubusercontent.com/openai/codex/rust-v0.146.1/LICENSE",
        "CODEX_LICENSE_SHA256": "d17f227e4df5da1600391338865ce0f3055211760a36688f816941d58232d8dc",
        "CODEX_NOTICE_URL": "https://raw.githubusercontent.com/openai/codex/rust-v0.146.1/NOTICE",
        "CODEX_NOTICE_SHA256": "9d71575ecfd9a843fc1677b0efb08053c6ba9fd686a0de1a6f5382fd3c220915",
        "CODEX_MANAGED_POLICY_VARIANT": "requirements-permission-profiles-v1",
        "CODEX_BROKER_SCHEMA_SHA256": "e4007bb5ef36018e118ced603e65fc430b3edf10b74d5cc245848b3fb4f93f59",
        "CODEX_TASK_RESULT_SCHEMA_SHA256": "d9ee28739318ce67ee252b9cf946f43b5c170940759a051dc22f412350104499",
        "VMWARE_KEYBOARD_PROFILE_SHA256": "4caf78020a35e73389fff21c5d1fe3481d11fea106a48297346ed8128b16488a",
        "OSQ_CODEX_VERSION": "0.1.0-dev2",
    }
    if any(values[key] != expected for key, expected in codex.items()):
        raise ContractError("Codex/VMware frozen contract mismatch")
    agy = {
        "AGY_VERSION": "1.5.14",
        "AGY_BUILD_ID": "1.5.14-5302690847260672",
        "AGY_TARGET": "linux_arm64_musl",
        "AGY_ASSET_URL": "https://storage.googleapis.com/antigravity-public/antigravity-cli/1.5.14-5302690847260672/linux-arm-musl/cli_linux_arm64_musl.tar.gz",
        "AGY_ASSET_SHA256": "d5c664f860e5eedc3486f575d51ecd3a4afaec3e7657b83650108aeb9b692f21",
        "AGY_ASSET_SHA512": "f6e35fc3dab2cd49fd4296ddee0841b9cc4c7020b6c6aaea6452c5b3452b0ad8d66451c9098e418ad6b2f6eabcc81cdf13105ed043903248b11d6fb24ae709ab",
        "AGY_SETTINGS_SHA256": "1f44914e6cb463045c5e05c39581bef22304ebacda05cb35066fb1bf5889ac5d",
        "AGY_BROKER_SCHEMA_SHA256": "60f272a1f3a5d2ee2977923b4561be9565f7136ec61ef3a6bcb6d2e9f8b36b73",
        "AGY_TASK_RESULT_SCHEMA_SHA256": "19dc50e484c0292b44c1f2961185cac20ff4c87703a878aa43119e80c571b161",
        "OSQ_AGY_VERSION": "0.1.0-dev1",
    }
    if any(values[key] != expected for key, expected in agy.items()):
        raise ContractError("AGY frozen contract mismatch")
    if values["VMWARE_FUSION_VERSION"] != "26.0.0" or values["VMWARE_FUSION_BUILD"] != "25388279" or \
            values["VMWARE_KEYBOARD_PROFILE_VERSION"] != "1":
        raise ContractError("VMware reference-host contract mismatch")
    for key in ("ARTIFACT_MANIFEST_SCHEMA_VERSION", "METRICS_SCHEMA_VERSION", "TEST_SUMMARY_SCHEMA_VERSION", "REPRO_DELTA_SCHEMA_VERSION"):
        if values[key] != "1":
            raise ContractError(f"{key} must be 1")
    return values


def expected_keyring_path(lock: dict[str, str]) -> str:
    name = lock["OSQ_REPO_KEYRING_PACKAGE"]
    version = lock["OSQ_REPO_KEYRING_VERSION"]
    architecture = lock["OSQ_REPO_KEYRING_ARCHITECTURE"]
    if not PACKAGE_NAME.fullmatch(name) or "/" in version or "/" in architecture:
        raise ContractError("unsafe keyring package path component")
    return f"pool/main/{name[0]}/{name}/{name}_{version}_{architecture}.deb"


def materialize_keyring_path(lock: dict[str, str]) -> Path:
    destination = ROOT / "out/contracts/osq-repo-keyring-path.txt"
    destination.parent.mkdir(parents=True, exist_ok=True)
    expected = expected_keyring_path(lock) + "\n"
    fd, temporary_name = tempfile.mkstemp(prefix=".keyring-path.", dir=destination.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as temporary:
            temporary.write(expected)
            temporary.flush()
            os.fsync(temporary.fileno())
        os.replace(temporary_name, destination)
    finally:
        if os.path.exists(temporary_name):
            os.unlink(temporary_name)
    return destination


def validate_materialized_path(lock: dict[str, str], path: Path | None = None) -> None:
    path = path or (ROOT / "out/contracts/osq-repo-keyring-path.txt")
    raw = path.read_text(encoding="utf-8")
    expected = expected_keyring_path(lock) + "\n"
    if raw != expected or "*" in raw or "?" in raw or "<" in raw or ">" in raw:
        raise ContractError("materialized keyring path is not the single exact lock-derived path")


def validate_package_lists(directory: Path | None = None) -> None:
    package_directory = directory or (ROOT / "config/packages")
    paths = sorted(package_directory.glob("*.list"))
    if not paths:
        raise ContractError("no package lock lists found")
    names = [path.name for path in paths]
    reserved = {"builder.list", "signer.list"}
    if (directory is None or reserved.intersection(names)) and names != ["builder.list", "mirror.list", "signer.list"]:
        raise ContractError("consumed package locks must be exactly builder.list, mirror.list and signer.list")
    rows_by_file: dict[str, list[str]] = {}
    for path in paths:
        records = 0
        rows: list[str] = []
        identities: set[tuple[str, str, str]] = set()
        for line_number, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            fields = line.split("|")
            if len(fields) != 4:
                raise ContractError(f"{path.name}:{line_number}: expected name|version|architecture|sha256")
            name, version, architecture, digest = fields
            if not PACKAGE_NAME.fullmatch(name) or not VERSION.fullmatch(version):
                raise ContractError(f"{path.name}:{line_number}: invalid package identity")
            if FORBIDDEN_FLOATING.search(version) or architecture not in {"arm64", "all"}:
                raise ContractError(f"{path.name}:{line_number}: floating version or wrong architecture")
            if not HEX64.fullmatch(digest):
                raise ContractError(f"{path.name}:{line_number}: invalid SHA-256")
            identity = (name, version, architecture)
            if identity in identities:
                raise ContractError(f"{path.name}:{line_number}: duplicate package identity")
            identities.add(identity)
            rows.append(line)
            records += 1
        if records == 0:
            raise ContractError(f"{path.name}: empty package lock")
        package_names = [row.split("|", 1)[0] for row in rows]
        if package_names != sorted(package_names) or len(package_names) != len(set(package_names)):
            raise ContractError(f"{path.name}: package closure must be uniquely sorted by name")
        rows_by_file[path.name] = rows
    if {"builder.list", "signer.list"} <= rows_by_file.keys():
        builder_rows = set(rows_by_file["builder.list"])
        signer_rows = rows_by_file["signer.list"]
        if len(signer_rows) != len(set(signer_rows)):
            raise ContractError("signer.list contains duplicate exact rows")
        missing_rows = sorted(set(signer_rows) - builder_rows)
        if missing_rows:
            raise ContractError(f"signer.list rows must be an exact subset of builder.list: {missing_rows[:3]}")


def validate_builder_package_inputs() -> None:
    top_level_path = ROOT / "config/packages/builder.top-level"
    values = [line.strip() for line in top_level_path.read_text(encoding="utf-8").splitlines()
              if line.strip() and not line.lstrip().startswith("#")]
    if values != sorted(set(values)) or set(values) != BUILDER_TOP_LEVEL:
        raise ContractError("builder.top-level must be the exact sorted builder input set")
    locked = {
        line.split("|", 1)[0]
        for line in (ROOT / "config/packages/builder.list").read_text(encoding="utf-8").splitlines()
        if line and not line.startswith("#")
    }
    missing = sorted(BUILDER_TOP_LEVEL - locked)
    if missing:
        raise ContractError(f"builder.list is missing top-level packages: {missing}")


def validate_signer_package_inputs(
    top_level_path: Path | None = None,
    package_list_path: Path | None = None,
) -> None:
    top_level_path = top_level_path or (ROOT / "config/packages/signer.top-level")
    package_list_path = package_list_path or (ROOT / "config/packages/signer.list")
    values = [line.strip() for line in top_level_path.read_text(encoding="utf-8").splitlines()
              if line.strip() and not line.lstrip().startswith("#")]
    if values != sorted(set(values)) or set(values) != SIGNER_TOP_LEVEL:
        raise ContractError("signer.top-level must be the exact sorted signer input set")
    locked = {
        line.split("|", 1)[0]
        for line in package_list_path.read_text(encoding="utf-8").splitlines()
        if line and not line.startswith("#")
    }
    missing = sorted(SIGNER_TOP_LEVEL - locked)
    if missing:
        raise ContractError(f"signer.list is missing top-level packages: {missing}")


def validate_signer_lima_policy(path: Path | None = None) -> None:
    signer_config = path or (ROOT / "builder/lima/osq-signer.yaml")
    text = signer_config.read_text(encoding="utf-8")
    deny_all = (
        'portForwards:\n'
        '  - guestIP: "0.0.0.0"\n'
        '    guestPortRange: [1, 65535]\n'
        '    proto: any\n'
        '    ignore: true\n'
    )
    if text.count("portForwards:") != 1 or text.count(deny_all) != 1:
        raise ContractError("signer Lima policy must ignore all automatic TCP/UDP guest port forwarding")
    for forbidden in ("hostPort:", "hostPortRange:", "hostSocket:", "reverse: true"):
        if forbidden in text:
            raise ContractError(f"signer Lima policy contains forbidden forwarding behavior: {forbidden}")


def validate_image_package_inputs(path: Path | None = None) -> None:
    top_level_path = path or (ROOT / "config/packages/image.top-level")
    entries: list[str] = []
    values: dict[str, str] = {}
    for line_number, raw in enumerate(top_level_path.read_text(encoding="utf-8").splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.count("=") != 1:
            raise ContractError(f"{top_level_path.name}:{line_number}: expected name=version")
        name, version = line.split("=", 1)
        if not PACKAGE_NAME.fullmatch(name) or not VERSION.fullmatch(version) or FORBIDDEN_FLOATING.search(version):
            raise ContractError(f"{top_level_path.name}:{line_number}: invalid or floating package input")
        if name in values:
            raise ContractError(f"{top_level_path.name}:{line_number}: duplicate package input {name}")
        entries.append(line)
        values[name] = version
    if not entries or entries != sorted(entries):
        raise ContractError("image.top-level must be a non-empty sorted exact package input set")
    for name, version in REQUIRED_IMAGE_TOP_LEVEL.items():
        if values.get(name) != version:
            raise ContractError(f"image.top-level must pin {name}={version}")


def validate_compatibility_guest_policy() -> None:
    policy_root = ROOT / "packages/osq-base/root"
    helper = policy_root / "usr/lib/osq/osq-compat-root"
    unit = policy_root / "etc/systemd/system/osq-rosetta.service"
    sudoers = policy_root / "etc/sudoers.d/osq-developer"
    preset = policy_root / "usr/lib/systemd/system-preset/90-osq.preset"
    fixtures_control = ROOT / "packages/osq-compat-fixtures/control"
    fixtures_copyright = ROOT / "packages/osq-compat-fixtures/root/usr/share/doc/osq-compat-fixtures/copyright"
    required = (helper, unit, sudoers, preset, fixtures_control, fixtures_copyright)
    if not all(path.is_file() and not path.is_symlink() for path in required):
        raise ContractError("G007 package policy files must be regular non-symlink files")
    if stat.S_IMODE(helper.stat().st_mode) != 0o755:
        raise ContractError("osq-compat-root source mode must be 0755")
    expected_sudoers = (
        "developer ALL=(root) NOPASSWD: /usr/bin/systemd-run --quiet --collect --no-block --unit\\=osq-poweroff --on-active\\=1s --timer-property\\=AccuracySec\\=100ms /usr/bin/systemctl --no-block poweroff\n"
        "developer ALL=(root) NOPASSWD: /usr/lib/osq/osq-compat-root cp-001\n"
        "developer ALL=(root) NOPASSWD: /usr/lib/osq/osq-compat-root cp-007\n"
        "developer ALL=(root) NOPASSWD: /usr/lib/osq/osq-compat-root cp-008\n"
    )
    if sudoers.read_text(encoding="utf-8") != expected_sudoers:
        raise ContractError("developer sudo policy must contain only poweroff and three literal CP actions")
    helper_text = helper.read_text(encoding="utf-8")
    for token in (
        '[ "$#" -eq 1 ] || usage',
        "cp-001|cp-007|cp-008",
        "rosetta-activate",
        "file:/run/osq/repo/compat/v1",
        "file:/run/osq/repo/compat/v2",
        "file:/run/osq/repo",
        "dpkg --audit",
        "--credentials yes --preserve yes --fix-binary yes",
        "\\x7fELF\\x02\\x01\\x01\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x02\\x00\\x3e\\x00",
        "\\xff\\xff\\xff\\xff\\xff\\xfe\\xfe\\x00\\xff\\xff\\xff\\xff\\xff\\xff\\xff\\xff\\xfe\\xff\\xff\\xff",
        "/usr/bin/mount -t virtiofs -o ro,nosuid,nodev osq-rosetta",
        "magic 7f454c4602010100000000000000000002003e00",
        "mask fffffffffffefe00fffffffffffffffffeffffff",
        "for flag in P O C F",
    ):
        if token not in helper_text:
            raise ContractError(f"osq-compat-root is missing fixed behavior: {token}")
    for forbidden in ("eval ", "dpkg --add-architecture", "dpkg --install", "dpkg -i"):
        if forbidden in helper_text:
            raise ContractError(f"osq-compat-root contains forbidden behavior: {forbidden}")
    unit_text = unit.read_text(encoding="utf-8")
    if "ConditionKernelCommandLine=osq.rosetta=1" not in unit_text or \
            "ExecStart=/usr/lib/osq/osq-compat-root rosetta-activate" not in unit_text:
        raise ContractError("Rosetta activation must be exact-cmdline root oneshot only")
    if preset.read_text(encoding="utf-8").count("enable osq-rosetta.service") != 1:
        raise ContractError("Rosetta service must be enabled by the OS-Q preset")
    repository_builder = (ROOT / "scripts/repo/build-guest.sh").read_text(encoding="utf-8")
    if "DEBIAN_PACKAGES_AMD64_SHA256" not in repository_builder or "dpkg-deb --extract" not in repository_builder:
        raise ContractError("AMD64 fixtures must be authenticated and extracted by the repository builder")
    for forbidden in ("dpkg --add-architecture", "dpkg --install", "dpkg -i"):
        if forbidden in repository_builder:
            raise ContractError(f"repository builder contains forbidden foreign-package operation: {forbidden}")


def validate_guest_shutdown_policy(root: Path | None = None, builder_path: Path | None = None) -> None:
    policy_root = root or (ROOT / "packages/osq-base/root")
    hosts = policy_root / "etc/hosts"
    expected_hosts = (
        "127.0.0.1 localhost\n"
        "127.0.1.1 osq\n"
        "\n"
        "::1 localhost ip6-localhost ip6-loopback\n"
        "ff02::1 ip6-allnodes\n"
        "ff02::2 ip6-allrouters\n"
    )
    if not hosts.is_file() or hosts.is_symlink() or hosts.read_text(encoding="utf-8") != expected_hosts:
        raise ContractError("osq-base hostname resolution policy mismatch")
    power_policy = policy_root / "etc/systemd/logind.conf.d/10-osq-power-key.conf"
    if not power_policy.is_file() or power_policy.read_text(encoding="utf-8") != "[Login]\nHandlePowerKey=poweroff\n":
        raise ContractError("osq-base guest shutdown power-key policy mismatch")
    state_override = policy_root / "etc/systemd/system/systemd-logind.service.d/10-osq-read-only-root.conf"
    if state_override.exists():
        raise ContractError("osq-base must preserve upstream systemd-logind StateDirectory semantics")
    builder = (builder_path or (ROOT / "scripts/repo/build-guest.sh")).read_text(encoding="utf-8")
    directory_command = 'install -d -m 0755 "$stage/var/lib/systemd/linger"'
    if builder.count("    osq-base)\n") != 1 or builder.count(directory_command) != 1 or \
            builder.count("dpkg-deb --root-owner-group --build") != 1:
        raise ContractError("osq-base must package empty root-owned mode-0755 systemd linger state")


def validate_guest_ssh_policy(
    root: Path | None = None,
    repository_builder_path: Path | None = None,
    image_builder_path: Path | None = None,
) -> None:
    policy_root = root or (ROOT / "packages/osq-base/root")
    init_script = policy_root / "usr/lib/osq/osq-init-ssh"
    ready_script = policy_root / "usr/lib/osq/osq-ready"
    init_unit = policy_root / "etc/systemd/system/osq-init.service"
    ready_unit = policy_root / "etc/systemd/system/osq-ready.service"
    ssh_dropin = policy_root / "etc/systemd/system/ssh.service.d/10-osq-runtime-key.conf"
    sudoers = policy_root / "etc/sudoers.d/osq-developer"
    preset = policy_root / "usr/lib/systemd/system-preset/90-osq.preset"
    required_files = (init_script, ready_script, init_unit, ready_unit, ssh_dropin, sudoers, preset)
    if not all(path.is_file() and not path.is_symlink() for path in required_files):
        raise ContractError("osq-base first-boot SSH policy files must be regular non-symlink files")
    if any(stat.S_IMODE(path.stat().st_mode) != 0o755 for path in (init_script, ready_script)):
        raise ContractError("osq-base first-boot runtime scripts must have source mode 0755")
    allowed_sudo = sudoers.read_text(encoding="utf-8").splitlines()
    if allowed_sudo[0:1] != ["developer ALL=(root) NOPASSWD: /usr/bin/systemd-run --quiet --collect --no-block --unit\\=osq-poweroff --on-active\\=1s --timer-property\\=AccuracySec\\=100ms /usr/bin/systemctl --no-block poweroff"] or \
            any("rosetta-activate" in line or "ALL:ALL" in line for line in allowed_sudo):
        raise ContractError("developer sudo policy must retain poweroff without broad or Rosetta privilege")
    # sudo-rs ships no sudoers file, PAM service, or /usr/bin/sudo; osq-base supplies exactly these.
    if (policy_root / "etc/sudoers").read_text(encoding="utf-8").splitlines() != [
        "# OS-Q ships sudo-rs, which provides no sudoers file of its own.",
        "# Privileges are granted only by the fragments in /etc/sudoers.d.",
        "Defaults env_reset",
        'Defaults secure_path="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"',
        "Defaults use_pty",
        "root ALL=(ALL:ALL) ALL",
        "@includedir /etc/sudoers.d",
    ]:
        raise ContractError("osq-base sudoers must grant nothing beyond root and the sudoers.d fragments")
    if (policy_root / "etc/pam.d/sudo").read_text(encoding="utf-8") != (
        "#%PAM-1.0\n\n# Set up user limits from /etc/security/limits.conf.\n"
        "session    required   pam_limits.so\n\n"
        "@include common-auth\n@include common-account\n@include common-session-noninteractive\n"
    ):
        raise ContractError("osq-base must ship the standard sudo PAM service")

    init = init_script.read_text(encoding="utf-8")
    for token in (
        "mount -t virtiofs -o ro,nosuid,nodev,noexec osq-init",
        "find \"$mount_path\" -mindepth 1 -maxdepth 1",
        "stat -c '%a'",
        "ssh-keygen -lf \"$authorized_keys\" -E sha256",
        "install -d -m 0700 -o developer -g developer",
        "install -m 0600 -o developer -g developer",
        "/usr/sbin/usermod --password NP developer",
        "ssh-keygen -A",
        "systemctl disable --no-reload osq-init.service",
        "OSQ_SSH_KEY",
    ):
        if token not in init:
            raise ContractError(f"osq-init-ssh is missing required behavior: {token}")
    if "printf '%s' \"$(cat \"$authorized_keys\")\"" in init:
        raise ContractError("osq-init-ssh must never print the injected public-key record")

    ready = ready_script.read_text(encoding="utf-8")
    for token in ("ip -4 -o addr show scope global", "ss -H -ltn", "systemctl is-active --quiet ssh.service",
                  "print $2 }' /etc/shadow)\" = NP",
                  "OSQ_IP", "OSQ_READY", "/proc/sys/kernel/random/boot_id"):
        if token not in ready:
            raise ContractError(f"osq-ready is missing required readiness evidence: {token}")

    if "Before=ssh.service" not in init_unit.read_text(encoding="utf-8"):
        raise ContractError("osq-init.service must run before ssh.service")
    ready_unit_text = ready_unit.read_text(encoding="utf-8")
    if "After=network-online.target osq-init.service ssh.service" not in ready_unit_text:
        raise ContractError("osq-ready.service must follow network, SSH provisioning, and sshd")
    condition = "ConditionPathExists=/home/developer/.ssh/authorized_keys"
    if condition not in ready_unit_text or ssh_dropin.read_text(encoding="utf-8") != f"[Unit]\n{condition}\n":
        raise ContractError("keyless console boot must skip SSH and readiness services cleanly")
    preset_text = preset.read_text(encoding="utf-8")
    if preset_text.count("enable osq-init.service") != 1 or preset_text.count("enable osq-ready.service") != 1:
        raise ContractError("first-boot SSH services must be enabled by the OS-Q preset")
    if "osq-init " in (policy_root / "etc/fstab").read_text(encoding="utf-8"):
        raise ContractError("osq-init must be mounted only at runtime, never from fstab")
    if list(policy_root.rglob("authorized_keys")) or list((policy_root / "etc/ssh").glob("ssh_host_*")):
        raise ContractError("osq-base must contain neither authorized_keys nor SSH host keys")

    repository_builder = (repository_builder_path or (ROOT / "scripts/repo/build-guest.sh")).read_text(encoding="utf-8")
    if 'find "$stage/usr/lib/osq" -type f -exec chmod 0755 {} +' not in repository_builder:
        raise ContractError("osq-base package builder must install runtime scripts with mode 0755")
    if 'find "$stage/etc/sudoers.d" -type f -exec chmod 0440 {} +' not in repository_builder:
        raise ContractError("osq-base package builder must install sudoers fragments with mode 0440")
    if 'chmod 0440 "$stage/etc/sudoers"' not in repository_builder or \
            'ln -s ../lib/cargo/bin/sudo "$stage/usr/bin/sudo"' not in repository_builder:
        raise ContractError("osq-base package builder must install sudoers 0440 and the sudo-rs command link")
    image_builder = (image_builder_path or (ROOT / "scripts/image/build-guest.sh")).read_text(encoding="utf-8")
    if "usermod --append --groups sudo developer" in image_builder:
        raise ContractError("developer must not be a member of the broad sudo group")
    if image_builder.count("useradd --create-home --shell /bin/bash developer") != 1:
        raise ContractError("image builder must create exactly one unprivileged developer account")
    if image_builder.count('systemctl --root="$rootfs" --global preset-all') != 1:
        raise ContractError("image builder must apply the global user-unit preset exactly once")


def resolve_ref(root_schema: dict[str, Any], reference: str) -> dict[str, Any]:
    if not reference.startswith("#/"):
        raise ContractError(f"external schema reference is forbidden: {reference}")
    node: Any = root_schema
    for token in reference[2:].split("/"):
        token = token.replace("~1", "/").replace("~0", "~")
        node = node[token]
    if not isinstance(node, dict):
        raise ContractError(f"schema reference is not an object: {reference}")
    return node


def schema_errors(instance: Any, schema: dict[str, Any], root_schema: dict[str, Any], location: str = "$") -> list[str]:
    errors: list[str] = []
    if "$ref" in schema:
        return schema_errors(instance, resolve_ref(root_schema, schema["$ref"]), root_schema, location)
    if "const" in schema and instance != schema["const"]:
        errors.append(f"{location}: expected constant {schema['const']!r}")
    if "enum" in schema and instance not in schema["enum"]:
        errors.append(f"{location}: value is outside enum")
    expected_type = schema.get("type")
    type_ok = {
        "object": isinstance(instance, dict),
        "array": isinstance(instance, list),
        "string": isinstance(instance, str),
        "integer": isinstance(instance, int) and not isinstance(instance, bool),
        "boolean": isinstance(instance, bool),
        "null": instance is None,
    }.get(expected_type, True)
    if not type_ok:
        return errors + [f"{location}: expected {expected_type}"]
    if isinstance(instance, dict):
        required = schema.get("required", [])
        errors.extend(f"{location}: missing {key}" for key in required if key not in instance)
        properties = schema.get("properties", {})
        if schema.get("additionalProperties") is False:
            errors.extend(f"{location}: unexpected {key}" for key in instance if key not in properties)
        for key, value in instance.items():
            if key in properties:
                errors.extend(schema_errors(value, properties[key], root_schema, f"{location}/{key}"))
        if len(instance) < schema.get("minProperties", 0):
            errors.append(f"{location}: too few properties")
        if len(instance) > schema.get("maxProperties", sys.maxsize):
            errors.append(f"{location}: too many properties")
    if isinstance(instance, list):
        if len(instance) < schema.get("minItems", 0) or len(instance) > schema.get("maxItems", sys.maxsize):
            errors.append(f"{location}: item count out of bounds")
        if "items" in schema:
            for index, value in enumerate(instance):
                errors.extend(schema_errors(value, schema["items"], root_schema, f"{location}/{index}"))
        if schema.get("uniqueItems") and any(
            item in instance[:index] for index, item in enumerate(instance)
        ):
            errors.append(f"{location}: items must be unique")
    if isinstance(instance, str):
        if len(instance) < schema.get("minLength", 0):
            errors.append(f"{location}: string is too short")
        if len(instance) > schema.get("maxLength", sys.maxsize):
            errors.append(f"{location}: string is too long")
        if "pattern" in schema and not re.search(schema["pattern"], instance):
            errors.append(f"{location}: string does not match pattern")
    if isinstance(instance, int) and not isinstance(instance, bool):
        if instance < schema.get("minimum", -sys.maxsize) or instance > schema.get("maximum", sys.maxsize):
            errors.append(f"{location}: integer out of bounds")
    if "oneOf" in schema:
        matches = sum(
            not schema_errors(instance, subschema, root_schema, location)
            for subschema in schema["oneOf"]
        )
        if matches != 1:
            errors.append(f"{location}: expected exactly one oneOf match, got {matches}")
    for subschema in schema.get("allOf", []):
        condition = subschema.get("if")
        if condition is None or not schema_errors(instance, condition, root_schema, location):
            if "then" in subschema:
                errors.extend(schema_errors(instance, subschema["then"], root_schema, location))
    return errors


def validate_schemas_and_fixtures(lock: dict[str, str]) -> None:
    for contract, schema_name in SCHEMAS.items():
        schema_path = ROOT / "config/schemas" / schema_name
        fixture_path = ROOT / "tests/fixtures/contracts" / FIXTURES[contract]
        schema = load_json(schema_path)
        fixture = load_json(fixture_path)
        if schema.get("$schema") != "https://json-schema.org/draft/2020-12/schema":
            raise ContractError(f"{schema_name}: unsupported schema draft")
        if schema.get("type") != "object" or schema.get("additionalProperties") is not False:
            raise ContractError(f"{schema_name}: root contract must be a closed object")
        errors = schema_errors(fixture, schema, schema)
        if errors:
            raise ContractError(f"{fixture_path.name}: " + "; ".join(errors))
        if fixture.get("schema_version") != 1:
            raise ContractError(f"{fixture_path.name}: schema_version must be integer 1")
    repro = load_json(ROOT / "tests/fixtures/contracts/repro-delta.json")
    expected_repo_paths = [
        "dists/osq/InRelease", "dists/osq/Release.gpg", expected_keyring_path(lock),
    ]
    if repro["normalization"]["repository_paths"] != expected_repo_paths:
        raise ContractError("repro-delta fixture must use the exact lock-derived keyring path")


def validate_codex_contracts(
    lock: dict[str, str],
    profile_path: Path | None = None,
    schema_path: Path | None = None,
    control_path: Path | None = None,
    config_path: Path | None = None,
    requirements_path: Path | None = None,
    result_schema_path: Path | None = None,
    runtime_path: Path | None = None,
) -> None:
    profile_path = profile_path or (ROOT / "config/vmware/keyboard-profile.v1.json")
    schema_path = schema_path or (
        ROOT / "packages/osq-codex/root/usr/share/osq-codex/broker-request.schema.json"
    )
    control_path = control_path or (ROOT / "packages/osq-codex/control")
    policy_root = ROOT / "packages/osq-codex/root"
    config_path = config_path or (policy_root / "etc/codex/config.toml")
    requirements_path = requirements_path or (policy_root / "etc/codex/requirements.toml")
    result_schema_path = result_schema_path or (
        policy_root / "usr/share/osq-codex/task-result.schema.json"
    )
    runtime_path = runtime_path or (ROOT / "packages/osq-codex/runtime")
    sudoers_path = policy_root / "etc/sudoers.d/osq-codex"
    services_path = policy_root / "usr/share/osq-codex/allowed-services"
    socket_path = policy_root / "usr/lib/systemd/user/osq-codexd.socket"
    service_path = policy_root / "usr/lib/systemd/user/osq-codexd.service"
    preset_path = policy_root / "usr/lib/systemd/user-preset/90-osq-codex.preset"
    if sha256_file(profile_path) != lock["VMWARE_KEYBOARD_PROFILE_SHA256"]:
        raise ContractError("VMware keyboard profile digest mismatch")
    profile = load_json(profile_path)
    if profile.get("fusion") != {
        "version": lock["VMWARE_FUSION_VERSION"], "build": lock["VMWARE_FUSION_BUILD"]
    }:
        raise ContractError("VMware keyboard profile semantic contract mismatch")

    if sha256_file(schema_path) != lock["CODEX_BROKER_SCHEMA_SHA256"]:
        raise ContractError("Codex broker schema digest mismatch")
    schema = load_json(schema_path)
    expected_verbs = {
        "package.install", "package.upgrade", "service.start", "service.stop",
        "service.restart", "power.reboot", "power.poweroff",
    }
    if schema.get("$schema") != "https://json-schema.org/draft/2020-12/schema" or \
            schema.get("type") != "object" or schema.get("additionalProperties") is not False or \
            schema.get("required") != ["schema_version", "request_id", "verb", "params"] or \
            set(schema.get("properties", {}).get("verb", {}).get("enum", [])) != expected_verbs:
        raise ContractError("Codex broker root schema mismatch")
    request_id = "00000000-0000-0000-0000-000000000000"
    requests = [
        {"schema_version": 1, "request_id": request_id, "verb": "package.install", "params": {"packages": ["curl"]}},
        {"schema_version": 1, "request_id": request_id, "verb": "package.upgrade", "params": {}},
        *(
            {"schema_version": 1, "request_id": request_id, "verb": verb, "params": {"unit": "ssh.service"}}
            for verb in ("service.start", "service.stop", "service.restart")
        ),
        {"schema_version": 1, "request_id": request_id, "verb": "power.reboot", "params": {}},
        {"schema_version": 1, "request_id": request_id, "verb": "power.poweroff", "params": {}},
    ]
    if any(schema_errors(request, schema, schema) for request in requests):
        raise ContractError("Codex broker schema rejects a canonical request")
    rejected = [
        {**requests[0], "params": {"packages": ["curl", "curl"]}},
        {**requests[0], "params": {"packages": ["curl"], "argv": ["sh"]}},
        {**requests[1], "params": {"packages": ["curl"]}},
        {**requests[2], "params": {"unit": "../ssh.service"}},
        {**requests[1], "shell": "sh"},
    ]
    if any(not schema_errors(request, schema, schema) for request in rejected):
        raise ContractError("Codex broker schema accepts a forbidden request")

    expected_control = (
        "Package: osq-codex\n"
        "Version: @VERSION@\n"
        "Architecture: arm64\n"
        "Maintainer: OS-Q Development <devnull@os-q.invalid>\n"
        "Section: utils\n"
        "Priority: optional\n"
        "Depends: bubblewrap (= 0.11.0-2+deb13u1), gir1.2-gtk-3.0 (= 3.24.49-3), "
        "gnome-keyring (= 48.0-1), libc6 (= 2.41-12+deb13u3), libpam-gnome-keyring (= 48.0-1), "
        "xfce4-screenshooter (= 1.11.1-1)\n"
        "Description: Pinned Codex CLI and native OS-Q desktop assistant\n"
    )
    if control_path.read_text(encoding="utf-8") != expected_control:
        raise ContractError("osq-codex must remain one exact ARM64 package contract")

    expected_config = (
        'cli_auth_credentials_store = "keyring"\n'
        'web_search = "disabled"\n'
        'allow_login_shell = false\n'
        '\n'
        '[shell_environment_policy]\n'
        'inherit = "core"\n'
        'ignore_default_excludes = false\n'
        'experimental_use_profile = false\n'
    )
    expected_requirements = (
        'allowed_approval_policies = ["never"]\n'
        'allowed_web_search_modes = []\n'
        'allow_appshots = false\n'
        'allow_remote_control = false\n'
        'allow_managed_hooks_only = true\n'
        'default_permissions = "osq_home"\n'
        '\n'
        '[allowed_permission_profiles]\n'
        'osq_home = true\n'
        '\n'
        '[permissions.osq_home]\n'
        'extends = ":workspace"\n'
        '\n'
        '[permissions.osq_home.filesystem]\n'
        'glob_scan_max_depth = 3\n'
        '\n'
        '[permissions.osq_home.filesystem.":workspace_roots"]\n'
        '"**/*.env" = "deny"\n'
        '\n'
        '[permissions.osq_home.network]\n'
        'enabled = false\n'
        '\n'
        '[permissions.filesystem]\n'
        'deny_read = [\n'
        '  "~/.codex/auth.json",\n'
        '  "~/.ssh",\n'
        '  "~/.gnupg",\n'
        '  "~/.aws",\n'
        '  "~/.config/gcloud",\n'
        '  "~/.config/gh/hosts.yml",\n'
        '  "~/.local/share/keyrings",\n'
        '  "~/.mozilla",\n'
        '  "~/.config/chromium",\n'
        '  "/run/user/*/bus",\n'
        '  "/run/user/*/keyring/**",\n'
        '  "/run/user/*/osq-codexd.sock",\n'
        '  "/usr/bin/sudo",\n'
        '  "/usr/bin/sudo-rs",\n'
        '  "/usr/lib/cargo/bin/sudo",\n'
        '  "/usr/lib/osq/osq-codex-broker",\n'
        ']\n'
        '\n'
        '[mcp_servers]\n'
        '\n'
        '[features]\n'
        'apps = false\n'
        'plugins = false\n'
        'browser_use = false\n'
        'browser_use_external = false\n'
        'browser_use_full_cdp_access = false\n'
        'in_app_browser = false\n'
        'computer_use = false\n'
        'multi_agent = false\n'
        'hooks = false\n'
    )
    policy_files = (config_path, requirements_path, result_schema_path)
    if not all(path.is_file() and not path.is_symlink() for path in policy_files):
        raise ContractError("Codex policy files must be regular non-symlink files")
    if config_path.read_text(encoding="utf-8") != expected_config:
        raise ContractError("Codex managed config literal mismatch")
    if requirements_path.read_text(encoding="utf-8") != expected_requirements:
        raise ContractError("Codex managed requirements literal mismatch")
    if any(
        stat.S_IMODE(path.stat().st_mode) != 0o644
        for path in (config_path, requirements_path, result_schema_path)
    ):
        raise ContractError("Codex policy source modes must be 0644")

    # The daemon, launcher, and broker are one Rust crate compiled in the builder.
    # It must stay free of dependencies, shells, and (outside sys.rs) unsafe code;
    # the markers below pin the limits and fixed argv that the evidence relies on.
    source_root = runtime_path / "src"
    if (ROOT / "packages/osq-codex/root/usr/lib/osq").exists():
        raise ContractError("Codex runtime binaries are built, never committed under root/usr/lib/osq")
    ignored = subprocess.run(
        ["git", "ls-files", "--others", "--ignored", "--exclude-standard", "--", "packages"],
        cwd=ROOT, capture_output=True, text=True, check=False,
    )
    if list(runtime_path.rglob("target")) or list((ROOT / "packages").rglob("__pycache__")) or \
            list((ROOT / "packages").rglob(".omc")) or (ignored.returncode == 0 and ignored.stdout.strip()):
        raise ContractError("packages/ must not contain ignored or generated files; it is copied verbatim into the builder")
    manifest_text = (runtime_path / "Cargo.toml").read_text(encoding="utf-8")
    if any(token in manifest_text for token in ("build =", "[[bin]]", "[lib]", "path =", "[target", "[patch", "[workspace")):
        raise ContractError("Codex runtime manifest must not redirect sources or add a build script")
    cargo_config = (runtime_path / ".cargo/config.toml").read_text(encoding="utf-8").splitlines()
    if [line for line in cargo_config if not line.startswith("#")] != [
        "[build]", 'target-dir = "../../../out/codex-runtime-target"',
    ]:
        raise ContractError("Codex runtime cargo configuration may only set the target directory")
    if sorted(path.name for path in (runtime_path / "src").glob("*")) != [
        "bin", "broker.rs", "daemon.rs", "json.rs", "launch.rs", "lib.rs", "policy.rs", "sha256.rs", "sys.rs",
        "testutil.rs",
    ]:
        raise ContractError("Codex runtime source set changed")
    if (runtime_path / "src/lib.rs").read_text(encoding="utf-8") != (
        "//! OS-Q Codex guest runtime. Linux only; no dependencies beyond std.\n\n#![deny(unsafe_code)]\n\n"
        "pub mod broker;\npub mod daemon;\npub mod json;\npub mod launch;\npub mod policy;\npub mod sha256;\n"
        "#[allow(unsafe_code)]\npub mod sys;\n\n#[cfg(test)]\npub(crate) mod testutil;\n"
    ):
        raise ContractError("Codex runtime module list or unsafe-code lint changed")
    for binary, module in (("osq-codexd", "daemon"), ("osq-codex-launch", "launch"), ("osq-codex-broker", "broker")):
        if (runtime_path / f"src/bin/{binary}.rs").read_text(encoding="utf-8") != \
                f"fn main() {{\n    std::process::exit(osq_codex_runtime::{module}::main())\n}}\n":
            raise ContractError(f"Codex runtime entry point changed: {binary}")
    manifest = (runtime_path / "Cargo.toml").read_text(encoding="utf-8")
    dependencies = manifest.split("[dependencies]\n", 1)[1].split("[", 1)[0] if "[dependencies]\n" in manifest else "x"
    if dependencies.strip() or "build-dependencies" in manifest or "dev-dependencies" in manifest or \
            (runtime_path / "Cargo.lock").read_text(encoding="utf-8").count("[[package]]") != 1 or \
            (runtime_path / "build.rs").exists():
        raise ContractError("Codex runtime crate must have no dependencies and no build script")
    for key in ('panic = "abort"', "lto = true", "codegen-units = 1", "strip = true"):
        if key not in manifest:
            raise ContractError(f"Codex runtime release profile missing: {key}")
    if sorted(path.name for path in (source_root / "bin").iterdir()) != [
        "osq-codex-approval-fixture.rs", "osq-codex-broker.rs", "osq-codex-launch.rs", "osq-codexd.rs",
    ]:
        raise ContractError("Codex runtime must build exactly the four packaged binaries")
    sources = {}
    for name in ("broker", "daemon", "json", "launch", "policy", "sha256", "sys"):
        path = source_root / f"{name}.rs"
        if not path.is_file() or path.is_symlink() or stat.S_IMODE(path.stat().st_mode) != 0o644:
            raise ContractError(f"Codex runtime source must be a regular 0644 file: {name}.rs")
        # Unit tests live below one trailing marker and legitimately name forbidden inputs.
        text = path.read_text(encoding="utf-8")
        if text.count("#[cfg(test)]") > 1 or ("#[cfg(test)]" in text and "#[cfg(test)]\nmod tests {" not in text) or \
                "#[path" in text or "cfg_attr" in text:
            raise ContractError(f"Codex runtime {name}.rs may gate only its trailing test module")
        # Comments cannot satisfy or trip a marker.
        sources[name] = "\n".join(
            line for line in text.split("#[cfg(test)]", 1)[0].splitlines() if not line.lstrip().startswith("//")
        )
    for name, source in sources.items():
        for forbidden in ("/bin/sh", "bash", '"sh"', "std::env::set_var", "include!", "Command::new(\"/usr/bin/env"):
            if forbidden in source:
                raise ContractError(f"Codex runtime {name}.rs contains forbidden behavior: {forbidden}")
        if name not in ("sys", "launch", "daemon") and "unsafe" in source:  # deny(unsafe_code) lives in lib.rs
            raise ContractError(f"Codex runtime {name}.rs must not contain unsafe code")
    # Outside sys.rs exactly two unsafe operations exist, each a single fixed call.
    if "syscall(SYS_CLOSE_RANGE, 3u32, u32::MAX, CLOSE_RANGE_CLOEXEC)" not in sources["sys"]:
        raise ContractError("Codex backend must not inherit descriptors")
    if sources["launch"].count("unsafe {") != 1 or "unsafe { command.pre_exec(sys::new_session) }" not in sources["launch"]:
        raise ContractError("Codex launcher may use unsafe only to start the backend in a new session")
    if sources["daemon"].count("unsafe {") != 1 or "unsafe { UnixListener::from_raw_fd(3) }" not in sources["daemon"]:
        raise ContractError("Codex daemon may use unsafe only to adopt the activation socket")
    repository_builder = (ROOT / "scripts/repo/build-guest.sh").read_text(encoding="utf-8")
    for marker in (
        '"${cargo[@]}" test --release --offline --locked', '"${cargo[@]}" build --release --offline --locked --bins',
        'local -a cargo=(env -i PATH=/usr/bin:/bin HOME="$cargo_home"',
        '"$stage/usr/share/doc/osq-codex/runtime-source.sha256"',
        "for binary in osq-codexd osq-codex-launch osq-codex-broker osq-codex-approval-fixture; do",
        'install -D -m 0755 "$workspace/generated/codex-runtime-target/release/$binary" "$stage/usr/lib/osq/$binary"',
    ):
        if marker not in repository_builder:
            raise ContractError(f"Codex runtime build contract marker missing: {marker}")

    if sudoers_path.read_text(encoding="utf-8") != (
        'admin ALL=(root) NOPASSWD:NOSETENV: /usr/lib/osq/osq-codex-broker ""\n'
    ):
        raise ContractError("Codex broker sudoers literal mismatch")
    if services_path.read_text(encoding="utf-8") != "fstrim.service\n":
        raise ContractError("Codex broker service allowlist mismatch")
    if stat.S_IMODE(sudoers_path.stat().st_mode) != 0o440 or \
            stat.S_IMODE(services_path.stat().st_mode) != 0o644:
        raise ContractError("Codex broker policy source modes mismatch")
    broker = sources["broker"]
    for marker in (
        "pub const MAX_REQUEST: usize = 16 * 1024;",
        'pub const ALLOWLIST: &str = "/usr/share/osq-codex/allowed-services";',
        '"/usr/bin/apt-get"', '"--no-remove"', 'const SYSTEMCTL: &str = "/usr/bin/systemctl";',
        '"/usr/bin/logger"', ".env_clear()", ".custom_flags(crate::sys::O_NOFOLLOW)",
    ):
        if marker not in broker:
            raise ContractError(f"Codex broker contract marker missing: {marker}")
    for forbidden in ("package.remove", "package.autoremove", ".env(", "std::env::vars"):
        if forbidden in broker:
            raise ContractError(f"Codex broker contains forbidden behavior: {forbidden}")

    expected_socket = (
        "[Unit]\nDescription=OS-Q Codex per-user activation socket\n\n"
        "[Socket]\nListenStream=%t/osq-codexd.sock\nSocketMode=0600\nRemoveOnStop=yes\n\n"
        "[Install]\nWantedBy=sockets.target\n"
    )
    expected_service = (
        "[Unit]\nDescription=OS-Q Codex per-user daemon\n"
        "Requires=osq-codexd.socket\nAfter=osq-codexd.socket\n\n"
        "[Service]\nType=exec\nExecStart=/usr/lib/osq/osq-codexd\nPrivateTmp=yes\n"
        "LockPersonality=yes\nKillMode=mixed\nTimeoutStopSec=2s\n"
    )
    if socket_path.read_text(encoding="utf-8") != expected_socket or \
            service_path.read_text(encoding="utf-8") != expected_service or \
            preset_path.read_text(encoding="utf-8") != (
                "enable osq-codexd.socket\ndisable osq-codexd.service\n"
            ):
        raise ContractError("Codex daemon systemd literal mismatch")
    if any(
        stat.S_IMODE(path.stat().st_mode) != 0o644
        for path in (socket_path, service_path, preset_path)
    ):
        raise ContractError("Codex daemon policy source modes mismatch")
    daemon = sources["daemon"]
    for marker in (
        "pub const FRAME_MAX: usize = 16 * 1024;", "pub const ACTIVITY_LIMIT: usize = 100;",
        'pub const BROKER_ARGV: [&str; 3] = ["/usr/bin/sudo", "-n", "/usr/lib/osq/osq-codex-broker"];',
        "sys::peer_uid(stream.as_raw_fd()).ok() != Some(sys::uid())",
        "sys::kill_group(process.pid, SIGTERM)", "sys::kill_group(process.pid, SIGKILL)",
        "state.mode = NORMAL;", "fs::rename(&temporary, &self.path)", ".env_clear()",
        "broker_argv: BROKER_ARGV.map(String::from).to_vec(),", "let listener = adopted.try_clone().ok()?;",
    ):
        if marker not in daemon:
            raise ContractError(f"Codex daemon contract marker missing: {marker}")
    if "const SO_PEERCRED: c_int = 17;" not in sources["sys"]:
        raise ContractError("Codex daemon contract marker missing: SO_PEERCRED")
    for forbidden in ("app-server", "dangerously-bypass"):
        if forbidden in daemon:
            raise ContractError(f"Codex daemon contains forbidden behavior: {forbidden}")

    result_schema = load_json(result_schema_path)
    if sha256_file(result_schema_path) != lock["CODEX_TASK_RESULT_SCHEMA_SHA256"]:
        raise ContractError("Codex task result schema digest mismatch")
    canonical_result = {"schema_version": 1, "text": "done"}
    action_result = {
        "schema_version": 1,
        "text": "install curl",
        "action": {"verb": "package.install", "params": {"packages": ["curl"]}},
    }
    if result_schema.get("type") != "object" or result_schema.get("additionalProperties") is not False or \
            result_schema.get("required") != ["schema_version", "text"] or \
            any(schema_errors(value, result_schema, result_schema) for value in (canonical_result, action_result)):
        raise ContractError("Codex task result schema rejects its closed canonical results")
    rejected_results = [
        {**canonical_result, "argv": ["sh"]},
        {**action_result, "action": {"verb": "shell.exec", "params": {}}},
        {**action_result, "action": {"verb": "package.upgrade", "params": {"packages": ["curl"]}}},
    ]
    if any(not schema_errors(value, result_schema, result_schema) for value in rejected_results):
        raise ContractError("Codex task result schema accepts a forbidden result")

    launcher = sources["launch"] + sources["policy"]
    fixed_argv = (
        'pub const CODEX: &str = "/usr/lib/osq/codex/codex";\n'
        'pub const CODEX_ARGS: [&str; 12] = [\n'
        '    "--ask-for-approval", "never",\n'
        '    "exec", "--json", "--ephemeral", "--ignore-user-config", "--ignore-rules",\n'
        '    "--strict-config", "--skip-git-repo-check",\n'
        '    "--output-schema", "/usr/share/osq-codex/task-result.schema.json", "-",\n'
        '];\n'
    )
    if fixed_argv not in launcher or ".args(CODEX_ARGS)" not in launcher or ".env_clear()" not in launcher:
        raise ContractError("Codex launcher fixed argv/process contract mismatch")
    for forbidden in ("--sandbox", "--add-dir", '"--profile"', '"--enable"', '"--oss"',
                      '"--local-provider"', '"--search"', '"--config"', '"-c"'):
        if forbidden in launcher or forbidden in daemon:
            raise ContractError(f"Codex launcher contains forbidden override: {forbidden}")


def validate_agy_contracts(
    lock: dict[str, str],
    schema_path: Path | None = None,
    control_path: Path | None = None,
    settings_path: Path | None = None,
    result_schema_path: Path | None = None,
    runtime_path: Path | None = None,
) -> None:
    policy_root = ROOT / "packages/osq-agy/root"
    schema_path = schema_path or (policy_root / "usr/share/osq-agy/broker-request.schema.json")
    control_path = control_path or (ROOT / "packages/osq-agy/control")
    settings_path = settings_path or (policy_root / "etc/osq-agy/settings.json")
    result_schema_path = result_schema_path or (policy_root / "usr/share/osq-agy/task-result.schema.json")
    runtime_path = runtime_path or (ROOT / "packages/osq-agy/runtime")
    sudoers_path = policy_root / "etc/sudoers.d/osq-agy"
    services_path = policy_root / "usr/share/osq-agy/allowed-services"
    socket_path = policy_root / "usr/lib/systemd/user/osq-agyd.socket"
    service_path = policy_root / "usr/lib/systemd/user/osq-agyd.service"
    preset_path = policy_root / "usr/lib/systemd/user-preset/90-osq-agy.preset"
    cli_wrapper_path = policy_root / "usr/bin/agy"
    login_wrapper_path = policy_root / "usr/bin/agy-login"
    desktop_path = policy_root / "usr/share/applications/osq-agy.desktop"

    if sha256_file(schema_path) != lock["AGY_BROKER_SCHEMA_SHA256"]:
        raise ContractError("AGY broker schema digest mismatch")
    schema = load_json(schema_path)
    expected_verbs = {
        "package.install", "package.upgrade", "service.start", "service.stop",
        "service.restart", "power.reboot", "power.poweroff",
    }
    if schema.get("$schema") != "https://json-schema.org/draft/2020-12/schema" or \
            schema.get("type") != "object" or schema.get("additionalProperties") is not False or \
            schema.get("required") != ["schema_version", "request_id", "verb", "params"] or \
            set(schema.get("properties", {}).get("verb", {}).get("enum", [])) != expected_verbs:
        raise ContractError("AGY broker root schema mismatch")
    request_id = "00000000-0000-0000-0000-000000000000"
    requests = [
        {"schema_version": 1, "request_id": request_id, "verb": "package.install", "params": {"packages": ["curl"]}},
        {"schema_version": 1, "request_id": request_id, "verb": "package.upgrade", "params": {}},
        *(
            {"schema_version": 1, "request_id": request_id, "verb": verb, "params": {"unit": "ssh.service"}}
            for verb in ("service.start", "service.stop", "service.restart")
        ),
        {"schema_version": 1, "request_id": request_id, "verb": "power.reboot", "params": {}},
        {"schema_version": 1, "request_id": request_id, "verb": "power.poweroff", "params": {}},
    ]
    if any(schema_errors(request, schema, schema) for request in requests):
        raise ContractError("AGY broker schema rejects a canonical request")
    rejected = [
        {**requests[0], "params": {"packages": ["curl", "curl"]}},
        {**requests[0], "params": {"packages": ["curl"], "argv": ["sh"]}},
        {**requests[1], "params": {"packages": ["curl"]}},
        {**requests[2], "params": {"unit": "../ssh.service"}},
        {**requests[1], "shell": "sh"},
    ]
    if any(not schema_errors(request, schema, schema) for request in rejected):
        raise ContractError("AGY broker schema accepts a forbidden request")

    expected_control = (
        "Package: osq-agy\n"
        "Version: @VERSION@\n"
        "Architecture: arm64\n"
        "Maintainer: OS-Q Development <devnull@os-q.invalid>\n"
        "Section: utils\n"
        "Priority: optional\n"
        "Depends: ca-certificates (= 20250419), dbus (= 1.16.2-2), gnome-keyring (= 48.0-1), "
        "libc6 (= 2.41-12+deb13u3), libpam-gnome-keyring (= 48.0-1)\n"
        "Description: Pinned Antigravity CLI and native OS-Q Gemini assistant runtime\n"
    )
    if control_path.read_text(encoding="utf-8") != expected_control:
        raise ContractError("osq-agy must remain one exact ARM64 package contract")

    policy_files = (settings_path, result_schema_path, cli_wrapper_path, login_wrapper_path, desktop_path)
    if not all(path.is_file() and not path.is_symlink() for path in policy_files):
        raise ContractError("AGY policy files must be regular non-symlink files")
    if sha256_file(settings_path) != lock["AGY_SETTINGS_SHA256"]:
        raise ContractError("AGY settings digest mismatch")
    settings = load_json(settings_path)
    if settings.get("agentMode") != "" or settings.get("allowNonWorkspaceAccess") is not False or \
            settings.get("artifactReviewPolicy") != "asks-for-review" or \
            settings.get("disableSlashCommands") is not True or \
            settings.get("enableTerminalSandbox") is not True or settings.get("modelProvider") != "" or \
            settings.get("toolPermission") != "request-review":
        raise ContractError("AGY managed settings policy mismatch")
    permissions = settings.get("permissions", {})
    deny_rules = permissions.get("deny", [])
    required_deny = {
        "command(sudo)", "command(sudo-rs)", "command(/usr/lib/osq/osq-agy-broker)",
        "read_file(~/.gemini)", "read_file(~/.ssh)", "read_file(~/.local/share/keyrings)",
        "read_file(/run/user)", "read_url(*)", "execute_url(*)", "mcp(*)", "unsandboxed(*)",
    }
    if permissions.get("allow") != [] or permissions.get("ask") != [] or \
            not isinstance(deny_rules, list) or not required_deny <= set(deny_rules) or \
            any(rule.startswith("read_file(") and "*" in rule for rule in deny_rules):
        raise ContractError("AGY managed permissions deny policy mismatch")
    if any(stat.S_IMODE(path.stat().st_mode) != 0o644 for path in (settings_path, result_schema_path, desktop_path)):
        raise ContractError("AGY policy source modes must be 0644")
    if any(stat.S_IMODE(path.stat().st_mode) != 0o755 for path in (cli_wrapper_path, login_wrapper_path)):
        raise ContractError("AGY wrapper modes must be 0755")
    if cli_wrapper_path.read_text(encoding="utf-8") != "#!/bin/sh\nexec /usr/lib/osq/agy/agy \"$@\"\n" or \
            login_wrapper_path.read_text(encoding="utf-8") != "#!/bin/sh\nexec /usr/lib/osq/agy/agy acp --login\n":
        raise ContractError("AGY CLI wrappers mismatch")
    if desktop_path.read_text(encoding="utf-8") != (
        "[Desktop Entry]\nType=Application\nName=Antigravity (Gemini)\n"
        "Comment=Sign in with Google OAuth and use Gemini via Antigravity CLI\n"
        "Exec=/usr/bin/agy\nIcon=utilities-terminal\nTerminal=true\nCategories=Development;Utility;\n"
    ):
        raise ContractError("AGY desktop entry mismatch")

    source_root = runtime_path / "src"
    if (ROOT / "packages/osq-agy/root/usr/lib/osq").exists():
        raise ContractError("AGY runtime binaries are built, never committed under root/usr/lib/osq")
    manifest_text = (runtime_path / "Cargo.toml").read_text(encoding="utf-8")
    if any(token in manifest_text for token in ("build =", "[[bin]]", "[lib]", "path =", "[target", "[patch", "[workspace")):
        raise ContractError("AGY runtime manifest must not redirect sources or add a build script")
    cargo_config = (runtime_path / ".cargo/config.toml").read_text(encoding="utf-8").splitlines()
    if [line for line in cargo_config if not line.startswith("#")] != [
        "[build]", 'target-dir = "../../../out/agy-runtime-target"',
    ]:
        raise ContractError("AGY runtime cargo configuration may only set the target directory")
    if sorted(path.name for path in (runtime_path / "src").glob("*")) != [
        "bin", "broker.rs", "daemon.rs", "json.rs", "launch.rs", "lib.rs", "policy.rs", "sha256.rs", "sys.rs",
        "testutil.rs",
    ]:
        raise ContractError("AGY runtime source set changed")
    if (runtime_path / "src/lib.rs").read_text(encoding="utf-8") != (
        "//! OS-Q AGY guest runtime. Linux only; no dependencies beyond std.\n\n#![deny(unsafe_code)]\n\n"
        "pub mod broker;\npub mod daemon;\npub mod json;\npub mod launch;\npub mod policy;\npub mod sha256;\n"
        "#[allow(unsafe_code)]\npub mod sys;\n\n#[cfg(test)]\npub(crate) mod testutil;\n"
    ):
        raise ContractError("AGY runtime module list or unsafe-code lint changed")
    for binary, module in (("osq-agyd", "daemon"), ("osq-agy-launch", "launch"), ("osq-agy-broker", "broker")):
        if (runtime_path / f"src/bin/{binary}.rs").read_text(encoding="utf-8") != \
                f"fn main() {{\n    std::process::exit(osq_agy_runtime::{module}::main())\n}}\n":
            raise ContractError(f"AGY runtime entry point changed: {binary}")
    manifest = (runtime_path / "Cargo.toml").read_text(encoding="utf-8")
    dependencies = manifest.split("[dependencies]\n", 1)[1].split("[", 1)[0] if "[dependencies]\n" in manifest else "x"
    if dependencies.strip() or "build-dependencies" in manifest or "dev-dependencies" in manifest or \
            (runtime_path / "Cargo.lock").read_text(encoding="utf-8").count("[[package]]") != 1 or \
            (runtime_path / "build.rs").exists():
        raise ContractError("AGY runtime crate must have no dependencies and no build script")
    for key in ('panic = "abort"', "lto = true", "codegen-units = 1", "strip = true"):
        if key not in manifest:
            raise ContractError(f"AGY runtime release profile missing: {key}")
    if sorted(path.name for path in (source_root / "bin").iterdir()) != [
        "osq-agy-broker.rs", "osq-agy-launch.rs", "osq-agyd.rs",
    ]:
        raise ContractError("AGY runtime must build exactly the three packaged binaries")
    sources = {}
    for name in ("broker", "daemon", "json", "launch", "policy", "sha256", "sys"):
        path = source_root / f"{name}.rs"
        if not path.is_file() or path.is_symlink() or stat.S_IMODE(path.stat().st_mode) != 0o644:
            raise ContractError(f"AGY runtime source must be a regular 0644 file: {name}.rs")
        text = path.read_text(encoding="utf-8")
        if text.count("#[cfg(test)]") > 1 or ("#[cfg(test)]" in text and "#[cfg(test)]\nmod tests {" not in text) or \
                "#[path" in text or "cfg_attr" in text:
            raise ContractError(f"AGY runtime {name}.rs may gate only its trailing test module")
        sources[name] = "\n".join(
            line for line in text.split("#[cfg(test)]", 1)[0].splitlines() if not line.lstrip().startswith("//")
        )
    for name, source in sources.items():
        for forbidden in ("/bin/sh", "bash", '"sh"', "std::env::set_var", "include!", "Command::new(\"/usr/bin/env"):
            if forbidden in source:
                raise ContractError(f"AGY runtime {name}.rs contains forbidden behavior: {forbidden}")
        if name not in ("sys", "launch", "daemon") and "unsafe" in source:
            raise ContractError(f"AGY runtime {name}.rs must not contain unsafe code")
    if "syscall(SYS_CLOSE_RANGE, 3u32, u32::MAX, CLOSE_RANGE_CLOEXEC)" not in sources["sys"]:
        raise ContractError("AGY backend must not inherit descriptors")
    if sources["launch"].count("unsafe {") != 1 or "unsafe { command.pre_exec(sys::new_session) }" not in sources["launch"]:
        raise ContractError("AGY launcher may use unsafe only to start the backend in a new session")
    if sources["daemon"].count("unsafe {") != 1 or "unsafe { UnixListener::from_raw_fd(3) }" not in sources["daemon"]:
        raise ContractError("AGY daemon may use unsafe only to adopt the activation socket")
    repository_builder = (ROOT / "scripts/repo/build-guest.sh").read_text(encoding="utf-8")
    for marker in (
        "build_agy_runtime()",
        '"$stage/usr/share/doc/osq-agy/runtime-source.sha256"',
        "for binary in osq-agyd osq-agy-launch osq-agy-broker; do",
        'install -D -m 0755 "$workspace/generated/agy-runtime-target/release/$binary" "$stage/usr/lib/osq/$binary"',
    ):
        if marker not in repository_builder:
            raise ContractError(f"AGY runtime build contract marker missing: {marker}")

    if sudoers_path.read_text(encoding="utf-8") != (
        'admin ALL=(root) NOPASSWD:NOSETENV: /usr/lib/osq/osq-agy-broker ""\n'
    ):
        raise ContractError("AGY broker sudoers literal mismatch")
    if services_path.read_text(encoding="utf-8") != "fstrim.service\n":
        raise ContractError("AGY broker service allowlist mismatch")
    if stat.S_IMODE(sudoers_path.stat().st_mode) != 0o440 or \
            stat.S_IMODE(services_path.stat().st_mode) != 0o644:
        raise ContractError("AGY broker policy source modes mismatch")
    broker = sources["broker"]
    for marker in (
        "pub const MAX_REQUEST: usize = 16 * 1024;",
        'pub const ALLOWLIST: &str = "/usr/share/osq-agy/allowed-services";',
        '"/usr/bin/apt-get"', '"--no-remove"', 'const SYSTEMCTL: &str = "/usr/bin/systemctl";',
        '"/usr/bin/logger"', ".env_clear()", ".custom_flags(crate::sys::O_NOFOLLOW)",
    ):
        if marker not in broker:
            raise ContractError(f"AGY broker contract marker missing: {marker}")
    for forbidden in ("package.remove", "package.autoremove", ".env(", "std::env::vars"):
        if forbidden in broker:
            raise ContractError(f"AGY broker contains forbidden behavior: {forbidden}")

    expected_socket = (
        "[Unit]\nDescription=OS-Q AGY per-user activation socket\n\n"
        "[Socket]\nListenStream=%t/osq-agyd.sock\nSocketMode=0600\nRemoveOnStop=yes\n\n"
        "[Install]\nWantedBy=sockets.target\n"
    )
    expected_service = (
        "[Unit]\nDescription=OS-Q AGY per-user daemon\n"
        "Requires=osq-agyd.socket\nAfter=osq-agyd.socket\n\n"
        "[Service]\nType=exec\nExecStart=/usr/lib/osq/osq-agyd\nPrivateTmp=yes\n"
        "LockPersonality=yes\nKillMode=mixed\nTimeoutStopSec=2s\n"
    )
    if socket_path.read_text(encoding="utf-8") != expected_socket or \
            service_path.read_text(encoding="utf-8") != expected_service or \
            preset_path.read_text(encoding="utf-8") != (
                "enable osq-agyd.socket\ndisable osq-agyd.service\n"
            ):
        raise ContractError("AGY daemon systemd literal mismatch")
    if any(
        stat.S_IMODE(path.stat().st_mode) != 0o644
        for path in (socket_path, service_path, preset_path)
    ):
        raise ContractError("AGY daemon policy source modes mismatch")
    daemon = sources["daemon"]
    for marker in (
        "pub const FRAME_MAX: usize = 16 * 1024;", "pub const ACTIVITY_LIMIT: usize = 100;",
        'pub const BROKER_ARGV: [&str; 3] = ["/usr/bin/sudo", "-n", "/usr/lib/osq/osq-agy-broker"];',
        "sys::peer_uid(stream.as_raw_fd()).ok() != Some(sys::uid())",
        "sys::kill_group(process.pid, SIGTERM)", "sys::kill_group(process.pid, SIGKILL)",
        "state.mode = NORMAL;", "fs::rename(&temporary, &self.path)", ".env_clear()",
        "broker_argv: BROKER_ARGV.map(String::from).to_vec(),", "let listener = adopted.try_clone().ok()?;",
    ):
        if marker not in daemon:
            raise ContractError(f"AGY daemon contract marker missing: {marker}")
    if "const SO_PEERCRED: c_int = 17;" not in sources["sys"]:
        raise ContractError("AGY daemon contract marker missing: SO_PEERCRED")

    result_schema = load_json(result_schema_path)
    if sha256_file(result_schema_path) != lock["AGY_TASK_RESULT_SCHEMA_SHA256"]:
        raise ContractError("AGY task result schema digest mismatch")
    canonical_result = {"schema_version": 1, "text": "done"}
    action_result = {
        "schema_version": 1,
        "text": "install curl",
        "action": {"verb": "package.install", "params": {"packages": ["curl"]}},
    }
    if result_schema.get("type") != "object" or result_schema.get("additionalProperties") is not False or \
            result_schema.get("required") != ["schema_version", "text"] or \
            any(schema_errors(value, result_schema, result_schema) for value in (canonical_result, action_result)):
        raise ContractError("AGY task result schema rejects its closed canonical results")
    rejected_results = [
        {**canonical_result, "argv": ["sh"]},
        {**action_result, "action": {"verb": "shell.exec", "params": {}}},
        {**action_result, "action": {"verb": "package.upgrade", "params": {"packages": ["curl"]}}},
    ]
    if any(not schema_errors(value, result_schema, result_schema) for value in rejected_results):
        raise ContractError("AGY task result schema accepts a forbidden result")

    launcher = sources["launch"] + sources["policy"]
    fixed_argv = (
        'pub const AGY: &str = "/usr/lib/osq/agy/agy";\n'
        'pub const AGY_SETTINGS: &str = "/etc/osq-agy/settings.json";\n'
        'pub const AGY_TASK_SCHEMA: &str = "/usr/share/osq-agy/task-result.schema.json";\n'
        'pub const AGY_ARGS: [&str; 10] = [\n'
        '    "--input-format", "stream-json",\n'
        '    "--output-format", "stream-json",\n'
        '    "--json-schema", AGY_TASK_SCHEMA,\n'
        '    "--sandbox",\n'
        '    "--disable-slash-commands",\n'
        '    "--settings", AGY_SETTINGS,\n'
        '];\n'
    )
    if fixed_argv not in launcher or ".args(AGY_ARGS)" not in launcher or ".env_clear()" not in launcher:
        raise ContractError("AGY launcher fixed argv/process contract mismatch")
    for forbidden in ("--dangerously-skip-permissions", "--add-dir", "--remote-control",
                      "--remote-agent", "--continue", "--conversation", '"--mode"'):
        if forbidden in launcher or forbidden in daemon:
            raise ContractError(f"AGY launcher contains forbidden override: {forbidden}")


def validate_serial_contract(path: Path | None = None) -> None:
    serial_path = path or (ROOT / "tests/fixtures/serial/records.ndjson")
    lines = serial_path.read_text(encoding="utf-8").splitlines()
    if len(lines) != 2 or not lines[0].startswith("OSQ_IP ") or not lines[1].startswith("OSQ_READY "):
        raise ContractError("serial fixture must contain exactly OSQ_IP then OSQ_READY")
    ip = json.loads(lines[0][len("OSQ_IP "):], object_pairs_hook=reject_duplicate_pairs)
    ready = json.loads(lines[1][len("OSQ_READY "):], object_pairs_hook=reject_duplicate_pairs)
    if set(ip) != {"address"} or set(ready) != {"network", "ssh", "boot_id"}:
        raise ContractError("serial records contain invented or missing fields")
    if ready["network"] is not True or ready["ssh"] is not True:
        raise ContractError("OSQ_READY fixture must mean network and SSH are usable")


def validate_init_contract() -> None:
    value = load_json(ROOT / "tests/fixtures/contracts/osq-init.v1.json")
    expected = {
        "schema_version": 1, "tag": "osq-init", "mount_path": "/run/osq/init",
        "read_only": True, "disposable_disk_required": True,
        "files": {
            "authorized_keys": {"name": "authorized_keys", "mode": "0400"},
            "nonce": {"name": "nonce", "mode": "0400"},
        },
    }
    if value != expected:
        raise ContractError("osq-init fixture must contain only the authorized key and nonce contract")


def validate_repository_shape() -> None:
    required = [
        "Makefile", ".gitignore", "README.md", "Brewfile", "config/versions.lock",
        "scripts/lib/common.sh", "scripts/contracts/materialize-keyring-path.sh",
        "scripts/contracts/clean-output.sh", "scripts/test/static.sh",
        "scripts/builder/generate-package-lock.sh", "scripts/builder/package-lock-guest.sh",
        "config/packages/builder.top-level", "config/packages/builder.list",
        "config/packages/signer.top-level", "config/packages/signer.list",
        "builder/lima/osq-signer.yaml", "scripts/signer/run.sh", "scripts/signer/recover.sh",
        "scripts/signer/exec.sh", "scripts/signer/keygen-guest.sh", "scripts/signer/sign-guest.sh",
        "scripts/signer/render-config.py", "scripts/signer/validate-lifecycle.py",
        "scripts/signer/atomic-publish.py",
        "tests/signer/test_lifecycle.sh",
        "config/vmware/keyboard-profile.v1.json", "packages/osq-codex/control",
        "packages/osq-codex/root/usr/share/osq-codex/broker-request.schema.json",
        "packages/osq-codex/root/usr/share/osq-codex/task-result.schema.json",
        "packages/osq-codex/root/etc/codex/config.toml",
        "packages/osq-codex/root/etc/codex/requirements.toml",
        "packages/osq-codex/runtime/Cargo.toml", "packages/osq-codex/runtime/Cargo.lock",
        "packages/osq-codex/runtime/.cargo/config.toml",
        "packages/osq-codex/runtime/src/daemon.rs", "packages/osq-codex/runtime/src/launch.rs",
        "packages/osq-codex/runtime/src/broker.rs",
        "packages/osq-codex/root/etc/sudoers.d/osq-codex",
        "packages/osq-codex/root/usr/share/osq-codex/allowed-services",
        "packages/osq-codex/root/usr/lib/systemd/user/osq-codexd.socket",
        "packages/osq-codex/root/usr/lib/systemd/user/osq-codexd.service",
        "packages/osq-codex/root/usr/lib/systemd/user-preset/90-osq-codex.preset",
        "packages/osq-codex/root/usr/bin/codex", "scripts/repo/prepare-codex.py",
        "packages/osq-agy/control",
        "packages/osq-agy/root/usr/share/osq-agy/broker-request.schema.json",
        "packages/osq-agy/root/usr/share/osq-agy/task-result.schema.json",
        "packages/osq-agy/root/etc/osq-agy/settings.json",
        "packages/osq-agy/runtime/Cargo.toml", "packages/osq-agy/runtime/Cargo.lock",
        "packages/osq-agy/runtime/.cargo/config.toml",
        "packages/osq-agy/runtime/src/daemon.rs", "packages/osq-agy/runtime/src/launch.rs",
        "packages/osq-agy/runtime/src/broker.rs",
        "packages/osq-agy/root/etc/sudoers.d/osq-agy",
        "packages/osq-agy/root/usr/share/osq-agy/allowed-services",
        "packages/osq-agy/root/usr/lib/systemd/user/osq-agyd.socket",
        "packages/osq-agy/root/usr/lib/systemd/user/osq-agyd.service",
        "packages/osq-agy/root/usr/lib/systemd/user-preset/90-osq-agy.preset",
        "packages/osq-agy/root/usr/bin/agy", "packages/osq-agy/root/usr/bin/agy-login",
        "packages/osq-agy/root/usr/share/applications/osq-agy.desktop",
        "scripts/repo/prepare-agy.py",
        "tests/agy/test_contracts.py", "tests/agy/test_package_runtime.py",
        "tests/agy/test_policy.py", "tests/agy/test_daemon.py", "tests/agy/test_broker.py",
        "tests/codex/test_broker.py", "tests/codex/test_daemon.py",
        "docs/architecture.md", "docs/compatibility.md", "docs/security.md",
        "docs/troubleshooting.md",
    ]
    missing = [path for path in required if not (ROOT / path).is_file()]
    if missing:
        raise ContractError(f"required repository files missing: {missing}")
    makefile = (ROOT / "Makefile").read_text(encoding="utf-8")
    for target in ("bootstrap", "build", "run", "test", "clean", "test-static", "diagnose-contracts"):
        if not re.search(rf"(^|[ ]){re.escape(target)}(?=[: ])", makefile, re.M):
            raise ContractError(f"Makefile target missing: {target}")
    ignored = (ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
    if "/out/" not in ignored:
        raise ContractError(".gitignore must ignore the complete generated out/ tree")


def run_all(*, materialize: bool, require_materialized: bool = True) -> None:
    lock = load_lock()
    validate_package_lists()
    validate_builder_package_inputs()
    validate_signer_package_inputs()
    validate_signer_lima_policy()
    validate_image_package_inputs()
    validate_compatibility_guest_policy()
    validate_guest_shutdown_policy()
    validate_guest_ssh_policy()
    if materialize:
        materialize_keyring_path(lock)
    materialized_path = ROOT / "out/contracts/osq-repo-keyring-path.txt"
    if require_materialized or materialized_path.exists():
        validate_materialized_path(lock, materialized_path)
    validate_schemas_and_fixtures(lock)
    validate_codex_contracts(lock)
    validate_agy_contracts(lock)
    validate_serial_contract()
    validate_init_contract()
    validate_repository_shape()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--materialize-only", action="store_true")
    parser.add_argument("--diagnose", action="store_true")
    args = parser.parse_args()
    try:
        lock = load_lock()
        if args.materialize_only:
            path = materialize_keyring_path(lock)
            validate_materialized_path(lock)
            print(f"OSQ: materialized {path.relative_to(ROOT)}")
            return 0
        run_all(materialize=False, require_materialized=not args.diagnose)
        mode = "diagnostics" if args.diagnose else "contracts"
        print(f"OSQ: {mode} valid")
        return 0
    except (ContractError, OSError, KeyError, json.JSONDecodeError) as exc:
        print(f"OSQ_E_CONTRACT_INVALID: {exc}", file=sys.stderr)
        return 65


if __name__ == "__main__":
    raise SystemExit(main())
