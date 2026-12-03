#!/usr/bin/env python3
"""Read-only, fail-closed G002 host and immutable-input capability report."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MINIMUM_MACOS_MAJOR = 26
DEFAULT_LOCK = ROOT / "config/versions.lock"
DEFAULT_PACKAGE_LOCK = ROOT / "config/packages/builder.list"
REPORT = ROOT / "out/reports/bootstrap.json"
HEX64 = re.compile(r"^[0-9a-f]{64}$")
HEX128 = re.compile(r"^[0-9a-f]{128}$")
REQUIRED_BINDINGS = {
    "LIMA_ASSET_URL": None,
    "LIMA_ASSET_FORMAT": {"tar.gz"},
    "LIMA_SHA256": None,
    "BUILDER_IMAGE_URL": None,
    "BUILDER_IMAGE_FORMAT": {"qcow2"},
    "BUILDER_IMAGE_PUBLISHED_SHA512": None,
    "BUILDER_IMAGE_CHECKSUM_MANIFEST_URL": None,
    "MMDEBSTRAP_ARTIFACT_URL": None,
    "MMDEBSTRAP_ARTIFACT_FORMAT": {"deb"},
    "MMDEBSTRAP_SHA256": None,
}
REQUIRED_PACKAGES = {
    "mmdebstrap", "debootstrap", "apt-utils", "dpkg-dev", "gnupg",
    "gpgv", "e2fsprogs", "zstd", "jq", "util-linux", "make", "patch",
}
DEFAULT_COMMAND_TIMEOUT_SECONDS = 30
SWIFT_COMPILE_TIMEOUT_SECONDS = 120


def run(*command: str, timeout_seconds: int = DEFAULT_COMMAND_TIMEOUT_SECONDS) -> tuple[int, str]:
    try:
        result = subprocess.run(command, text=True, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, timeout=timeout_seconds, check=False)
        return result.returncode, result.stdout.strip()
    except subprocess.TimeoutExpired:
        return 124, f"command timed out after {timeout_seconds}s: {' '.join(command)}"
    except OSError as exc:
        return 127, str(exc)


def load_lock(path: Path) -> tuple[dict[str, str], list[dict[str, str]]]:
    values: dict[str, str] = {}
    errors: list[dict[str, str]] = []
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        return values, [{"code": "OSQ_E_PIN_LOCK", "detail": str(exc)}]
    for number, raw in enumerate(lines, 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.count("=") != 1:
            errors.append({"code": "OSQ_E_PIN_LOCK", "detail": f"line {number}: expected KEY=VALUE"})
            continue
        key, value = line.split("=", 1)
        if key in values:
            errors.append({"code": "OSQ_E_PIN_LOCK", "detail": f"duplicate key {key}"})
        values[key] = value
    return values, errors


def validate_bindings(lock: dict[str, str], package_path: Path) -> tuple[list[dict[str, str]], list[dict[str, str]]]:
    errors: list[dict[str, str]] = []
    packages: list[dict[str, str]] = []
    for key, allowed in REQUIRED_BINDINGS.items():
        value = lock.get(key)
        if not value:
            errors.append({"code": "OSQ_E_PIN_MISSING", "detail": key})
        elif allowed and value not in allowed:
            errors.append({"code": "OSQ_E_PIN_FORMAT", "detail": f"{key}={value}"})
        elif key.endswith("_SHA256") and not HEX64.fullmatch(value):
            errors.append({"code": "OSQ_E_PIN_DIGEST", "detail": key})
        elif key.endswith("_SHA512") and not HEX128.fullmatch(value):
            errors.append({"code": "OSQ_E_PIN_DIGEST", "detail": key})
    for key in ("LIMA_ASSET_URL", "BUILDER_IMAGE_URL", "BUILDER_IMAGE_CHECKSUM_MANIFEST_URL",
                "MMDEBSTRAP_ARTIFACT_URL"):
        value = lock.get(key, "")
        if value and not value.startswith("https://"):
            errors.append({"code": "OSQ_E_PIN_URL", "detail": f"{key} must use https"})
    try:
        lines = package_path.read_text(encoding="utf-8").splitlines()
    except OSError:
        errors.append({"code": "OSQ_E_PIN_MISSING", "detail": "config/packages/builder.list"})
        return errors, packages
    seen: set[str] = set()
    for number, raw in enumerate(lines, 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        fields = line.split("|")
        if len(fields) != 4 or fields[2] not in {"arm64", "all"} or not HEX64.fullmatch(fields[3]):
            errors.append({"code": "OSQ_E_PIN_PACKAGE", "detail": f"builder.list:{number}"})
            continue
        name, version, architecture, digest = fields
        if not version or re.search(r"(^|[-_.])(latest|stable|current)($|[-_.])", version, re.I):
            errors.append({"code": "OSQ_E_PIN_PACKAGE", "detail": f"builder.list:{number}: version"})
            continue
        if name in seen:
            errors.append({"code": "OSQ_E_PIN_PACKAGE", "detail": f"duplicate {name}"})
            continue
        seen.add(name)
        packages.append({"name": name, "version": version, "architecture": architecture, "sha256": digest})
    for missing in sorted(REQUIRED_PACKAGES - seen):
        errors.append({"code": "OSQ_E_PIN_MISSING", "detail": f"builder package {missing}"})
    return errors, packages


def apple_toolchain() -> dict[str, object]:
    developer_rc, developer = run("xcode-select", "-p")
    swift_path = shutil.which("swift")
    swift_rc, swift_version = run("swift", "--version") if swift_path else (127, "swift not found")
    sdk_rc, sdk_path = run("xcrun", "--sdk", "macosx", "--show-sdk-path")
    sdk_build_rc, sdk_build = run("xcrun", "--sdk", "macosx", "--show-sdk-build-version")
    package_rc, package_version = run("pkgutil", "--pkg-info=com.apple.pkg.CLTools_Executables")
    xcode_rc, xcode_version = run("xcodebuild", "-version")
    compile_rc, compile_output = 127, "swift or SDK unavailable"
    if swift_path and sdk_rc == 0:
        source = "import Virtualization\nlet c = VZVirtualMachineConfiguration()\ndo { try c.validate() } catch { }\n"
        with tempfile.TemporaryDirectory(prefix="osq-vz-probe.") as directory:
            source_path = Path(directory) / "probe.swift"
            output_path = Path(directory) / "probe"
            source_path.write_text(source, encoding="utf-8")
            compile_rc, compile_output = run(
                swift_path, "-module-cache-path", str(Path(directory) / "module-cache"),
                "-sdk", sdk_path, str(source_path), "-o", str(output_path),
                timeout_seconds=SWIFT_COMPILE_TIMEOUT_SECONDS,
            )
    return {
        "developer_directory": developer if developer_rc == 0 else None,
        "clt_package": package_version if package_rc == 0 else None,
        "xcode": xcode_version if xcode_rc == 0 else None,
        "swift_path": swift_path,
        "swift_version": swift_version,
        "sdk_path": sdk_path if sdk_rc == 0 else None,
        "sdk_build_version": sdk_build if sdk_build_rc == 0 else None,
        "virtualization_compile": {"ok": compile_rc == 0, "detail": compile_output},
    }


def lima_status(lock: dict[str, str]) -> tuple[dict[str, object], list[dict[str, str]]]:
    errors: list[dict[str, str]] = []
    binary = Path(os.environ.get("OSQ_LIMACTL", ROOT / "out/tools/lima/bin/limactl"))
    receipt = Path(os.environ.get("OSQ_LIMA_RECEIPT", ROOT / "out/tools/lima/receipt.json"))
    rc, version_output = run(str(binary), "--version") if binary.is_file() else (127, "missing")
    version_match = re.search(r"([0-9]+(?:\.[0-9]+)+)", version_output)
    actual_version = version_match.group(1) if version_match else None
    receipt_value: dict[str, object] | None = None
    try:
        receipt_value = json.loads(receipt.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        pass
    if not binary.is_file():
        errors.append({"code": "OSQ_E_LIMA_MISSING", "detail": str(binary)})
    elif rc != 0 or actual_version != lock.get("LIMA_VERSION"):
        errors.append({"code": "OSQ_E_LIMA_VERSION", "detail": f"expected {lock.get('LIMA_VERSION')}, got {actual_version}"})
    if receipt_value != {"asset_url": lock.get("LIMA_ASSET_URL"), "sha256": lock.get("LIMA_SHA256")}:
        errors.append({"code": "OSQ_E_LIMA_RECEIPT", "detail": "asset receipt does not match lock"})
    return {"path": str(binary), "version": actual_version, "receipt": receipt_value}, errors


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--diagnose", action="store_true")
    parser.add_argument("--require-ready", action="store_true")
    parser.add_argument("--inputs-only", action="store_true")
    parser.add_argument("--report", default=os.environ.get("OSQ_BOOTSTRAP_REPORT", str(REPORT)))
    args = parser.parse_args()
    lock_path = Path(os.environ.get("OSQ_LOCK_FILE", DEFAULT_LOCK))
    package_path = Path(os.environ.get("OSQ_BUILDER_PACKAGE_LOCK", DEFAULT_PACKAGE_LOCK))
    lock, errors = load_lock(lock_path)
    binding_errors, packages = validate_bindings(lock, package_path)
    errors.extend(binding_errors)
    machine = platform.machine()
    mac_version = platform.mac_ver()[0]
    toolchain: dict[str, object] = {}
    lima: dict[str, object] = {}
    if not args.inputs_only:
        if machine != "arm64":
            errors.append({"code": "OSQ_E_HOST_ARCH", "detail": f"expected arm64, got {machine or 'unknown'}"})
        # Follow the running macOS; OSQ_EXPECTED_MACOS pins an exact reference host when set.
        expected_macos = os.environ.get("OSQ_EXPECTED_MACOS")
        major = mac_version.split(".", 1)[0]
        if expected_macos and mac_version != expected_macos:
            errors.append({"code": "OSQ_E_HOST_VERSION", "detail": f"expected {expected_macos}, got {mac_version or 'unknown'}"})
        elif not expected_macos and not (major.isdigit() and int(major) >= MINIMUM_MACOS_MAJOR):
            errors.append({"code": "OSQ_E_HOST_VERSION", "detail": f"expected macOS {MINIMUM_MACOS_MAJOR} or later, got {mac_version or 'unknown'}"})
        toolchain = apple_toolchain()
        if not toolchain["virtualization_compile"]["ok"]:  # type: ignore[index]
            compile_detail = toolchain["virtualization_compile"]["detail"]  # type: ignore[index]
            errors.append({
                "code": "OSQ_E_APPLE_TOOLCHAIN",
                "detail": f"Virtualization Swift probe did not compile: {compile_detail}",
            })
        lima, lima_errors = lima_status(lock)
        errors.extend(lima_errors)
    disk = shutil.disk_usage(ROOT)
    mem_rc, memory = run("sysctl", "-n", "hw.memsize") if not args.inputs_only else (127, "")
    if not args.inputs_only and (mem_rc != 0 or not memory.isdigit()):
        errors.append({"code": "OSQ_E_HOST_MEMORY", "detail": "hw.memsize is unavailable"})
    report = {
        "schema_version": 1,
        "ready": not errors,
        "host": {"architecture": machine, "macos_version": mac_version,
                 "memory_bytes": int(memory) if mem_rc == 0 and memory.isdigit() else None,
                 "disk_free_bytes": disk.free},
        "apple_toolchain": toolchain,
        "immutable_inputs": {"lock_path": str(lock_path), "builder_package_lock": str(package_path),
                             "builder_packages": packages},
        "lima": lima,
        "builder": {"required_architecture": "aarch64", "required_os": "Debian GNU/Linux 13", "vm_type": "vz"},
        "diagnostics": errors,
    }
    destination = Path(args.report)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    for error in errors:
        print(f"{error['code']}: {error['detail']}", file=os.sys.stderr)
    print(f"OSQ: host report {destination}")
    return 65 if args.require_ready and errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
