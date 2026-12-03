#!/usr/bin/env python3
from __future__ import annotations

import argparse
import functools
import hashlib
import importlib.util
import json
import os
import pathlib
import re
import secrets
import shutil
import stat
import subprocess
import sys
import tempfile


SUPPORTING_PATHS = frozenset({
    "out/reports/g008-rehearsal-source-tree.json",
    "out/logs/g008-rehearsal-transcript.log",
    "out/reports/g008-rehearsal-compatibility.json",
    "out/reports/g008-rehearsal-run.json",
    "out/logs/g008-rehearsal-serial.log",
    "out/reports/g008-rehearsal-artifact-manifest.json",
    "out/reports/g008-rehearsal-fingerprint-adoption.json",
    "out/reports/g008-rehearsal-keyring-adoption.json",
    "out/reports/g008-rehearsal-InRelease",
    "out/reports/g008-rehearsal-Release",
    "out/reports/g008-rehearsal-Release.gpg",
    "out/reports/g008-rehearsal-keyring.deb",
    "out/reports/g008-rehearsal-osq-vm",
})
FIXED_RUNNER_SOURCE_ROOT = pathlib.Path("/tmp/osq-g008-runner-source")
def release_bin_dir() -> str:
    """Release product directory relative to vm-runner, as the installed Swift toolchain
    reports it (.build/arm64-apple-macosx/release before swiftbuild, .build/out/Products/Release after)."""
    package = pathlib.Path(__file__).resolve().parents[2] / "vm-runner"
    output = subprocess.check_output(["swift", "build", "-c", "release", "--show-bin-path"], cwd=package, text=True).strip()
    return pathlib.Path(output).resolve().relative_to(package.resolve()).as_posix()

@functools.cache
def fixed_runner_path() -> pathlib.Path:
    return FIXED_RUNNER_SOURCE_ROOT / "vm-runner" / release_bin_dir() / "osq-vm"
FIXED_RUNNER_LOCK_ROOT = pathlib.Path("/tmp/osq-g008-runner-source.lock")
FIXED_RUNNER_LOCK_OWNER = FIXED_RUNNER_LOCK_ROOT / "owner.json"
FIXED_RUNNER_SOURCE_OWNER = FIXED_RUNNER_SOURCE_ROOT / ".osq-runner-lock-owner.json"
RUNNER_BUILD_RECIPE = {
    "id": "osq-g008-swift-release-deterministic-v2",
    "source_date_epoch": 946684800,
    "zero_ar_date": True,
    "swift_debug_flag": "-gnone",
    "linker_uuid_flag": "content-derived-default",
    "codesign_timestamp": "none",
}
RUNNER_SWIFT_BUILD_COMMAND = (
    "/usr/bin/env", "ZERO_AR_DATE=1", "SOURCE_DATE_EPOCH=946684800",
    "swift", "build", "-c", "release",
    "-Xswiftc", "-gnone",
)
RUNNER_RECOVERY_CONFIRMATION = "REMOVE-STALE-OSQ-G008-RUNNER"


class RehearsalError(ValueError):
    pass


def require(condition, message):
    if not condition:
        raise RehearsalError(message)


def reject_duplicate_pairs(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise RehearsalError(f"duplicate JSON key: {key}")
        value[key] = item
    return value


def load(path):
    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=reject_duplicate_pairs)


def sha(path):
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def runner_source_binding(source_manifest):
    entries = []
    for entry in source_manifest.get("entries", []):
        if not isinstance(entry, dict) or not str(entry.get("path", "")).startswith("vm-runner/"):
            continue
        require(set(entry) == {"path", "mode", "bytes", "sha256"}, "runner source manifest entry")
        path = pathlib.PurePosixPath(entry["path"])
        require(".build" not in path.parts and ".." not in path.parts, "generated or unsafe runner source path")
        require(entry["mode"] in {"100644", "100755"}, "runner source mode")
        require(isinstance(entry["bytes"], int) and entry["bytes"] >= 0, "runner source size")
        require(re.fullmatch(r"[0-9a-f]{64}", entry["sha256"]) is not None, "runner source digest")
        entries.append(entry)
    entries.sort(key=lambda item: os.fsencode(item["path"]))
    require(entries and any(entry["path"] == "vm-runner/Package.swift" for entry in entries), "runner source manifest subset")
    digest = hashlib.sha256()
    for entry in entries:
        row = "\0".join((entry["path"], entry["mode"], str(entry["bytes"]), entry["sha256"]))
        digest.update(row.encode("utf-8") + b"\n")
    return entries, digest.hexdigest()


def validate_runner_owner_record(owner) -> None:
    require(isinstance(owner, dict) and set(owner) == {"pid", "nonce"}, "runner lock owner contract")
    require(isinstance(owner["pid"], int) and not isinstance(owner["pid"], bool) and owner["pid"] > 0, "runner lock owner pid")
    require(re.fullmatch(r"[0-9a-f]{64}", owner["nonce"]) is not None, "runner lock owner nonce")


def pid_is_live(pid: int) -> bool:
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def require_live_current_user_pid(pid: int) -> None:
    require(pid_is_live(pid), "runner lock owner pid is not live")
    result = subprocess.run(
        ["/bin/ps", "-o", "uid=", "-p", str(pid)], stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL, text=True,
    )
    require(result.returncode == 0 and result.stdout.strip() == str(os.getuid()), "runner lock owner pid user")


def validate_runner_lock_owner(owner) -> None:
    validate_runner_owner_record(owner)
    require(FIXED_RUNNER_LOCK_ROOT.is_dir() and not FIXED_RUNNER_LOCK_ROOT.is_symlink(), "runner lock is missing or unsafe")
    require(stat.S_IMODE(FIXED_RUNNER_LOCK_ROOT.stat().st_mode) == 0o700, "runner lock mode")
    expected_lock = pathlib.Path("/tmp").resolve() / FIXED_RUNNER_LOCK_ROOT.name
    require(FIXED_RUNNER_LOCK_ROOT.resolve() == expected_lock, "runner lock physical path")
    require(FIXED_RUNNER_LOCK_OWNER.is_file() and not FIXED_RUNNER_LOCK_OWNER.is_symlink(), "runner lock owner file is missing or unsafe")
    require(stat.S_IMODE(FIXED_RUNNER_LOCK_OWNER.stat().st_mode) == 0o600, "runner lock owner file mode")
    require(load(FIXED_RUNNER_LOCK_OWNER) == owner, "runner lock is owned by another process")


def write_receipt(path: pathlib.Path, value) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    descriptor = os.open(str(path), flags, 0o600)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            json.dump(value, handle, sort_keys=True)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
    except Exception:
        try:
            path.unlink()
        except OSError:
            pass
        raise


def acquire_runner_lock(owner_pid: int | None = None):
    if owner_pid is None:
        owner_pid = os.getpid()
    else:
        require(owner_pid == os.getppid(), "shell runner lock owner pid must equal the helper parent")
        require_live_current_user_pid(owner_pid)
    owner = {"pid": owner_pid, "nonce": secrets.token_hex(32)}
    try:
        os.mkdir(FIXED_RUNNER_LOCK_ROOT, 0o700)
    except FileExistsError as error:
        raise RehearsalError("fixed runner lock is busy, stale, or unsafe") from error
    try:
        FIXED_RUNNER_LOCK_ROOT.chmod(0o700)
        write_receipt(FIXED_RUNNER_LOCK_OWNER, owner)
        validate_runner_lock_owner(owner)
    except Exception:
        if FIXED_RUNNER_LOCK_OWNER.is_file() and not FIXED_RUNNER_LOCK_OWNER.is_symlink():
            FIXED_RUNNER_LOCK_OWNER.unlink()
        FIXED_RUNNER_LOCK_ROOT.rmdir()
        raise
    if os.path.lexists(str(FIXED_RUNNER_SOURCE_ROOT)):
        FIXED_RUNNER_LOCK_OWNER.unlink()
        FIXED_RUNNER_LOCK_ROOT.rmdir()
        raise RehearsalError("fixed runner source path is stale or unsafe")
    return owner


def lstat_owned(path: pathlib.Path):
    information = path.lstat()
    require(information.st_uid == os.getuid(), f"recovery path is not owned by the current user: {path}")
    require(path.parent.resolve() == pathlib.Path("/tmp").resolve(), f"recovery physical parent: {path}")
    return information


def recover_runner_lock(confirmation: str) -> None:
    require(confirmation == RUNNER_RECOVERY_CONFIRMATION, "runner recovery confirmation mismatch")
    source_exists = os.path.lexists(str(FIXED_RUNNER_SOURCE_ROOT))
    lock_exists = os.path.lexists(str(FIXED_RUNNER_LOCK_ROOT))
    require(source_exists or lock_exists, "no fixed runner state to recover")
    if source_exists:
        require(lock_exists, "runner source recovery requires its exact lock")
        lock_stat = lstat_owned(FIXED_RUNNER_LOCK_ROOT)
        require(stat.S_ISDIR(lock_stat.st_mode) and not FIXED_RUNNER_LOCK_ROOT.is_symlink(), "runner source recovery requires a regular lock directory")
        require(FIXED_RUNNER_LOCK_ROOT.resolve() == pathlib.Path("/tmp").resolve() / FIXED_RUNNER_LOCK_ROOT.name, "runner recovery lock path")
        require(set(item.name for item in FIXED_RUNNER_LOCK_ROOT.iterdir()) == {FIXED_RUNNER_LOCK_OWNER.name}, "runner recovery lock shape")
        require(FIXED_RUNNER_LOCK_OWNER.is_file() and not FIXED_RUNNER_LOCK_OWNER.is_symlink(), "runner recovery owner file")
        require(FIXED_RUNNER_LOCK_OWNER.stat().st_uid == os.getuid() and stat.S_IMODE(FIXED_RUNNER_LOCK_OWNER.stat().st_mode) == 0o600, "runner recovery owner file ownership/mode")
        owner = load(FIXED_RUNNER_LOCK_OWNER)
        validate_runner_owner_record(owner)
        require(not pid_is_live(owner["pid"]), "live runner lock owner recovery is forbidden")
        source_stat = lstat_owned(FIXED_RUNNER_SOURCE_ROOT)
        require(stat.S_ISDIR(source_stat.st_mode) and not FIXED_RUNNER_SOURCE_ROOT.is_symlink(), "runner recovery source must be a regular directory")
        require(FIXED_RUNNER_SOURCE_ROOT.resolve() == pathlib.Path("/tmp").resolve() / FIXED_RUNNER_SOURCE_ROOT.name, "runner recovery source path")
        require(
            {item.name for item in FIXED_RUNNER_SOURCE_ROOT.iterdir()} == {"vm-runner", FIXED_RUNNER_SOURCE_OWNER.name}
            and (FIXED_RUNNER_SOURCE_ROOT / "vm-runner").is_dir()
            and not (FIXED_RUNNER_SOURCE_ROOT / "vm-runner").is_symlink(),
            "runner recovery source shape",
        )
        require(FIXED_RUNNER_SOURCE_OWNER.is_file() and not FIXED_RUNNER_SOURCE_OWNER.is_symlink(), "runner recovery source owner marker")
        require(FIXED_RUNNER_SOURCE_OWNER.stat().st_uid == os.getuid() and stat.S_IMODE(FIXED_RUNNER_SOURCE_OWNER.stat().st_mode) == 0o600, "runner recovery source owner ownership/mode")
        require(load(FIXED_RUNNER_SOURCE_OWNER) == owner, "runner recovery owner marker mismatch")
        shutil.rmtree(FIXED_RUNNER_SOURCE_ROOT)
        FIXED_RUNNER_LOCK_OWNER.unlink()
        FIXED_RUNNER_LOCK_ROOT.rmdir()
        return
    lock_stat = lstat_owned(FIXED_RUNNER_LOCK_ROOT)
    if stat.S_ISLNK(lock_stat.st_mode) or stat.S_ISREG(lock_stat.st_mode):
        FIXED_RUNNER_LOCK_ROOT.unlink()
        return
    require(stat.S_ISDIR(lock_stat.st_mode), "unsupported runner lock recovery entry")
    require(FIXED_RUNNER_LOCK_ROOT.resolve() == pathlib.Path("/tmp").resolve() / FIXED_RUNNER_LOCK_ROOT.name, "runner recovery lock path")
    entries = list(FIXED_RUNNER_LOCK_ROOT.iterdir())
    require({item.name for item in entries}.issubset({FIXED_RUNNER_LOCK_OWNER.name}), "runner recovery lock shape")
    if FIXED_RUNNER_LOCK_OWNER.exists() and not FIXED_RUNNER_LOCK_OWNER.is_symlink():
        try:
            owner = load(FIXED_RUNNER_LOCK_OWNER)
            validate_runner_owner_record(owner)
        except (OSError, UnicodeError, json.JSONDecodeError, RehearsalError, KeyError, TypeError):
            owner = None
        if owner is not None:
            require(not pid_is_live(owner["pid"]), "live runner lock owner recovery is forbidden")
    if os.path.lexists(str(FIXED_RUNNER_LOCK_OWNER)):
        FIXED_RUNNER_LOCK_OWNER.unlink()
    FIXED_RUNNER_LOCK_ROOT.rmdir()


def cleanup_fixed_runner_source(destination: pathlib.Path, owner) -> None:
    require(destination == FIXED_RUNNER_SOURCE_ROOT, "unsafe runner source cleanup path")
    validate_runner_lock_owner(owner)
    if os.path.lexists(str(destination)):
        require(destination.is_dir() and not destination.is_symlink(), "unsafe runner source cleanup target")
        expected_source = pathlib.Path("/tmp").resolve() / FIXED_RUNNER_SOURCE_ROOT.name
        require(destination.resolve() == expected_source, "runner source physical cleanup path")
        require(FIXED_RUNNER_SOURCE_OWNER.is_file() and not FIXED_RUNNER_SOURCE_OWNER.is_symlink(), "runner source owner file is missing or unsafe")
        require(stat.S_IMODE(FIXED_RUNNER_SOURCE_OWNER.stat().st_mode) == 0o600, "runner source owner file mode")
        require(load(FIXED_RUNNER_SOURCE_OWNER) == owner, "runner source is owned by another process")
        shutil.rmtree(destination)


def release_runner_lock(owner) -> None:
    validate_runner_lock_owner(owner)
    cleanup_fixed_runner_source(FIXED_RUNNER_SOURCE_ROOT, owner)
    FIXED_RUNNER_LOCK_OWNER.unlink()
    FIXED_RUNNER_LOCK_ROOT.rmdir()


def stage_runner_source(source_root: pathlib.Path, source_manifest, destination: pathlib.Path, owner):
    require(destination == FIXED_RUNNER_SOURCE_ROOT, "runner source destination must be fixed")
    validate_runner_lock_owner(owner)
    require(not os.path.lexists(str(destination)), "fixed runner source path is busy or stale")
    entries, source_digest = runner_source_binding(source_manifest)
    destination.mkdir(mode=0o700)
    try:
        destination.chmod(0o700)
        write_receipt(FIXED_RUNNER_SOURCE_OWNER, owner)
        for entry in entries:
            relative = pathlib.PurePosixPath(entry["path"])
            source = source_root.joinpath(*relative.parts)
            require(source.is_file() and not source.is_symlink(), f"runner source missing or unsafe: {relative}")
            require(source.stat().st_size == entry["bytes"] and sha(source) == entry["sha256"], f"runner source binding: {relative}")
            target = destination.joinpath(*relative.parts)
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, target, follow_symlinks=False)
            target.chmod(0o755 if entry["mode"] == "100755" else 0o644)
        return {"source_sha256": source_digest, "source_file_count": len(entries)}
    except Exception:
        cleanup_fixed_runner_source(destination, owner)
        raise


def safe_file(root: pathlib.Path, relative: str) -> pathlib.Path:
    pure = pathlib.PurePosixPath(relative)
    require(not pure.is_absolute() and pure.parts and ".." not in pure.parts, f"unsafe evidence path: {relative}")
    path = root.joinpath(*pure.parts)
    require(path.exists() and not path.is_symlink(), f"missing/symlink evidence: {relative}")
    resolved_root = root.resolve()
    resolved_path = path.resolve()
    require(resolved_path == resolved_root.joinpath(*pure.parts) and resolved_path.is_relative_to(resolved_root), f"evidence path crosses a symlink or escapes: {relative}")
    require(stat.S_ISREG(path.lstat().st_mode), f"non-regular evidence: {relative}")
    return path


def parse_gpgv_status(status: str, expected_fingerprint: str) -> None:
    require(re.fullmatch(r"[0-9A-F]{40}", expected_fingerprint) is not None, "expected signing fingerprint grammar")
    valid = []
    forbidden = {"BADSIG", "ERRSIG", "NO_PUBKEY", "EXPSIG", "EXPKEYSIG", "REVKEYSIG"}
    for line in status.splitlines():
        fields = line.split()
        if len(fields) >= 2 and fields[0] == "[GNUPG:]":
            if fields[1] == "VALIDSIG":
                require(len(fields) >= 3, "malformed gpgv VALIDSIG status")
                valid.append(fields[2])
            require(fields[1] not in forbidden, f"gpgv failure status: {fields[1]}")
    require(valid == [expected_fingerprint], "gpgv must emit exactly one VALIDSIG for the adopted fingerprint")


def validate_public_signing_shapes(inrelease: pathlib.Path, keyring_package: pathlib.Path) -> None:
    signed = inrelease.read_bytes()
    require(
        signed.startswith(b"-----BEGIN PGP SIGNED MESSAGE-----\n")
        and signed.count(b"-----BEGIN PGP SIGNATURE-----") == 1
        and signed.count(b"-----END PGP SIGNATURE-----") == 1,
        "copied InRelease is not one clear-signed document",
    )
    require(keyring_package.read_bytes()[:8] == b"!<arch>\n", "copied keyring is not a Debian package archive")


def run_checked(command, *, cwd: pathlib.Path, label: str) -> str:
    result = subprocess.run(
        [str(item) for item in command], cwd=str(cwd), stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT, text=True,
    )
    detail = result.stdout.strip()[-2000:]
    require(result.returncode == 0, f"{label} failed: {detail}")
    return result.stdout


def validate_runner_artifact(path: pathlib.Path, expected_build_id: str) -> None:
    require(path.is_file() and not path.is_symlink(), "runner must be a regular non-symlink file")
    require(stat.S_IMODE(path.stat().st_mode) == 0o755, "runner mode must be 0755")
    file_output = run_checked(["/usr/bin/file", "-b", path], cwd=path.parent, label="runner file inspection")
    require("Mach-O 64-bit executable arm64" in file_output, "runner must be a Mach-O arm64 executable")
    architectures = run_checked(["/usr/bin/lipo", "-archs", path], cwd=path.parent, label="runner architecture inspection")
    require(architectures.strip() == "arm64", "runner must contain exactly the arm64 architecture")
    load_commands = run_checked(["/usr/bin/otool", "-l", path], cwd=path.parent, label="runner load-command inspection")
    require(load_commands.count("cmd LC_UUID") == 1, "runner must contain exactly one LC_UUID load command")
    run_checked(["/usr/bin/codesign", "--verify", "--strict", "--verbose=2", path], cwd=path.parent, label="runner code-signature verification")
    strings = run_checked(["/usr/bin/strings", path], cwd=path.parent, label="runner build identity inspection")
    require(strings.splitlines().count(expected_build_id) == 1, "runner must contain the exact build identity once")


def require_runner_match(copied: pathlib.Path, trusted: pathlib.Path) -> None:
    require(copied.stat().st_size == trusted.stat().st_size and sha(copied) == sha(trusted), "copied runner does not match the current-source rebuild")


def build_fixed_runner(source_root: pathlib.Path, owner):
    require(source_root == FIXED_RUNNER_SOURCE_ROOT, "runner build source must use the fixed root")
    validate_runner_lock_owner(owner)
    require(source_root.is_dir() and not source_root.is_symlink(), "fixed runner source is missing or unsafe")
    require(FIXED_RUNNER_SOURCE_OWNER.is_file() and not FIXED_RUNNER_SOURCE_OWNER.is_symlink() and load(FIXED_RUNNER_SOURCE_OWNER) == owner, "fixed runner source ownership")
    runner_root = source_root / "vm-runner"
    entitlements = runner_root / "osq-vm.entitlements"
    require((runner_root / "Package.swift").is_file() and entitlements.is_file() and not entitlements.is_symlink(), "trusted runner source inputs")
    run_checked(["swift", "package", "clean"], cwd=runner_root, label="trusted runner clean")
    run_checked(RUNNER_SWIFT_BUILD_COMMAND, cwd=runner_root, label="trusted runner deterministic rebuild")
    trusted = fixed_runner_path()
    require(trusted.is_file() and not trusted.is_symlink(), "trusted release runner is missing")
    run_checked(
        [
            "/usr/bin/codesign", "--force", "--timestamp=none", "--sign", "-",
            "--entitlements", entitlements, trusted,
        ],
        cwd=runner_root,
        label="trusted runner deterministic ad-hoc signing",
    )
    validate_runner_artifact(trusted, "osq-vm-swift-2")
    return {
        "build_recipe": dict(RUNNER_BUILD_RECIPE),
        "runner_sha256": sha(trusted),
        "runner_bytes": trusted.stat().st_size,
    }


def validate_public_signing(root: pathlib.Path, inrelease: pathlib.Path, release: pathlib.Path, release_gpg: pathlib.Path, keyring_package: pathlib.Path, fingerprint: str) -> None:
    validate_public_signing_shapes(inrelease, keyring_package)
    helper = root / "scripts/repo/verify-public-signing.sh"
    require(helper.is_file() and not helper.is_symlink(), "public signing verifier is missing or unsafe")
    with tempfile.TemporaryDirectory(prefix="osq-rehearsal-public-signing-") as directory:
        repository = pathlib.Path(directory)
        distribution = repository / "dists/osq"
        distribution.mkdir(parents=True)
        for source, name in ((inrelease, "InRelease"), (release, "Release"), (release_gpg, "Release.gpg")):
            shutil.copyfile(source, distribution / name)
        run_checked(
            ["/bin/bash", helper, "--repository", repository, "--keyring-package", keyring_package, "--fingerprint", fingerprint],
            cwd=root,
            label="public signing verification",
        )


def validate_runner_source_binding(root: pathlib.Path, copied: pathlib.Path, runner_record, source_manifest) -> None:
    expected_build_id = runner_record["build_id"]
    validate_runner_artifact(copied, expected_build_id)
    owner = acquire_runner_lock()
    try:
        binding = stage_runner_source(root, source_manifest, FIXED_RUNNER_SOURCE_ROOT, owner)
        require(binding["source_sha256"] == runner_record["source_sha256"] and binding["source_file_count"] == runner_record["source_file_count"], "runner source subset binding")
        require(runner_record["build_recipe"] == RUNNER_BUILD_RECIPE, "runner deterministic build recipe identity")
        build_fixed_runner(FIXED_RUNNER_SOURCE_ROOT, owner)
        require_runner_match(copied, fixed_runner_path())
    finally:
        release_runner_lock(owner)


def validate_public_artifact_files(public, signing, records, compatibility, root: pathlib.Path | None = None, source_manifest=None) -> None:
    for name, record in public.items():
        require(record["path"] in records, f"missing copied {name} public artifact")
        copied = records[record["path"]]
        require(copied.stat().st_size == record["bytes"] and sha(copied) == record["sha256"], f"{name} public artifact binding")
    require(public["keyring_package"]["sha256"] == signing["new_keyring_sha256"], "copied keyring/adopted digest binding")
    expected_compatibility_ids = [f"CP-{index:03d}" for index in range(1, 10)] + ["NG-008"]
    require(isinstance(compatibility.get("tests"), list) and [row.get("id") if isinstance(row, dict) else None for row in compatibility["tests"]] == expected_compatibility_ids, "compatibility test IDs are missing, duplicated, or out of order")
    compatibility_environment = compatibility.get("environment", {})
    require(compatibility_environment.get("repository_inrelease_path") == public["inrelease"]["source_path"] and compatibility_environment.get("repository_inrelease_sha256") == public["inrelease"]["sha256"], "copied InRelease/compatibility binding")
    runner_path = records[public["runner"]["path"]]
    require(stat.S_IMODE(runner_path.stat().st_mode) == 0o755 and b"osq-vm-swift-2" in runner_path.read_bytes(), "copied runner executable/build identity")
    if root is not None:
        validate_public_signing(
            root, records[public["inrelease"]["path"]],
            records["out/reports/g008-rehearsal-Release"],
            records["out/reports/g008-rehearsal-Release.gpg"],
            records[public["keyring_package"]["path"]],
            signing["new_fingerprint"],
        )
        require(source_manifest is not None, "runner source manifest is required")
        validate_runner_source_binding(root, runner_path, public["runner"], source_manifest)


def validate(value, root: pathlib.Path | None = None):
    require(isinstance(value, dict) and set(value) == {"schema_version", "document_kind", "overall_result", "workspace_limitation", "source", "signing", "artifact", "public_artifacts", "lifecycle", "steps", "tests", "supporting_logs"}, "root contract")
    require(value["schema_version"] == 1 and value["document_kind"] == "g008-clean-checkout-rehearsal" and value["overall_result"] == "PASS" and value["tests"] == {"DOC-001": "PASS"}, "identity/result")
    limitation = value["workspace_limitation"]
    require(limitation == {"main_workspace_head_does_not_track_source": True, "resolution": "explicit allowlisted source manifest seeded into an isolated commit"}, "workspace limitation disclosure")
    source = value["source"]
    require(isinstance(source, dict) and set(source) == {"manifest_path", "source_tree_sha256", "file_count", "seed_commit", "seed_tree", "deterministic_commit", "clone_method", "clone_initially_clean", "clone_head", "clone_tree", "clone_source_tree_sha256"}, "source contract")
    require(source["manifest_path"] == "out/reports/g008-rehearsal-source-tree.json", "source manifest path")
    require(source["clone_method"] == "git clone --no-local" and source["clone_initially_clean"] is True and source["deterministic_commit"] is True, "seed/clone policy")
    require(source["source_tree_sha256"] == source["clone_source_tree_sha256"] and isinstance(source["file_count"], int) and source["file_count"] > 0, "clone source binding")
    require(re.fullmatch(r"[0-9a-f]{64}", source["source_tree_sha256"]) is not None, "source digest grammar")
    require(source["seed_commit"] == source["clone_head"] and source["seed_tree"] == source["clone_tree"], "clone commit/tree binding")
    require(all(re.fullmatch(r"[0-9a-f]{40}", source[key]) for key in ("seed_commit", "clone_head", "seed_tree", "clone_tree")), "commit/tree grammar")
    signing = value["signing"]
    require(isinstance(signing, dict) and set(signing) == {"current_private_key_copied", "new_key_differs_from_current", "new_fingerprint", "new_keyring_sha256", "adoption_order", "source_diff_paths", "source_diff_numstat"}, "signing contract")
    require(signing["current_private_key_copied"] is False and signing["new_key_differs_from_current"] is True, "fresh key boundary")
    require(signing["adoption_order"] == ["fingerprint", "refresh-repository", "keyring-sha256"], "adoption order")
    require(signing["source_diff_paths"] == ["config/versions.lock"] and signing["source_diff_numstat"] == "2\t2\tconfig/versions.lock", "exact reviewed source diff")
    require(re.fullmatch(r"[0-9A-F]{40}", signing["new_fingerprint"]) is not None and re.fullmatch(r"[0-9a-f]{64}", signing["new_keyring_sha256"]) is not None, "adopted value grammar")
    artifact = value["artifact"]
    require(isinstance(artifact, dict) and set(artifact) == {"artifact_manifest_sha256", "base_sha256_before_runtime", "base_sha256_after_runtime", "base_mode_before_runtime", "base_mode_after_runtime"}, "artifact contract")
    require(artifact["base_sha256_before_runtime"] == artifact["base_sha256_after_runtime"] and artifact["base_mode_before_runtime"] == artifact["base_mode_after_runtime"] == "0444", "base runtime immutability")
    require(all(re.fullmatch(r"[0-9a-f]{64}", artifact[key]) is not None for key in ("artifact_manifest_sha256", "base_sha256_before_runtime", "base_sha256_after_runtime")), "artifact digest grammar")
    public = value["public_artifacts"]
    require(isinstance(public, dict) and set(public) == {"inrelease", "keyring_package", "runner"}, "public artifacts contract")
    public_contracts = {
        "inrelease": ({"source_path", "path", "sha256", "bytes"}, "out/repository/dists/osq/InRelease", "out/reports/g008-rehearsal-InRelease"),
        "keyring_package": ({"source_path", "path", "sha256", "bytes"}, None, "out/reports/g008-rehearsal-keyring.deb"),
        "runner": (
            {"source_path", "path", "sha256", "bytes", "mode", "build_id", "source_sha256", "source_file_count", "build_recipe"},
            str(fixed_runner_path()),
            "out/reports/g008-rehearsal-osq-vm",
        ),
    }
    for name, (keys, source_path, copied_path) in public_contracts.items():
        record = public.get(name)
        require(isinstance(record, dict) and set(record) == keys, f"{name} public artifact contract")
        require(record["path"] == copied_path and (source_path is None or record["source_path"] == source_path), f"{name} public artifact identity")
        require(re.fullmatch(r"[0-9a-f]{64}", record["sha256"]) is not None and isinstance(record["bytes"], int) and not isinstance(record["bytes"], bool) and record["bytes"] > 0, f"{name} public artifact digest/size")
    require(re.fullmatch(r"out/repository/.+\.deb", public["keyring_package"]["source_path"]) is not None, "keyring package source path")
    require(public["keyring_package"]["sha256"] == signing["new_keyring_sha256"], "keyring package/adopted digest binding")
    require(public["runner"]["mode"] == "0755" and public["runner"]["build_id"] == "osq-vm-swift-2", "runner public artifact identity")
    require(re.fullmatch(r"[0-9a-f]{64}", public["runner"]["source_sha256"]) is not None and isinstance(public["runner"]["source_file_count"], int) and not isinstance(public["runner"]["source_file_count"], bool) and public["runner"]["source_file_count"] > 0, "runner source subset identity")
    require(public["runner"]["build_recipe"] == RUNNER_BUILD_RECIPE, "runner deterministic build recipe identity")
    require(value["lifecycle"] == {"strict_ssh_login_observed": True, "apt_v1_v2_lifecycle": "PASS", "terminal_stop_reason": "guestDidStop", "forced_stop_issued": False}, "run/login/APT/shutdown lifecycle")
    expected_steps = ["bootstrap", "ui-install", "key-generate", "adopt-fingerprint", "refresh-repository", "adopt-keyring", "contracts", "repository", "build", "run-login-apt-shutdown"]
    steps = value["steps"]
    require(isinstance(steps, list) and all(isinstance(row, dict) and set(row) == {"id", "command", "started_monotonic_ns", "ended_monotonic_ns", "exit_status", "result"} for row in steps), "step contract")
    require([row.get("id") for row in steps] == expected_steps, "step order")
    require(all(row.get("result") == "PASS" and row.get("exit_status") == 0 and isinstance(row.get("started_monotonic_ns"), int) and not isinstance(row.get("started_monotonic_ns"), bool) and isinstance(row.get("ended_monotonic_ns"), int) and not isinstance(row.get("ended_monotonic_ns"), bool) and 0 <= row["started_monotonic_ns"] <= row["ended_monotonic_ns"] for row in steps), "step result/timing")
    expected_commands = {
        "bootstrap": "make bootstrap",
        "ui-install": "make ui-install",
        "key-generate": "make repo-key-init",
        "adopt-fingerprint": f"bash scripts/repo/adopt-lock.sh fingerprint --confirm '{signing['new_fingerprint']}'",
        "refresh-repository": "OSQ_REPO_LOCK_REFRESH=1 make repo-build",
        "adopt-keyring": f"bash scripts/repo/adopt-lock.sh keyring-sha256 --confirm '{signing['new_keyring_sha256']}'",
        "contracts": "make contracts",
        "repository": "make repo-build",
        "build": "make build",
        "run-login-apt-shutdown": (
            f"OSQ_PREBUILT_RUNNER='{fixed_runner_path()}' "
            f"OSQ_PREBUILT_RUNNER_SHA256='{public['runner']['sha256']}' make test-compat"
        ),
    }
    require(all(row["command"] == expected_commands[row["id"]] for row in steps), "step command contract")
    logs = value["supporting_logs"]
    require(isinstance(logs, list) and all(isinstance(row, dict) and set(row) == {"path", "sha256", "bytes"} for row in logs), "supporting evidence contract")
    require(len(logs) == len(SUPPORTING_PATHS) and {row.get("path") for row in logs} == SUPPORTING_PATHS, "supporting evidence set")
    require(all(re.fullmatch(r"[0-9a-f]{64}", row["sha256"]) is not None and isinstance(row["bytes"], int) and not isinstance(row["bytes"], bool) and row["bytes"] >= 0 for row in logs), "supporting evidence hash/size")
    if root is None:
        return
    records = {}
    for row in logs:
        path = safe_file(root, row["path"])
        require(path.stat().st_size == row["bytes"] and sha(path) == row["sha256"], f"evidence hash: {row['path']}")
        records[row["path"]] = path
    source_manifest = load(records[source["manifest_path"]])
    require(source_manifest.get("source_tree_sha256") == source["source_tree_sha256"] and source_manifest.get("file_count") == source["file_count"], "source manifest binding")
    module_path = root / "scripts/test/source-tree.py"
    spec = importlib.util.spec_from_file_location("osq_rehearsal_source", module_path)
    require(spec is not None and spec.loader is not None, "source validator import")
    module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
    try:
        module.verify(root, source_manifest)
    except module.SourceTreeError as error:
        raise RehearsalError(f"current source mismatch: {error}") from error
    current_fingerprint_path = root / "out/secrets/osq-repo-key-fingerprint.txt"
    require(current_fingerprint_path.is_file() and not current_fingerprint_path.is_symlink(), "current reviewed fingerprint file")
    current_fingerprint = current_fingerprint_path.read_text(encoding="utf-8").strip()
    require(re.fullmatch(r"[0-9A-F]{40}", current_fingerprint) is not None, "current reviewed fingerprint grammar")
    require(current_fingerprint != signing["new_fingerprint"], "rehearsal reused current development key")
    fingerprint_receipt = load(records["out/reports/g008-rehearsal-fingerprint-adoption.json"])
    keyring_receipt = load(records["out/reports/g008-rehearsal-keyring-adoption.json"])
    require(fingerprint_receipt.get("action") == "fingerprint" and fingerprint_receipt.get("reviewed_value") == signing["new_fingerprint"], "fingerprint receipt binding")
    require(keyring_receipt.get("action") == "keyring-sha256" and keyring_receipt.get("reviewed_value") == signing["new_keyring_sha256"], "keyring receipt binding")
    transcript = records["out/logs/g008-rehearsal-transcript.log"].read_text(encoding="utf-8")
    for token in ("fixed_dates=true", f"seed_head={source['seed_commit']}", f"seed_tree={source['seed_tree']}", "GIT clone --no-local", "clone_status=clean", "post_adoption_diff_names=config/versions.lock"):
        require(token in transcript, f"transcript token: {token}")
    require(all(f"STEP {row['id']} COMMAND {row['command']}" in transcript for row in steps), "step command/transcript binding")
    compat = load(records["out/reports/g008-rehearsal-compatibility.json"])
    validate_public_artifact_files(public, signing, records, compat, root, source_manifest)
    tests = {row["id"]: row for row in compat.get("tests", [])}
    cp001 = tests.get("CP-001", {})
    require(compat.get("overall_result") == "PASS" and cp001.get("result") == "PASS" and cp001.get("observations", {}).get("version_v1") == "1.0.0-1" and cp001.get("observations", {}).get("version_v2") == "2.0.0-1", "CP-001 lifecycle binding")
    require(compat.get("base_disk", {}).get("sha256_before") == artifact["base_sha256_before_runtime"] == compat.get("base_disk", {}).get("sha256_after"), "compatibility/base binding")
    artifact_manifest_path = records["out/reports/g008-rehearsal-artifact-manifest.json"]
    artifact_manifest = load(artifact_manifest_path)
    require(sha(artifact_manifest_path) == artifact["artifact_manifest_sha256"], "artifact manifest hash binding")
    require(artifact_manifest.get("product") == "OS-Q" and artifact_manifest.get("version") == "0.1.0-dev" and artifact_manifest.get("architecture") == "arm64", "artifact manifest identity")
    require(artifact_manifest.get("artifacts", {}).get("base_disk", {}).get("sha256") == artifact["base_sha256_before_runtime"], "artifact manifest/base binding")
    run = load(records["out/reports/g008-rehearsal-run.json"])
    require(run.get("terminal_stop_reason") == "guestDidStop" and run.get("forced_stop_issued") is False, "run-report shutdown binding")
    serial = records["out/logs/g008-rehearsal-serial.log"].read_text(encoding="utf-8", errors="replace").splitlines()
    require(sum(line.startswith("OSQ_SSH_KEY ") for line in serial) == 1 and sum(line.startswith("OSQ_READY ") for line in serial) == 1, "strict SSH marker cardinality")
    parsed = {}
    for prefix in ("OSQ_SSH_KEY ", "OSQ_READY "):
        row = next(line for line in serial if line.startswith(prefix))
        try:
            parsed[prefix.strip()] = json.loads(row[len(prefix):], object_pairs_hook=reject_duplicate_pairs)
        except json.JSONDecodeError as error:
            raise RehearsalError(f"serial JSON: {error}") from error
    ssh_key = parsed["OSQ_SSH_KEY"]
    ready = parsed["OSQ_READY"]
    require(set(ssh_key) == {"nonce", "fingerprint"} and re.fullmatch(r"[0-9a-f]{64}", ssh_key.get("nonce", "")) is not None and re.fullmatch(r"SHA256:[A-Za-z0-9+/]{43}", ssh_key.get("fingerprint", "")) is not None, "SSH key marker payload")
    require(set(ready) == {"network", "ssh", "boot_id"} and ready.get("network") is True and ready.get("ssh") is True and isinstance(ready.get("boot_id"), str) and ready["boot_id"], "ready marker payload")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("evidence", nargs="?", type=pathlib.Path)
    parser.add_argument("--repo-root", type=pathlib.Path, default=pathlib.Path(__file__).resolve().parents[2])
    parser.add_argument("--gpgv-status", type=pathlib.Path)
    parser.add_argument("--expected-fingerprint")
    parser.add_argument("--stage-runner-source", type=pathlib.Path)
    parser.add_argument("--build-fixed-runner", action="store_true")
    parser.add_argument("--acquire-runner-lock", action="store_true")
    parser.add_argument("--release-runner-lock", action="store_true")
    parser.add_argument("--recover-runner-lock", action="store_true")
    parser.add_argument("--owner-pid", type=int)
    parser.add_argument("--confirm")
    parser.add_argument("--lock-receipt", type=pathlib.Path)
    parser.add_argument("--source-manifest", type=pathlib.Path)
    parser.add_argument("--destination", type=pathlib.Path)
    parser.add_argument("--receipt", type=pathlib.Path)
    args = parser.parse_args()
    try:
        if args.acquire_runner_lock:
            require(
                args.evidence is None and not args.release_runner_lock and not args.recover_runner_lock
                and not args.build_fixed_runner
                and args.stage_runner_source is None and args.source_manifest is None
                and args.gpgv_status is None and args.expected_fingerprint is None
                and args.destination is None and args.lock_receipt is None and args.receipt is not None,
                "runner lock acquisition arguments",
            )
            require(args.owner_pid is not None and args.confirm is None, "shell runner lock owner pid argument")
            owner = acquire_runner_lock(args.owner_pid)
            try:
                write_receipt(args.receipt, owner)
            except Exception:
                release_runner_lock(owner)
                raise
            print("OSQ: G008 fixed runner lock acquired")
            return 0
        if args.release_runner_lock:
            require(
                args.evidence is None and not args.build_fixed_runner and not args.recover_runner_lock
                and args.stage_runner_source is None
                and args.source_manifest is None and args.gpgv_status is None
                and args.expected_fingerprint is None and args.destination is None
                and args.receipt is None and args.lock_receipt is not None
                and args.owner_pid is None and args.confirm is None,
                "runner lock release arguments",
            )
            release_runner_lock(load(args.lock_receipt))
            print("OSQ: G008 fixed runner lock released")
            return 0
        if args.recover_runner_lock:
            require(
                args.evidence is None and not args.build_fixed_runner
                and args.stage_runner_source is None and args.source_manifest is None
                and args.gpgv_status is None and args.expected_fingerprint is None
                and args.destination is None and args.receipt is None
                and args.lock_receipt is None and args.owner_pid is None and args.confirm is not None,
                "runner lock recovery arguments",
            )
            recover_runner_lock(args.confirm)
            print("OSQ: G008 exact stale runner state recovered")
            return 0
        if args.build_fixed_runner:
            require(
                args.evidence is None and not args.acquire_runner_lock and not args.release_runner_lock
                and not args.recover_runner_lock and args.owner_pid is None and args.confirm is None
                and args.stage_runner_source is None and args.source_manifest is None
                and args.gpgv_status is None and args.expected_fingerprint is None
                and args.destination is not None and args.receipt is not None and args.lock_receipt is not None,
                "fixed runner build arguments",
            )
            result = build_fixed_runner(args.destination, load(args.lock_receipt))
            write_receipt(args.receipt, result)
            print("OSQ: G008 deterministic fixed runner built")
            return 0
        staging = (args.stage_runner_source, args.source_manifest, args.destination, args.receipt)
        if any(item is not None for item in staging):
            require(
                args.evidence is None and args.gpgv_status is None and args.expected_fingerprint is None
                and not args.acquire_runner_lock and not args.release_runner_lock
                and not args.recover_runner_lock and args.owner_pid is None and args.confirm is None
                and args.lock_receipt is not None and all(item is not None for item in staging),
                "runner source staging arguments",
            )
            owner = load(args.lock_receipt)
            binding = stage_runner_source(args.stage_runner_source.resolve(), load(args.source_manifest), args.destination, owner)
            try:
                write_receipt(args.receipt, binding)
            except Exception:
                cleanup_fixed_runner_source(args.destination, owner)
                raise
            print("OSQ: G008 fixed runner source staged")
            return 0
        if args.gpgv_status is not None or args.expected_fingerprint is not None:
            require(
                args.evidence is None and args.gpgv_status is not None and args.expected_fingerprint is not None
                and args.stage_runner_source is None and args.source_manifest is None
                and args.destination is None and args.receipt is None and args.lock_receipt is None
                and not args.acquire_runner_lock and not args.release_runner_lock
                and not args.recover_runner_lock and args.owner_pid is None and args.confirm is None,
                "gpgv status mode arguments",
            )
            parse_gpgv_status(args.gpgv_status.read_text(encoding="utf-8"), args.expected_fingerprint)
            print("OSQ: G008 gpgv status binding PASS")
            return 0
        require(
            args.evidence is not None and args.stage_runner_source is None and args.source_manifest is None
            and args.destination is None and args.receipt is None and args.lock_receipt is None
            and not args.acquire_runner_lock and not args.release_runner_lock
            and not args.recover_runner_lock and not args.build_fixed_runner
            and args.owner_pid is None and args.confirm is None,
            "rehearsal evidence path is required",
        )
        validate(load(args.evidence), args.repo_root.resolve())
        print("OSQ: G008 rehearsal semantic validation PASS")
        return 0
    except (OSError, UnicodeError, json.JSONDecodeError, RehearsalError, KeyError, TypeError) as error:
        print(f"OSQ_E_REHEARSAL_EVIDENCE: {error}", file=sys.stderr)
        return 65


if __name__ == "__main__":
    raise SystemExit(main())
