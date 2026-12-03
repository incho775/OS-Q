#!/usr/bin/env python3
from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile


ROOT = pathlib.Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("rehearsal", ROOT / "tests/g008/validate_rehearsal.py")
assert spec is not None and spec.loader is not None
module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)


def must_fail(label, operation):
    try: operation()
    except module.RehearsalError: return
    raise AssertionError(f"hostile rehearsal fixture passed: {label}")


def acquire_or_exit():
    try:
        return module.acquire_runner_lock()
    except module.RehearsalError as error:
        print(f"OSQ_E_REHEARSAL_EVIDENCE: {error}", file=sys.stderr)
        raise SystemExit(65) from error


def test_public_signing_cleanup_contract():
    with tempfile.TemporaryDirectory(prefix="osq-public-signing-cleanup-") as directory:
        fixture = pathlib.Path(directory)
        helper = fixture / "scripts/repo/verify-public-signing.sh"
        builder = fixture / "scripts/builder/exec.sh"
        validator = fixture / "tests/g008/validate_rehearsal.py"
        helper.parent.mkdir(parents=True)
        builder.parent.mkdir(parents=True)
        validator.parent.mkdir(parents=True)
        shutil.copyfile(ROOT / "scripts/repo/verify-public-signing.sh", helper)
        shutil.copyfile(ROOT / "tests/g008/validate_rehearsal.py", validator)
        builder.write_text(
            """#!/usr/bin/env python3
import os
import pathlib
import signal
import shutil
import sys

root = pathlib.Path(__file__).resolve().parents[2]
state = root / "fake-state"
remote = state / "remote"
state.mkdir(exist_ok=True)
arguments = sys.argv[1:]
if arguments[:2] == ["rm", "-rf"]:
    count_path = state / "rm-count"
    count = int(count_path.read_text()) + 1 if count_path.exists() else 1
    count_path.write_text(str(count))
    if count > 1 and os.environ.get("OSQ_FAKE_CLEANUP_FAILURE") == "1":
        print("FAKE_CLEANUP_FAILURE", file=sys.stderr)
        raise SystemExit(42)
    shutil.rmtree(remote, ignore_errors=True)
elif arguments[:3] == ["mkdir", "-m", "700"]:
    remote.mkdir(mode=0o700)
    if os.environ.get("OSQ_FAKE_SIGNAL_DURING_MKDIR") == "1":
        os.kill(os.getppid(), signal.SIGTERM)
elif arguments and arguments[0] == "tee":
    (remote / pathlib.Path(arguments[1]).name).write_bytes(sys.stdin.buffer.read())
elif arguments[:3] == ["bash", "-s", "--"]:
    sys.stdin.read()
    if os.environ.get("OSQ_FAKE_BODY_FAILURE") == "1":
        print("FAKE_PRIMARY_FAILURE", file=sys.stderr)
        raise SystemExit(23)
    fingerprint = "D" * 40
    status = f"[GNUPG:] VALIDSIG {fingerprint} 2000-01-01 0 0 4 0 1 10 01 {fingerprint}\\n"
    (remote / "inrelease.status").write_text(status)
    (remote / "release.status").write_text(status)
elif arguments and arguments[0] == "cat":
    sys.stdout.buffer.write((remote / pathlib.Path(arguments[1]).name).read_bytes())
else:
    raise SystemExit(f"unexpected fake builder command: {arguments}")
""",
            encoding="utf-8",
        )
        builder.chmod(0o755)
        repository = fixture / "repository/dists/osq"
        repository.mkdir(parents=True)
        keyring = fixture / "keyring.deb"
        for name in ("InRelease", "Release", "Release.gpg"):
            (repository / name).write_text("fixture\n", encoding="utf-8")
        keyring.write_text("fixture\n", encoding="utf-8")
        command = [
            "/bin/bash", str(helper), "--repository", str(repository.parents[1]),
            "--keyring-package", str(keyring), "--fingerprint", "D" * 40,
        ]

        cleanup_only = subprocess.run(
            command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            env={**os.environ, "OSQ_FAKE_CLEANUP_FAILURE": "1"},
        )
        assert cleanup_only.returncode == 65
        assert "OSQ_E_PUBLIC_SIGNING_CLEANUP: remote workspace cleanup failed" in cleanup_only.stderr
        assert (fixture / "fake-state/remote").is_dir()

        shutil.rmtree(fixture / "fake-state")
        primary_and_cleanup = subprocess.run(
            command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            env={**os.environ, "OSQ_FAKE_BODY_FAILURE": "1", "OSQ_FAKE_CLEANUP_FAILURE": "1"},
        )
        assert primary_and_cleanup.returncode == 23
        assert "FAKE_PRIMARY_FAILURE" in primary_and_cleanup.stderr
        assert "OSQ_E_PUBLIC_SIGNING_CLEANUP: remote workspace cleanup failed" in primary_and_cleanup.stderr
        assert (fixture / "fake-state/remote").is_dir()

        shutil.rmtree(fixture / "fake-state")
        mkdir_signal = subprocess.run(
            command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            env={**os.environ, "OSQ_FAKE_SIGNAL_DURING_MKDIR": "1"},
        )
        assert mkdir_signal.returncode == 143
        assert not (fixture / "fake-state/remote").exists()

        shutil.rmtree(fixture / "fake-state")
        success = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        assert success.returncode == 0, success.stderr
        assert not (fixture / "fake-state/remote").exists()


steps = ["bootstrap", "ui-install", "key-generate", "adopt-fingerprint", "refresh-repository", "adopt-keyring", "contracts", "repository", "build", "run-login-apt-shutdown"]
commands = {
    "bootstrap": "make bootstrap",
    "ui-install": "make ui-install",
    "key-generate": "make repo-key-init",
    "adopt-fingerprint": "bash scripts/repo/adopt-lock.sh fingerprint --confirm 'DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD'",
    "refresh-repository": "OSQ_REPO_LOCK_REFRESH=1 make repo-build",
    "adopt-keyring": "bash scripts/repo/adopt-lock.sh keyring-sha256 --confirm 'eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee'",
    "contracts": "make contracts",
    "repository": "make repo-build",
    "build": "make build",
    "run-login-apt-shutdown": "OSQ_PREBUILT_RUNNER='" + str(module.fixed_runner_path()) + "' OSQ_PREBUILT_RUNNER_SHA256='" + "4"*64 + "' make test-compat",
}
value = {
    "schema_version": 1, "document_kind": "g008-clean-checkout-rehearsal", "overall_result": "PASS",
    "workspace_limitation": {"main_workspace_head_does_not_track_source": True, "resolution": "explicit allowlisted source manifest seeded into an isolated commit"},
    "source": {"manifest_path": "out/reports/g008-rehearsal-source-tree.json", "source_tree_sha256": "a"*64, "file_count": 1, "seed_commit": "b"*40, "seed_tree": "c"*40, "deterministic_commit": True, "clone_method": "git clone --no-local", "clone_initially_clean": True, "clone_head": "b"*40, "clone_tree": "c"*40, "clone_source_tree_sha256": "a"*64},
    "signing": {"current_private_key_copied": False, "new_key_differs_from_current": True, "new_fingerprint": "D"*40, "new_keyring_sha256": "e"*64, "adoption_order": ["fingerprint", "refresh-repository", "keyring-sha256"], "source_diff_paths": ["config/versions.lock"], "source_diff_numstat": "2\t2\tconfig/versions.lock"},
    "artifact": {"artifact_manifest_sha256": "f"*64, "base_sha256_before_runtime": "1"*64, "base_sha256_after_runtime": "1"*64, "base_mode_before_runtime": "0444", "base_mode_after_runtime": "0444"},
    "public_artifacts": {
        "inrelease": {"source_path": "out/repository/dists/osq/InRelease", "path": "out/reports/g008-rehearsal-InRelease", "sha256": "3"*64, "bytes": 1},
        "keyring_package": {"source_path": "out/repository/pool/main/o/osq-keyring.deb", "path": "out/reports/g008-rehearsal-keyring.deb", "sha256": "e"*64, "bytes": 1},
        "runner": {"source_path": str(module.fixed_runner_path()), "path": "out/reports/g008-rehearsal-osq-vm", "sha256": "4"*64, "bytes": 1, "mode": "0755", "build_id": "osq-vm-swift-2", "source_sha256": "6"*64, "source_file_count": 1, "build_recipe": dict(module.RUNNER_BUILD_RECIPE)},
    },
    "lifecycle": {"strict_ssh_login_observed": True, "apt_v1_v2_lifecycle": "PASS", "terminal_stop_reason": "guestDidStop", "forced_stop_issued": False},
    "steps": [{"id": item, "command": commands[item], "started_monotonic_ns": index, "ended_monotonic_ns": index+1, "exit_status": 0, "result": "PASS"} for index,item in enumerate(steps)],
    "tests": {"DOC-001": "PASS"},
    "supporting_logs": [{"path": path, "sha256": "2"*64, "bytes": 1} for path in sorted(module.SUPPORTING_PATHS)],
}
module.validate(value)
validsig = "[GNUPG:] VALIDSIG " + "D" * 40 + " 2000-01-01 0 0 4 0 1 10 01 " + "D" * 40 + "\n"
module.parse_gpgv_status(validsig, "D" * 40)
must_fail("unsigned gpgv status", lambda: module.parse_gpgv_status("", "D" * 40))
must_fail("wrong VALIDSIG fingerprint", lambda: module.parse_gpgv_status(validsig, "E" * 40))
must_fail("multiple VALIDSIG records", lambda: module.parse_gpgv_status(validsig + validsig, "D" * 40))
must_fail("bad signature status", lambda: module.parse_gpgv_status("[GNUPG:] BADSIG key signer\n" + validsig, "D" * 40))
test_public_signing_cleanup_contract()
with tempfile.TemporaryDirectory(prefix="osq-rehearsal-root-aware-") as directory:
    root = pathlib.Path(directory)
    evidence_file = root / "out/logs/evidence.log"
    evidence_file.parent.mkdir(parents=True)
    evidence_file.write_text("bound\n", encoding="utf-8")
    assert module.safe_file(root, "out/logs/evidence.log") == evidence_file
    symlink = root / "out/logs/symlink.log"
    symlink.symlink_to(evidence_file)
    must_fail("root-aware symlink binding", lambda: module.safe_file(root, "out/logs/symlink.log"))

source_spec = importlib.util.spec_from_file_location("source_tree", ROOT / "scripts/test/source-tree.py")
assert source_spec is not None and source_spec.loader is not None
source_module = importlib.util.module_from_spec(source_spec); source_spec.loader.exec_module(source_module)
source_manifest = source_module.build_manifest(ROOT)
with tempfile.TemporaryDirectory(prefix="osq-rehearsal-fixed-runner-") as directory:
    temporary = pathlib.Path(directory)
    copied = pathlib.Path(directory) / "copied-osq-vm"
    validator = str(ROOT / "tests/g008/validate_rehearsal.py")
    wrong_recovery = subprocess.run(
        [sys.executable, validator, "--recover-runner-lock", "--confirm", "WRONG"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    assert wrong_recovery.returncode == 65
    holder_receipt = temporary / "shell-holder-lock.json"
    holder = subprocess.Popen(
        [
            "/bin/bash", "-c",
            "set -e; python3 \"$1\" --acquire-runner-lock --owner-pid \"$$\" --receipt \"$2\" >/dev/null; "
            "printf 'READY\\n'; IFS= read -r _; python3 \"$1\" --release-runner-lock --lock-receipt \"$2\" >/dev/null",
            "runner-lock-holder", validator, str(holder_receipt),
        ],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    assert holder.stdout is not None and holder.stdout.readline().strip() == "READY"
    live_recovery = subprocess.run(
        [sys.executable, validator, "--recover-runner-lock", "--confirm", module.RUNNER_RECOVERY_CONFIRMATION],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    assert live_recovery.returncode == 65
    assert holder.stdin is not None
    holder.stdin.write("release\n"); holder.stdin.flush()
    _, holder_error = holder.communicate(timeout=10)
    assert holder.returncode == 0, holder_error
    owner = acquire_or_exit()
    binding_for_recovery = module.stage_runner_source(ROOT, source_manifest, module.FIXED_RUNNER_SOURCE_ROOT, owner)
    assert binding_for_recovery["source_file_count"] > 0
    stale_owner = {"pid": 2147483647, "nonce": owner["nonce"]}
    for marker in (module.FIXED_RUNNER_LOCK_OWNER, module.FIXED_RUNNER_SOURCE_OWNER):
        marker.write_text(json.dumps(stale_owner, sort_keys=True) + "\n", encoding="utf-8")
        marker.chmod(0o600)
    must_fail("fail-closed stale runner lock", module.acquire_runner_lock)
    stale_recovery = subprocess.run(
        [sys.executable, validator, "--recover-runner-lock", "--confirm", module.RUNNER_RECOVERY_CONFIRMATION],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    assert stale_recovery.returncode == 0
    assert not os.path.lexists(str(module.FIXED_RUNNER_SOURCE_ROOT)) and not os.path.lexists(str(module.FIXED_RUNNER_LOCK_ROOT))
    owner = acquire_or_exit()
    module.FIXED_RUNNER_LOCK_OWNER.write_text("{malformed\n", encoding="utf-8")
    module.FIXED_RUNNER_LOCK_OWNER.chmod(0o600)
    must_fail("fail-closed malformed runner lock", module.acquire_runner_lock)
    malformed_recovery = subprocess.run(
        [sys.executable, validator, "--recover-runner-lock", "--confirm", module.RUNNER_RECOVERY_CONFIRMATION],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    assert malformed_recovery.returncode == 0 and not os.path.lexists(str(module.FIXED_RUNNER_LOCK_ROOT))
    owner = acquire_or_exit()
    non_utf8_receipt = temporary / "non-utf8-owner-receipt.json"
    module.write_receipt(non_utf8_receipt, owner)
    module.FIXED_RUNNER_LOCK_OWNER.write_bytes(b"\xff\xfe\x00")
    module.FIXED_RUNNER_LOCK_OWNER.chmod(0o600)
    non_utf8_release = subprocess.run(
        [sys.executable, validator, "--release-runner-lock", "--lock-receipt", str(non_utf8_receipt)],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    assert non_utf8_release.returncode == 65 and os.path.lexists(str(module.FIXED_RUNNER_LOCK_ROOT))
    non_utf8_recovery = subprocess.run(
        [sys.executable, validator, "--recover-runner-lock", "--confirm", module.RUNNER_RECOVERY_CONFIRMATION],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    assert non_utf8_recovery.returncode == 0 and not os.path.lexists(str(module.FIXED_RUNNER_LOCK_ROOT))
    symlink_target = temporary / "symlink-lock-target"
    symlink_target.mkdir(mode=0o700)
    preserved = symlink_target / "preserved"
    preserved.write_text("target remains\n", encoding="utf-8")
    module.FIXED_RUNNER_LOCK_ROOT.symlink_to(symlink_target, target_is_directory=True)
    must_fail("fail-closed symlink runner lock", module.acquire_runner_lock)
    symlink_recovery = subprocess.run(
        [sys.executable, validator, "--recover-runner-lock", "--confirm", module.RUNNER_RECOVERY_CONFIRMATION],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    assert symlink_recovery.returncode == 0 and preserved.read_text(encoding="utf-8") == "target remains\n"
    builds = []
    binding = None
    for index in range(3):
        owner = acquire_or_exit()
        try:
            binding = module.stage_runner_source(ROOT, source_manifest, module.FIXED_RUNNER_SOURCE_ROOT, owner)
            must_fail(
                "fixed runner source collision",
                lambda: module.stage_runner_source(ROOT, source_manifest, module.FIXED_RUNNER_SOURCE_ROOT, owner),
            )
            result = module.build_fixed_runner(module.FIXED_RUNNER_SOURCE_ROOT, owner)
            assert result["build_recipe"] == module.RUNNER_BUILD_RECIPE
            builds.append((result["runner_sha256"], result["runner_bytes"]))
            if index == 0:
                package_before = hashlib.sha256((module.FIXED_RUNNER_SOURCE_ROOT / "vm-runner/Package.swift").read_bytes()).hexdigest()
                runner_before = hashlib.sha256(module.fixed_runner_path().read_bytes()).hexdigest()
                second_receipt = temporary / "second-lock.json"
                second = subprocess.run(
                    [sys.executable, validator, "--acquire-runner-lock", "--owner-pid", str(os.getpid()), "--receipt", str(second_receipt)],
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                )
                assert second.returncode == 65 and not second_receipt.exists()
                forged_receipt = temporary / "forged-lock.json"
                forged = {"pid": owner["pid"], "nonce": "0" * 64}
                forged_receipt.write_text(json.dumps(forged, sort_keys=True) + "\n", encoding="utf-8")
                forged_release = subprocess.run(
                    [sys.executable, validator, "--release-runner-lock", "--lock-receipt", str(forged_receipt)],
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                )
                assert forged_release.returncode == 65
                assert hashlib.sha256((module.FIXED_RUNNER_SOURCE_ROOT / "vm-runner/Package.swift").read_bytes()).hexdigest() == package_before
                assert hashlib.sha256(module.fixed_runner_path().read_bytes()).hexdigest() == runner_before
            if index == 2:
                shutil.copy2(module.fixed_runner_path(), copied)
                copied.chmod(0o755)
        finally:
            module.release_runner_lock(owner)
        assert not os.path.lexists(str(module.FIXED_RUNNER_SOURCE_ROOT))
        assert not os.path.lexists(str(module.FIXED_RUNNER_LOCK_ROOT))
    assert len(set(builds)) == 1
    assert binding is not None
    runner_record = {
        "build_id": "osq-vm-swift-2", "source_sha256": binding["source_sha256"],
        "source_file_count": binding["source_file_count"], "build_recipe": dict(module.RUNNER_BUILD_RECIPE),
    }
    module.validate_runner_source_binding(ROOT, copied, runner_record, source_manifest)
    mismatch = pathlib.Path(directory) / "mismatch-osq-vm"
    shutil.copy2(copied, mismatch)
    mismatch.chmod(0o755)
    subprocess.run(["/usr/bin/codesign", "--remove-signature", str(mismatch)], check=True, stdout=subprocess.DEVNULL)
    subprocess.run(["/usr/bin/codesign", "--force", "--sign", "-", str(mismatch)], check=True, stdout=subprocess.DEVNULL)
    module.validate_runner_artifact(mismatch, "osq-vm-swift-2")
    must_fail(
        "validly signed alternate runner",
        lambda: module.require_runner_match(mismatch, copied),
    )
with tempfile.TemporaryDirectory(prefix="osq-rehearsal-public-artifacts-") as directory:
    root = pathlib.Path(directory)
    files = {
        "inrelease": ("out/reports/g008-rehearsal-InRelease", b"signed InRelease\n", 0o644),
        "keyring_package": ("out/reports/g008-rehearsal-keyring.deb", b"public keyring package\n", 0o644),
        "runner": ("out/reports/g008-rehearsal-osq-vm", b"binary osq-vm-swift-2 payload\n", 0o755),
    }
    records = {}
    public = copy.deepcopy(value["public_artifacts"])
    for name, (relative, content, mode) in files.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
        path.chmod(mode)
        records[relative] = path
        public[name]["sha256"] = hashlib.sha256(content).hexdigest()
        public[name]["bytes"] = len(content)
    signing = copy.deepcopy(value["signing"])
    signing["new_keyring_sha256"] = public["keyring_package"]["sha256"]
    compatibility = {
        "environment": {"repository_inrelease_path": public["inrelease"]["source_path"], "repository_inrelease_sha256": public["inrelease"]["sha256"]},
        "tests": [{"id": f"CP-{index:03d}"} for index in range(1, 10)] + [{"id": "NG-008"}],
    }
    module.validate_public_artifact_files(public, signing, records, compatibility)
    must_fail(
        "unsigned InRelease shape",
        lambda: module.validate_public_signing_shapes(records[public["inrelease"]["path"]], records[public["keyring_package"]["path"]]),
    )
    records[public["inrelease"]["path"]].write_bytes(
        b"-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\nfixture\n"
        b"-----BEGIN PGP SIGNATURE-----\nfixture\n-----END PGP SIGNATURE-----\n"
    )
    must_fail(
        "non-Debian keyring package",
        lambda: module.validate_public_signing_shapes(records[public["inrelease"]["path"]], records[public["keyring_package"]["path"]]),
    )
    records[public["keyring_package"]["path"]].write_bytes(b"!<arch>\nfixture")
    module.validate_public_signing_shapes(records[public["inrelease"]["path"]], records[public["keyring_package"]["path"]])
    must_fail("marker-only fake runner", lambda: module.validate_runner_artifact(records[public["runner"]["path"]], "osq-vm-swift-2"))
    trusted = root / "trusted-runner"
    trusted.write_bytes(b"trusted")
    trusted.chmod(0o755)
    module.require_runner_match(trusted, trusted)
    must_fail("runner/current-source mismatch", lambda: module.require_runner_match(records[public["runner"]["path"]], trusted))
    missing = dict(records); missing.pop(public["runner"]["path"])
    must_fail("missing copied runner", lambda: module.validate_public_artifact_files(public, signing, missing, compatibility))
    mismatched = copy.deepcopy(public); mismatched["inrelease"]["sha256"] = "0" * 64
    must_fail("forged copied InRelease hash", lambda: module.validate_public_artifact_files(mismatched, signing, records, compatibility))
    duplicate = copy.deepcopy(compatibility); duplicate["tests"][1] = {"id": "CP-001"}
    must_fail("duplicate compatibility test row", lambda: module.validate_public_artifact_files(public, signing, records, duplicate))
hostile=copy.deepcopy(value); hostile["source"]["clone_initially_clean"]=False
must_fail("dirty clone", lambda: module.validate(hostile))
hostile=copy.deepcopy(value); hostile["signing"]["current_private_key_copied"]=True
must_fail("copied key", lambda: module.validate(hostile))
hostile=copy.deepcopy(value); hostile["artifact"]["base_sha256_after_runtime"]="3"*64
must_fail("changed base", lambda: module.validate(hostile))
hostile=copy.deepcopy(value); hostile["steps"][3],hostile["steps"][4]=hostile["steps"][4],hostile["steps"][3]
must_fail("adoption order", lambda: module.validate(hostile))
hostile=copy.deepcopy(value); hostile["supporting_logs"][0]["path"]="out/logs/substituted.log"
must_fail("support substitution", lambda: module.validate(hostile))
hostile=copy.deepcopy(value); hostile["source"]["unexpected"]=True
must_fail("source extension", lambda: module.validate(hostile))
hostile=copy.deepcopy(value); hostile["public_artifacts"]["keyring_package"]["sha256"]="5"*64
must_fail("keyring/adoption mismatch", lambda: module.validate(hostile))
hostile=copy.deepcopy(value); hostile["public_artifacts"]["runner"]["mode"]="0644"
must_fail("runner not executable", lambda: module.validate(hostile))
hostile=copy.deepcopy(value); hostile["public_artifacts"]["runner"]["build_recipe"]["linker_uuid_flag"]="-no_uuid"
must_fail("runner build recipe drift", lambda: module.validate(hostile))
must_fail("duplicate JSON key", lambda: __import__("json").loads('{"x":1,"x":2}', object_pairs_hook=module.reject_duplicate_pairs))
print("OSQ: G008 rehearsal hostile tests PASS")
