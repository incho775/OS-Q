#!/usr/bin/env python3
"""Hostile self-tests for the G007 evidence validator."""

from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
import pathlib
import tempfile


SPEC = importlib.util.spec_from_file_location("compat_evidence", pathlib.Path(__file__).with_name("validate_evidence.py"))
assert SPEC and SPEC.loader
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


def digest(path: pathlib.Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def must_fail(label: str, value: dict, root: pathlib.Path) -> None:
    try:
        MODULE.validate_evidence(value, root)
    except MODULE.EvidenceError:
        return
    raise AssertionError(f"hostile mutation unexpectedly passed: {label}")


def marker_value(value: object) -> str:
    if value is True:
        return "true"
    if value is False:
        return "false"
    return str(value)


with tempfile.TemporaryDirectory(prefix="osq-compat-validator-") as directory:
    root = pathlib.Path(directory)
    artifact = root / "out/artifacts/0.1.0-dev/artifact-manifest.json"
    base = root / "out/artifacts/0.1.0-dev/osq-0.1.0-dev-arm64.raw"
    inrelease = root / "out/repository/dists/osq/InRelease"
    native_log = root / "out/logs/g007-compatibility-native.log"
    rosetta_log = root / "out/logs/g007-compatibility-rosetta.log"
    ng_log = root / "out/logs/g007-compatibility-ng008.log"
    integrity_log = root / "out/logs/g007-build-input-integrity.log"
    install_log = root / "out/logs/g007-rosetta-install-api.log"
    ui_log = root / "out/logs/g007-ui-test.log"
    fsd_log = root / "out/logs/g007-fsd-isolation.log"
    secret_log = root / "out/logs/g007-secret-scan.log"
    cleanup_log = root / "out/logs/g007-cleanup.log"
    for path, content in (
        (base, b"base\n"), (inrelease, b"signed\n"),
        (root / "config/input", b"config\n"), (root / "packages/input", b"packages\n"),
        (root / "scripts/image/input", b"image\n"), (root / "scripts/repo/build-guest.sh", b"builder\n"),
        (root / "scripts/repo/build.sh", b"repo host\n"), (root / "scripts/signer/run.sh", b"signer\n"),
        (root / "scripts/builder/package-lock-guest.sh", b"locked guest closure\n"),
        (root / "builder/lima/osq-signer.yaml", b"signer config\n"),
    ):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
    base.chmod(0o444)
    input_digest = MODULE.current_build_input_digest(root)
    artifact.parent.mkdir(parents=True, exist_ok=True)
    artifact.write_text(json.dumps({
        "build_input_set_sha256": input_digest,
        "artifacts": {"base_disk": {
            "path": "out/artifacts/0.1.0-dev/osq-0.1.0-dev-arm64.raw",
            "bytes": base.stat().st_size,
            "sha256": digest(base),
        }},
    }) + "\n", encoding="utf-8")

    records = []
    for index, test_id in enumerate(MODULE.EXPECTED_IDS, 1):
        records.append({
            "id": test_id,
            "clock_domain": "guest_boot_monotonic" if test_id.startswith("CP-") else "host_monotonic",
            "started_monotonic_ns": index * 100,
            "ended_monotonic_ns": index * 100 + 1,
            "command": MODULE.BUILD_MODULE.COMMANDS[test_id],
            "exit_status": 0,
            "result": "PASS",
            "evidence_paths": ["out/logs/g007-compatibility-native.log"],
            "observations": {},
        })
    records[0]["observations"] = {"version_v1": "1.0.0-1", "version_v2": "2.0.0-1", "repository_paths": "fixed-signed-v1-v2"}
    records[1]["observations"] = {"elf": "/usr/bin/bash", "interpreter": "/lib/ld-linux-aarch64.so.1", "glibc": "glibc 2.41", "guest_product": "OS-Q", "guest_version": "0.1.0-dev", "guest_architecture": "aarch64"}
    records[2]["observations"] = {"process_substitution": "PASS", "pipeline_exit": "7"}
    records[3]["observations"] = {"filesystem": "PASS", "json": "PASS", "subprocess_exit": "7", "tls": "PASS"}
    records[4]["observations"] = {"ca_sha256": "a" * 64, "leaf_sha256": "b" * 64, "bad_ca_exit": "60", "hostname_exit": "60", "https_process_residue": "0"}
    records[5]["observations"] = {"pkg_config_version": "1.0.0", "output": "osq-compat 42", "zlib_version": "1.3.1", "missing_pc_exit": "1", "bad_link_exit": "1"}
    records[6]["observations"] = {"package": "osq-upgrade-fixture", "version": "2.0.0-1", "architecture": "arm64", "sha256": "c" * 64}
    records[7]["observations"] = {"dependency_a": "1.0.0-1", "dependency_b": "1.0.0-1", "source": "file:/run/osq/repo"}
    records[8]["evidence_paths"] = ["out/logs/g007-compatibility-rosetta.log"]
    records[8]["observations"] = {"host_availability": "installed", "guest_activation": "ready", "share_tag": "osq-rosetta", "mount_type": "virtiofs", "binfmt_interpreter": "/run/osq/rosetta/rosetta", "binfmt_magic": "7f454c4602010100000000000000000002003e00", "binfmt_mask": "fffffffffffefe00fffffffffffffffffeffffff", "binfmt_flags": "POCF", "dynamic_interpreter": "/lib64/ld-linux-x86-64.so.2", "fixture_lock_sha256": "d" * 64, "fixture_provenance_sha256": "e" * 64, "static_result": "PASS", "dynamic_result": "PASS"}
    records[-1]["evidence_paths"] = ["out/logs/g007-compatibility-ng008.log", "out/logs/g007-compatibility-native.log", "out/logs/g007-compatibility-rosetta.log"]
    records[-1]["observations"] = {"native_tests_completed": True, "silent_install_attempted": False, "launch_mode": "rosetta", "interval_scope": "rosetta-probe-through-final-cleanup", "guest_https_process_residue": "0", "guest_compat_temp_residue": "0"}

    log_rows = {native_log: [], rosetta_log: [], ng_log: []}
    for record in records:
        path = native_log if record["id"] in MODULE.EXPECTED_IDS[:8] else rosetta_log if record["id"] == "CP-009" else ng_log
        for key, value in record["observations"].items():
            log_rows[path].append(f"OSQ_OBS|{record['id']}|{key}|{marker_value(value)}")
        log_rows[path].append(
            f"OSQ_TEST|{record['id']}|{record['clock_domain']}|{record['started_monotonic_ns']}|"
            f"{record['ended_monotonic_ns']}|{record['exit_status']}|{record['result']}"
        )
    for path, rows in log_rows.items():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("\n".join(rows) + "\n", encoding="utf-8")

    integrity_log.write_text(
        f"current_build_input_set_sha256={input_digest}\nmanifest_build_input_set_sha256={input_digest}\n"
        f"manifest_base_path=out/artifacts/0.1.0-dev/osq-0.1.0-dev-arm64.raw\nmanifest_base_bytes={base.stat().st_size}\n"
        f"manifest_base_sha256={digest(base)}\ncurrent_base_sha256={digest(base)}\nresult=PASS\n",
        encoding="utf-8",
    )
    install_log.write_text("rosetta_install_api_findings=0\nresult=PASS\n", encoding="utf-8")
    ui_log.write_text("frontend output\nui_test_result=PASS\n", encoding="utf-8")
    fsd_log.write_text("non_ui_ui_dependency_count=0\nresult=PASS\n", encoding="utf-8")
    secret_log.write_text("committed_secret_findings=0\nruntime_secret_findings=0\nresult=PASS\n", encoding="utf-8")
    cleanup_log.write_text("init_share_residue=0\ndisposable_disk_residue=0\nrunner_process_residue=0\nguest_https_process_residue=0\nguest_compat_temp_residue=0\nresult=PASS\n", encoding="utf-8")
    support = [
        ("native", native_log), ("rosetta", rosetta_log), ("ng008", ng_log),
        ("build_integrity", integrity_log), ("install_api", install_log), ("ui_test", ui_log),
        ("fsd", fsd_log), ("secret_scan", secret_log), ("cleanup", cleanup_log),
    ]
    valid = {
        "schema_version": 1,
        "overall_result": "PASS",
        "environment": {
            "host_architecture": "arm64", "host_os": "macOS", "host_os_version": "26.5.2", "host_os_build": "test",
            "guest_product": "OS-Q", "guest_version": "0.1.0-dev", "guest_architecture": "aarch64",
            "artifact_manifest_path": "out/artifacts/0.1.0-dev/artifact-manifest.json", "artifact_manifest_sha256": digest(artifact),
            "repository_inrelease_path": "out/repository/dists/osq/InRelease", "repository_inrelease_sha256": digest(inrelease),
        },
        "base_disk": {"path": "out/artifacts/0.1.0-dev/osq-0.1.0-dev-arm64.raw", "mode": "0444", "sha256_before": digest(base), "sha256_after": digest(base)},
        "artifact_integrity": {"current_build_input_set_sha256": input_digest, "manifest_build_input_set_sha256": input_digest, "manifest_base_bytes": base.stat().st_size, "manifest_base_sha256": digest(base), "result": "PASS"},
        "tests": records,
        "supporting_logs": [{"kind": kind, "path": str(path.relative_to(root)), "sha256": digest(path)} for kind, path in support],
        "rosetta": {"requested": True, "installation_policy": "never", "host_availability": "installed", "guest_activation": "ready", "static_result": "PASS", "dynamic_result": "PASS"},
        "cleanup": {"init_share_residue": 0, "disposable_disk_residue": 0, "runner_process_residue": 0, "guest_https_process_residue": 0, "guest_compat_temp_residue": 0},
        "security": {"committed_secret_findings": 0, "runtime_secret_findings": 0, "committed_secret_scan": "PASS", "runtime_secret_scan": "PASS", "rosetta_install_api_findings": 0, "rosetta_installation_attempted": False},
        "fsd": {"non_ui_ui_dependency_count": 0, "ui_test": "PASS"},
    }
    MODULE.validate_evidence(valid, root)

    mutation = copy.deepcopy(valid); mutation["tests"][1], mutation["tests"][2] = mutation["tests"][2], mutation["tests"][1]
    must_fail("out-of-order IDs", mutation, root)
    mutation = copy.deepcopy(valid); mutation["tests"][4]["ended_monotonic_ns"] = 0
    must_fail("reversed monotonic interval", mutation, root)
    mutation = copy.deepcopy(valid); mutation["tests"][3]["result"] = "SKIP"; mutation["tests"][3]["skip_reason_code"] = "HOST_NOT_INSTALLED"; mutation["tests"][3]["exit_status"] = 78
    must_fail("mandatory native skip", mutation, root)
    mutation = copy.deepcopy(valid); mutation["tests"][8]["result"] = "SKIP"; mutation["tests"][8]["skip_reason_code"] = "MADE_UP"; mutation["tests"][8]["exit_status"] = 78
    must_fail("unknown skip reason", mutation, root)
    bad_skip = copy.deepcopy(valid["tests"][8]); bad_skip["result"] = "SKIP"; bad_skip["skip_reason_code"] = "HOST_NOT_INSTALLED"; bad_skip["exit_status"] = 70
    try:
        MODULE.validate_record(bad_skip, "CP-009", root)
    except MODULE.EvidenceError:
        pass
    else:
        raise AssertionError("skip reason/status mismatch unexpectedly passed")
    mutation = copy.deepcopy(valid); mutation["tests"][0]["evidence_paths"] = ["out/logs/missing.log"]
    must_fail("missing evidence path", mutation, root)
    symlink = root / "out/logs/symlink.log"; symlink.symlink_to(native_log)
    mutation = copy.deepcopy(valid); mutation["tests"][0]["evidence_paths"] = ["out/logs/symlink.log"]
    must_fail("symlinked evidence path", mutation, root)
    mutation = copy.deepcopy(valid); mutation["base_disk"]["sha256_after"] = "0" * 64
    must_fail("base hash mismatch", mutation, root)
    mutation = copy.deepcopy(valid); mutation["artifact_integrity"]["current_build_input_set_sha256"] = "0" * 64
    must_fail("stale build input binding", mutation, root)
    mutation = copy.deepcopy(valid); mutation["security"]["rosetta_installation_attempted"] = True
    must_fail("silent installation", mutation, root)
    mutation = copy.deepcopy(valid); mutation["fsd"]["non_ui_ui_dependency_count"] = 1
    must_fail("FSD reverse dependency", mutation, root)
    mutation = copy.deepcopy(valid); mutation["supporting_logs"][0]["sha256"] = "0" * 64
    must_fail("supporting log digest mutation", mutation, root)
    original_native = native_log.read_text(encoding="utf-8")
    native_log.write_text(original_native.replace("|PASS\n", "|FAIL\n", 1), encoding="utf-8")
    mutation = copy.deepcopy(valid); mutation["supporting_logs"][0]["sha256"] = digest(native_log)
    must_fail("structured marker/evidence disagreement", mutation, root)
    native_log.write_text(original_native, encoding="utf-8")

print("OSQ: G007 evidence validator hostile mutation self-test PASS")
