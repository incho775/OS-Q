#!/usr/bin/env python3
"""Fail-closed semantic validation for G007 compatibility evidence."""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import re
import stat
import sys
from pathlib import Path
from typing import Any


EXPECTED_IDS = [
    "CP-001", "CP-002", "CP-003", "CP-004", "CP-005",
    "CP-006", "CP-007", "CP-008", "CP-009", "NG-008",
]
NATIVE_IDS = set(EXPECTED_IDS[:8])
SKIP_REASONS = {
    "HOST_NOT_SUPPORTED",
    "HOST_NOT_INSTALLED",
    "HOST_AVAILABILITY_UNKNOWN",
    "GUEST_ACTIVATION_INCOMPLETE",
}
SKIP_EXIT_STATUS = {
    "HOST_NOT_SUPPORTED": 78,
    "HOST_NOT_INSTALLED": 78,
    "HOST_AVAILABILITY_UNKNOWN": 78,
    "GUEST_ACTIVATION_INCOMPLETE": 77,
}
HEX64 = re.compile(r"^[0-9a-f]{64}$")


class EvidenceError(ValueError):
    pass


BUILD_SPEC = importlib.util.spec_from_file_location("compatibility_builder", Path(__file__).with_name("build_evidence.py"))
if BUILD_SPEC is None or BUILD_SPEC.loader is None:
    raise RuntimeError("cannot load compatibility evidence parser")
BUILD_MODULE = importlib.util.module_from_spec(BUILD_SPEC)
BUILD_SPEC.loader.exec_module(BUILD_MODULE)


def require(condition: bool, message: str) -> None:
    if not condition:
        raise EvidenceError(message)


def exact_keys(value: dict[str, Any], expected: set[str], location: str) -> None:
    actual = set(value)
    require(actual == expected, f"{location}: key mismatch missing={sorted(expected - actual)} extra={sorted(actual - expected)}")


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def current_build_input_digest(root: Path) -> str:
    paths: list[Path] = []
    for relative in ("config", "packages", "scripts/image", "scripts/repo", "scripts/signer"):
        directory = root / relative
        require(directory.is_dir() and not directory.is_symlink(), f"build input root is missing or unsafe: {relative}")
        for candidate in directory.rglob("*"):
            if stat.S_ISREG(candidate.lstat().st_mode):
                paths.append(candidate)
    for relative in ("scripts/builder/package-lock-guest.sh", "builder/lima/osq-signer.yaml"):
        required = root / relative
        require(required.is_file() and not required.is_symlink(), f"build input is missing or unsafe: {relative}")
        paths.append(required)
    lines = bytearray()
    for path in sorted(paths, key=lambda candidate: str(candidate.relative_to(root)).encode("utf-8")):
        relative = path.relative_to(root)
        lines.extend(f"{file_sha256(path)}  {relative}\n".encode("utf-8"))
    return hashlib.sha256(lines).hexdigest()


def marker_value(path: Path, key: str) -> str:
    prefix = key + "="
    values = [line[len(prefix):] for line in path.read_text(encoding="utf-8", errors="replace").splitlines() if line.startswith(prefix)]
    require(len(values) == 1, f"{path}: expected exactly one {key} marker")
    return values[0]


def evidence_path(root: Path, raw: Any, location: str) -> Path:
    require(isinstance(raw, str) and raw.startswith("out/"), f"{location}: expected project out/ path")
    candidate = Path(raw)
    require(not candidate.is_absolute() and ".." not in candidate.parts, f"{location}: unsafe path")
    output_root = root / "out"
    require(output_root.is_dir() and not output_root.is_symlink(), f"{location}: unsafe out directory")
    unresolved = root / candidate
    require(unresolved.exists() and unresolved.is_file(), f"{location}: missing evidence file: {raw}")
    current = root
    for part in candidate.parts:
        current /= part
        require(not current.is_symlink(), f"{location}: symlinked evidence path: {raw}")
    resolved = unresolved.resolve(strict=True)
    require(resolved.is_relative_to(output_root.resolve(strict=True)), f"{location}: evidence escapes out directory")
    return resolved


def validate_record(record: Any, expected_id: str, root: Path) -> None:
    require(isinstance(record, dict), f"{expected_id}: record must be an object")
    common = {
        "id", "clock_domain", "started_monotonic_ns", "ended_monotonic_ns",
        "command", "exit_status", "result", "evidence_paths", "observations",
    }
    expected = common | ({"skip_reason_code"} if record.get("result") == "SKIP" else set())
    exact_keys(record, expected, expected_id)
    require(record["id"] == expected_id, f"{expected_id}: wrong or out-of-order ID")
    require(record["clock_domain"] in {"guest_boot_monotonic", "host_monotonic"}, f"{expected_id}: invalid clock domain")
    started, ended = record["started_monotonic_ns"], record["ended_monotonic_ns"]
    require(isinstance(started, int) and not isinstance(started, bool) and started >= 0, f"{expected_id}: invalid start time")
    require(isinstance(ended, int) and not isinstance(ended, bool) and ended >= started, f"{expected_id}: monotonic interval is reversed")
    require(isinstance(record["command"], str) and record["command"], f"{expected_id}: command is empty")
    status = record["exit_status"]
    require(isinstance(status, int) and not isinstance(status, bool) and 0 <= status <= 255, f"{expected_id}: invalid exit status")
    require(isinstance(record["observations"], dict), f"{expected_id}: observations must be an object")
    paths = record["evidence_paths"]
    require(isinstance(paths, list) and paths, f"{expected_id}: evidence_paths is empty")
    require(len(paths) == len(set(paths)), f"{expected_id}: duplicate evidence path")
    for index, raw in enumerate(paths):
        evidence_path(root, raw, f"{expected_id}/evidence_paths/{index}")

    result = record["result"]
    if expected_id in NATIVE_IDS or expected_id == "NG-008":
        require(result in {"PASS", "FAIL"}, f"{expected_id}: mandatory test cannot skip")
    else:
        require(result in {"PASS", "FAIL", "SKIP"}, "CP-009: invalid result")
    if result == "PASS":
        require(status == 0, f"{expected_id}: PASS requires exit 0")
    elif result == "SKIP":
        require(expected_id == "CP-009", f"{expected_id}: only CP-009 may skip")
        require(record["skip_reason_code"] in SKIP_REASONS, "CP-009: unrecognized skip reason")
        require(status != 0, "CP-009: SKIP requires nonzero exit status")
        require(status == SKIP_EXIT_STATUS[record["skip_reason_code"]], "CP-009: skip reason/exit status mismatch")
    else:
        require(status != 0, f"{expected_id}: FAIL requires nonzero exit")


def require_observations(record: dict[str, Any], expected: dict[str, Any]) -> None:
    observations = record["observations"]
    for key, value in expected.items():
        require(observations.get(key) == value, f"{record['id']}: observation mismatch for {key}")


def validate_evidence(document: Any, root: Path) -> None:
    require(isinstance(document, dict), "root evidence must be an object")
    exact_keys(document, {
        "schema_version", "overall_result", "environment", "base_disk", "artifact_integrity",
        "tests", "supporting_logs", "rosetta", "cleanup", "security", "fsd",
    }, "root")
    require(document["schema_version"] == 1, "schema_version must be integer 1")

    environment = document["environment"]
    require(isinstance(environment, dict), "environment must be an object")
    exact_keys(environment, {
        "host_architecture", "host_os", "host_os_version", "host_os_build",
        "guest_product", "guest_version", "guest_architecture",
        "artifact_manifest_path", "artifact_manifest_sha256",
        "repository_inrelease_path", "repository_inrelease_sha256",
    }, "environment")
    require(environment["host_architecture"] == "arm64" and environment["host_os"] == "macOS", "reference host identity mismatch")
    require(isinstance(environment["host_os_version"], str) and environment["host_os_version"], "missing host OS version")
    require(isinstance(environment["host_os_build"], str) and environment["host_os_build"], "missing host OS build")
    require(environment["guest_product"] == "OS-Q" and environment["guest_version"] == "0.1.0-dev", "guest product/version mismatch")
    require(environment["guest_architecture"] == "aarch64", "guest architecture mismatch")
    for prefix in ("artifact_manifest", "repository_inrelease"):
        digest = environment[f"{prefix}_sha256"]
        require(isinstance(digest, str) and HEX64.fullmatch(digest) is not None, f"{prefix}: invalid SHA-256")
        path = evidence_path(root, environment[f"{prefix}_path"], f"environment/{prefix}_path")
        require(file_sha256(path) == digest, f"{prefix}: digest does not match bytes")
    require(environment["artifact_manifest_path"] == "out/artifacts/0.1.0-dev/artifact-manifest.json", "artifact manifest path mismatch")
    require(environment["repository_inrelease_path"] == "out/repository/dists/osq/InRelease", "repository InRelease path mismatch")

    base = document["base_disk"]
    require(isinstance(base, dict), "base_disk must be an object")
    exact_keys(base, {"path", "mode", "sha256_before", "sha256_after"}, "base_disk")
    require(base["path"] == "out/artifacts/0.1.0-dev/osq-0.1.0-dev-arm64.raw", "base disk path mismatch")
    base_path = evidence_path(root, base["path"], "base_disk/path")
    require(base["mode"] == "0444", "base disk evidence mode must be 0444")
    require(stat.S_IMODE(base_path.stat().st_mode) == 0o444, "base disk file mode is not 0444")
    require(base["sha256_before"] == base["sha256_after"], "base disk changed during compatibility test")
    require(HEX64.fullmatch(base["sha256_before"]) is not None, "base disk SHA-256 grammar")
    require(file_sha256(base_path) == base["sha256_after"], "base disk evidence does not match current bytes")

    integrity = document["artifact_integrity"]
    require(isinstance(integrity, dict), "artifact_integrity must be an object")
    exact_keys(integrity, {
        "current_build_input_set_sha256", "manifest_build_input_set_sha256",
        "manifest_base_bytes", "manifest_base_sha256", "result",
    }, "artifact_integrity")
    recomputed_input = current_build_input_digest(root)
    require(integrity["current_build_input_set_sha256"] == recomputed_input, "current build input digest mismatch")
    require(integrity["manifest_build_input_set_sha256"] == recomputed_input, "manifest build input digest is stale")
    require(integrity["manifest_base_bytes"] == base_path.stat().st_size, "manifest base byte count mismatch")
    require(integrity["manifest_base_sha256"] == base["sha256_after"], "manifest base digest mismatch")
    require(integrity["result"] == "PASS", "artifact integrity result failed")
    manifest_value = json.loads(evidence_path(root, environment["artifact_manifest_path"], "artifact manifest").read_text(encoding="utf-8"))
    require(manifest_value.get("build_input_set_sha256") == recomputed_input, "artifact manifest current input binding mismatch")
    require(manifest_value.get("artifacts", {}).get("base_disk") == {
        "path": base["path"], "bytes": base_path.stat().st_size, "sha256": base["sha256_after"],
    }, "artifact manifest current base binding mismatch")

    tests = document["tests"]
    require(isinstance(tests, list) and len(tests) == len(EXPECTED_IDS), "tests must contain exactly CP-001..009 and NG-008")
    require([record.get("id") if isinstance(record, dict) else None for record in tests] == EXPECTED_IDS, "test IDs are missing, duplicated, or out of order")
    for record, expected_id in zip(tests, EXPECTED_IDS):
        validate_record(record, expected_id, root)
    records = {record["id"]: record for record in tests}
    native_log = "out/logs/g007-compatibility-native.log"
    rosetta_log = "out/logs/g007-compatibility-rosetta.log"
    ng_log = "out/logs/g007-compatibility-ng008.log"
    for test_id in EXPECTED_IDS[:8]:
        require(records[test_id]["evidence_paths"] == [native_log], f"{test_id}: native evidence path mismatch")
    require(records["CP-009"]["evidence_paths"] == [rosetta_log], "CP-009: Rosetta evidence path mismatch")
    require(records["NG-008"]["evidence_paths"] == [ng_log, native_log, rosetta_log], "NG-008: evidence path mismatch")

    supporting = document["supporting_logs"]
    expected_logs = [
        ("native", native_log),
        ("rosetta", rosetta_log),
        ("ng008", ng_log),
        ("build_integrity", "out/logs/g007-build-input-integrity.log"),
        ("install_api", "out/logs/g007-rosetta-install-api.log"),
        ("ui_test", "out/logs/g007-ui-test.log"),
        ("fsd", "out/logs/g007-fsd-isolation.log"),
        ("secret_scan", "out/logs/g007-secret-scan.log"),
        ("cleanup", "out/logs/g007-cleanup.log"),
    ]
    require(isinstance(supporting, list) and len(supporting) == len(expected_logs), "supporting_logs cardinality mismatch")
    supporting_paths: dict[str, Path] = {}
    for index, ((expected_kind, expected_path), item) in enumerate(zip(expected_logs, supporting)):
        require(isinstance(item, dict), f"supporting_logs/{index}: expected object")
        exact_keys(item, {"kind", "path", "sha256"}, f"supporting_logs/{index}")
        require((item["kind"], item["path"]) == (expected_kind, expected_path), f"supporting_logs/{index}: identity mismatch")
        path = evidence_path(root, item["path"], f"supporting_logs/{index}/path")
        require(HEX64.fullmatch(item["sha256"]) is not None and file_sha256(path) == item["sha256"], f"supporting_logs/{index}: digest mismatch")
        supporting_paths[expected_kind] = path
    try:
        raw_records, raw_observations = BUILD_MODULE.parse_logs([
            supporting_paths["native"], supporting_paths["rosetta"], supporting_paths["ng008"],
        ])
    except (OSError, BUILD_MODULE.BuildError) as error:
        raise EvidenceError(f"structured supporting logs failed to parse: {error}") from error
    for test_id in EXPECTED_IDS:
        record = records[test_id]
        for key in ("id", "clock_domain", "started_monotonic_ns", "ended_monotonic_ns", "command", "exit_status", "result"):
            require(record[key] == raw_records[test_id][key], f"{test_id}: evidence differs from structured log for {key}")
        require(record.get("skip_reason_code") == raw_records[test_id].get("skip_reason_code"), f"{test_id}: skip reason differs from structured log")
        require(record["observations"] == raw_observations.get(test_id, {}), f"{test_id}: observations differ from structured log")

    integrity_log = supporting_paths["build_integrity"]
    require(marker_value(integrity_log, "current_build_input_set_sha256") == recomputed_input, "integrity log current input mismatch")
    require(marker_value(integrity_log, "manifest_build_input_set_sha256") == recomputed_input, "integrity log manifest input mismatch")
    require(marker_value(integrity_log, "manifest_base_path") == base["path"], "integrity log base path mismatch")
    require(marker_value(integrity_log, "manifest_base_bytes") == str(base_path.stat().st_size), "integrity log base bytes mismatch")
    require(marker_value(integrity_log, "manifest_base_sha256") == base["sha256_after"], "integrity log base digest mismatch")
    require(marker_value(integrity_log, "current_base_sha256") == base["sha256_after"], "integrity log current base mismatch")
    require(marker_value(integrity_log, "result") == "PASS", "integrity supporting log failed")

    require_observations(records["CP-001"], {
        "version_v1": "1.0.0-1", "version_v2": "2.0.0-1", "repository_paths": "fixed-signed-v1-v2",
    })
    require_observations(records["CP-002"], {
        "elf": "/usr/bin/bash", "interpreter": "/lib/ld-linux-aarch64.so.1",
        "guest_product": "OS-Q", "guest_version": "0.1.0-dev", "guest_architecture": "aarch64",
    })
    require(isinstance(records["CP-002"]["observations"].get("glibc"), str)
            and records["CP-002"]["observations"]["glibc"].startswith("glibc "), "CP-002: glibc observation mismatch")
    require_observations(records["CP-003"], {"process_substitution": "PASS", "pipeline_exit": "7"})
    require_observations(records["CP-004"], {
        "filesystem": "PASS", "json": "PASS", "subprocess_exit": "7", "tls": "PASS",
    })
    require_observations(records["CP-005"], {"https_process_residue": "0"})
    for key in ("ca_sha256", "leaf_sha256"):
        require(HEX64.fullmatch(records["CP-005"]["observations"].get(key, "")) is not None, f"CP-005: invalid {key}")
    for key in ("bad_ca_exit", "hostname_exit"):
        value = records["CP-005"]["observations"].get(key, "")
        require(isinstance(value, str) and value.isdigit() and int(value) != 0, f"CP-005: invalid {key}")
    require_observations(records["CP-006"], {"pkg_config_version": "1.0.0", "output": "osq-compat 42"})
    require(isinstance(records["CP-006"]["observations"].get("zlib_version"), str)
            and bool(records["CP-006"]["observations"]["zlib_version"]), "CP-006: zlib version missing")
    for key in ("missing_pc_exit", "bad_link_exit"):
        value = records["CP-006"]["observations"].get(key, "")
        require(isinstance(value, str) and value.isdigit() and int(value) != 0, f"CP-006: invalid {key}")
    require_observations(records["CP-007"], {
        "package": "osq-upgrade-fixture", "version": "2.0.0-1", "architecture": "arm64",
    })
    require(HEX64.fullmatch(records["CP-007"]["observations"].get("sha256", "")) is not None, "CP-007: package SHA-256 mismatch")
    require_observations(records["CP-008"], {
        "dependency_a": "1.0.0-1", "dependency_b": "1.0.0-1", "source": "file:/run/osq/repo",
    })

    rosetta = document["rosetta"]
    require(isinstance(rosetta, dict), "rosetta must be an object")
    exact_keys(rosetta, {"requested", "installation_policy", "host_availability", "guest_activation", "static_result", "dynamic_result"}, "rosetta")
    require(rosetta["requested"] is True and rosetta["installation_policy"] == "never", "Rosetta must be opt-in without installation")
    require(rosetta["host_availability"] in {"installed", "notInstalled", "notSupported", "unknown"}, "invalid Rosetta host availability")
    require(rosetta["guest_activation"] in {"ready", "notAttempted", "incomplete"}, "invalid Rosetta guest activation")
    require(rosetta["static_result"] in {"PASS", "FAIL", "SKIP"} and rosetta["dynamic_result"] in {"PASS", "FAIL", "SKIP"}, "invalid Rosetta fixture result")
    cp009 = records["CP-009"]
    require_observations(cp009, {
        "host_availability": rosetta["host_availability"],
        "guest_activation": rosetta["guest_activation"],
        "static_result": rosetta["static_result"],
        "dynamic_result": rosetta["dynamic_result"],
    })
    if cp009["result"] == "PASS":
        require(rosetta == {
            "requested": True, "installation_policy": "never", "host_availability": "installed",
            "guest_activation": "ready", "static_result": "PASS", "dynamic_result": "PASS",
        }, "CP-009 PASS requires installed/ready Rosetta and both fixtures PASS")
        require_observations(cp009, {
            "share_tag": "osq-rosetta", "mount_type": "virtiofs",
            "binfmt_interpreter": "/run/osq/rosetta/rosetta",
            "binfmt_magic": "7f454c4602010100000000000000000002003e00",
            "binfmt_mask": "fffffffffffefe00fffffffffffffffffeffffff",
            "binfmt_flags": "POCF", "dynamic_interpreter": "/lib64/ld-linux-x86-64.so.2",
        })
        for key in ("fixture_lock_sha256", "fixture_provenance_sha256"):
            require(HEX64.fullmatch(cp009["observations"].get(key, "")) is not None, f"CP-009: invalid {key}")
    elif cp009["result"] == "SKIP":
        reason = cp009["skip_reason_code"]
        availability_reasons = {
            "HOST_NOT_SUPPORTED": "notSupported",
            "HOST_NOT_INSTALLED": "notInstalled",
            "HOST_AVAILABILITY_UNKNOWN": "unknown",
        }
        if reason == "GUEST_ACTIVATION_INCOMPLETE":
            require(cp009["exit_status"] == 77, "guest activation skip must exit 77")
            require(rosetta["host_availability"] == "installed" and rosetta["guest_activation"] == "incomplete", "guest activation skip classification mismatch")
            require("SKIP" in {rosetta["static_result"], rosetta["dynamic_result"]}, "incomplete activation must skip at least one fixture")
        else:
            require(cp009["exit_status"] == 78, "host availability skip must exit 78")
            require(rosetta["host_availability"] == availability_reasons[reason], "host skip classification mismatch")
            require(rosetta["guest_activation"] == "notAttempted", "host skip must not attempt guest activation")
            require(rosetta["static_result"] == "SKIP" and rosetta["dynamic_result"] == "SKIP", "host skip must skip both fixtures")

    cleanup = document["cleanup"]
    require(isinstance(cleanup, dict), "cleanup must be an object")
    cleanup_keys = {"init_share_residue", "disposable_disk_residue", "runner_process_residue", "guest_https_process_residue", "guest_compat_temp_residue"}
    exact_keys(cleanup, cleanup_keys, "cleanup")
    require(all(cleanup[key] == 0 for key in cleanup_keys), "runtime cleanup residue is nonzero")
    for key in cleanup_keys:
        require(marker_value(supporting_paths["cleanup"], key) == str(cleanup[key]), f"cleanup supporting log mismatch for {key}")
    require(marker_value(supporting_paths["cleanup"], "result") == "PASS", "cleanup supporting log failed")

    security = document["security"]
    require(isinstance(security, dict), "security must be an object")
    exact_keys(security, {
        "committed_secret_findings", "runtime_secret_findings", "committed_secret_scan",
        "runtime_secret_scan", "rosetta_install_api_findings", "rosetta_installation_attempted",
    }, "security")
    require(security == {
        "committed_secret_findings": 0, "runtime_secret_findings": 0,
        "committed_secret_scan": "PASS", "runtime_secret_scan": "PASS",
        "rosetta_install_api_findings": 0, "rosetta_installation_attempted": False,
    }, "security evidence failed")
    require(marker_value(supporting_paths["install_api"], "rosetta_install_api_findings") == str(security["rosetta_install_api_findings"]), "install API log count mismatch")
    require(marker_value(supporting_paths["install_api"], "result") == "PASS", "install API supporting log failed")
    require(marker_value(supporting_paths["secret_scan"], "committed_secret_findings") == str(security["committed_secret_findings"]), "committed secret log count mismatch")
    require(marker_value(supporting_paths["secret_scan"], "runtime_secret_findings") == str(security["runtime_secret_findings"]), "runtime secret log count mismatch")
    require(marker_value(supporting_paths["secret_scan"], "result") == "PASS", "secret supporting log failed")

    fsd = document["fsd"]
    require(isinstance(fsd, dict), "fsd must be an object")
    exact_keys(fsd, {"non_ui_ui_dependency_count", "ui_test"}, "fsd")
    require(fsd == {"non_ui_ui_dependency_count": 0, "ui_test": "PASS"}, "FSD isolation failed")
    require(marker_value(supporting_paths["fsd"], "non_ui_ui_dependency_count") == str(fsd["non_ui_ui_dependency_count"]), "FSD supporting log count mismatch")
    require(marker_value(supporting_paths["fsd"], "result") == "PASS", "FSD supporting log failed")
    require(marker_value(supporting_paths["ui_test"], "ui_test_result") == fsd["ui_test"], "UI supporting log mismatch")

    native_pass = all(records[test_id]["result"] == "PASS" for test_id in NATIVE_IDS)
    valid_optional = cp009["result"] in {"PASS", "SKIP"}
    ng008 = records["NG-008"]
    require(ng008["result"] == "PASS", "NG-008 must pass")
    require(ng008["observations"].get("native_tests_completed") is True, "NG-008 must prove native tests completed")
    require(ng008["observations"].get("silent_install_attempted") is False, "NG-008 detected a silent Rosetta install")
    require(ng008["observations"].get("launch_mode") in {"native", "rosetta"}, "NG-008 launch mode mismatch")
    require(ng008["observations"].get("interval_scope") == "rosetta-probe-through-final-cleanup", "NG-008 interval scope mismatch")
    require(ng008["observations"].get("guest_https_process_residue") == str(cleanup["guest_https_process_residue"]), "NG-008 HTTPS cleanup mismatch")
    require(ng008["observations"].get("guest_compat_temp_residue") == str(cleanup["guest_compat_temp_residue"]), "NG-008 guest temp cleanup mismatch")
    expected_overall = "PASS" if native_pass and valid_optional and ng008["result"] == "PASS" else "FAIL"
    require(document["overall_result"] == expected_overall, "overall_result is inconsistent with mandatory/optional results")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("evidence", type=Path)
    parser.add_argument("--repo-root", type=Path, default=Path(__file__).resolve().parents[2])
    arguments = parser.parse_args()
    try:
        document = json.loads(arguments.evidence.read_text(encoding="utf-8"))
        validate_evidence(document, arguments.repo_root.resolve())
    except (OSError, json.JSONDecodeError, EvidenceError) as error:
        print(f"OSQ_E_COMPAT_EVIDENCE: {error}", file=sys.stderr)
        return 65
    print("OSQ: G007 compatibility evidence schema and semantics PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
