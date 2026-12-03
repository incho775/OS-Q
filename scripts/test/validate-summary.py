#!/usr/bin/env python3
"""Semantic, fail-closed validator for out/reports/test-summary.json."""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import pathlib
import re
import stat
import subprocess
import sys
from typing import Any


SHA256 = re.compile(r"^[0-9a-f]{64}$")
STAGE_ORDER = (
    ("STAGE-static", "L0", "make test-static"),
    ("STAGE-ui", "L0", "make ui-test"),
    ("STAGE-builder", "L1", "make test-builder"),
    ("STAGE-repo", "L2", "make test-repo"),
    ("STAGE-image", "L2", "make test-image"),
    ("STAGE-vm", "L3", "make test-vm"),
    ("STAGE-ssh", "L3", "make test-ssh"),
    ("STAGE-compat", "L4", "make test-compat"),
    ("STAGE-negative", "L5", "make test-negative"),
    ("STAGE-performance", "L6", "make test-performance"),
    ("STAGE-rehearsal", "L7", "make test-rehearsal"),
)
AC_MAP = {
    "AC1": ("BS-001", "BS-002", "BS-003", "BS-004", "BS-005", "BS-006"),
    "AC2": ("IM-001", "IM-002", "IM-003", "IM-004"),
    "AC3": ("RP-001", "RP-002", "RP-005"),
    "AC4": ("RP-003", "NG-001"),
    "AC5": ("BS-007", "IM-005", "IM-007", "NG-005"),
    "AC6": ("VM-002", "VM-011"),
    "AC7": ("VM-003", "VM-011", "PF-001"),
    "AC8": ("VM-005", "VM-006", "VM-012", "NG-010", "NG-011", "NG-012"),
    "AC9": ("VM-004",),
    "AC10": ("VM-009", "NG-010", "NG-011", "NG-012"),
    "AC11": ("IM-006", "PF-002"),
    "AC12": ("PF-003",),
    "AC13": ("VM-010", "PF-001", "PF-002", "PF-003"),
    "AC14": ("RP-006", "CP-001"),
    "AC15": ("CP-002", "CP-003", "CP-004", "CP-005", "CP-006"),
    "AC16": ("CP-007", "CP-008"),
    "AC17": ("CP-009", "NG-008"),
    "AC18": ("NG-001", "NG-002", "NG-003", "NG-004"),
    "AC19": ("ST-001", "ST-002", "ST-003", "ST-004", "UT-SH-001", "UT-VM-001", "UT-VM-002", "UT-VM-003", "CT-001"),
    "AC20": ("ST-005", "ST-006", "ST-007", "VM-007", "VM-012", "NG-006", "NG-009", "NG-010", "NG-011", "NG-012"),
    "AC21": ("DOC-001",),
}
TEST_ASSIGNMENTS = {
    "STAGE-static": {
        "static": ("ST-001", "ST-002", "ST-004", "ST-005", "ST-007", "UT-SH-001", "CT-001"),
    },
    "STAGE-builder": {"integration": tuple(f"BS-{index:03d}" for index in range(1, 7))},
    "STAGE-repo": {"integration": ("RP-003", "RP-004", "RP-005", "RP-006")},
    "STAGE-image": {
        "integration": ("BS-007", "RP-001", "RP-002") + tuple(f"IM-{index:03d}" for index in range(1, 8)),
    },
    "STAGE-vm": {
        "unit": ("ST-003", "UT-VM-001", "UT-VM-002", "UT-VM-003", "VM-001", "VM-008"),
        "composite": ("VM-002", "VM-003", "VM-010", "VM-011"),
    },
    "STAGE-ssh": {
        "actual": ("ST-006", "VM-004", "VM-005", "VM-006", "VM-007", "VM-009", "VM-012"),
    },
    "STAGE-compat": {"actual": tuple(f"CP-{index:03d}" for index in range(1, 10))},
    "STAGE-negative": {
        "actual": ("NG-001", "NG-002", "NG-003", "NG-004", "NG-005", "NG-006", "NG-007", "NG-009", "NG-010", "NG-011", "NG-012"),
        "policy-static": ("NG-008",),
    },
    "STAGE-performance": {"actual": tuple(f"PF-{index:03d}" for index in range(1, 6))},
    "STAGE-rehearsal": {"rehearsal": ("DOC-001",)},
}
TEST_POLICY = {
    test_id: (stage_id, level)
    for stage_id, level_groups in TEST_ASSIGNMENTS.items()
    for level, test_ids in level_groups.items()
    for test_id in test_ids
}
TEST_IDS = frozenset(TEST_POLICY)
ROOT_KEYS = {
    "schema_version", "document_kind", "generated_at_utc", "overall_result", "environment",
    "source_tree", "bindings", "stages", "evidence", "tests", "acceptance_criteria",
}
REQUIRED_PASS_EVIDENCE_PATHS = frozenset({
    "out/logs/g007-compatibility-serial.log",
    "out/reports/g007-compatibility-run.json",
    "out/logs/g007-rosetta-install-api.log",
    "out/reports/metrics.json",
    "out/reports/g008-rehearsal-evidence.json",
})
REPORT_PATHS = {
    "STAGE-builder": "out/reports/g009-builder-evidence.json",
    "STAGE-repo": "out/reports/g003-repository-evidence.json",
    "STAGE-image": "out/reports/g004-image-evidence.json",
    "STAGE-ssh": "out/reports/g006-ssh-evidence.json",
    "STAGE-compat": "out/reports/g007-compatibility-evidence.json",
    "STAGE-negative": "out/reports/g008-negative-evidence.json",
    "STAGE-performance": "out/reports/metrics.json",
    "STAGE-rehearsal": "out/reports/g008-rehearsal-evidence.json",
}


class SummaryError(ValueError):
    pass


def require(condition: bool, message: str) -> None:
    if not condition:
        raise SummaryError(message)


def reject_duplicate_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    value: dict[str, Any] = {}
    for key, item in pairs:
        if key in value:
            raise SummaryError(f"duplicate JSON key: {key}")
        value[key] = item
    return value


def load_json(path: pathlib.Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=reject_duplicate_pairs)


def manifest_build_input_digest(source_manifest: dict[str, Any]) -> str:
    records = {
        str(entry.get("path")): str(entry.get("sha256"))
        for entry in source_manifest.get("entries", []) if isinstance(entry, dict)
    }
    paths = sorted(
        path for path in records
        if path.startswith(("config/", "packages/", "scripts/image/", "scripts/repo/", "scripts/signer/"))
        or path in {"scripts/builder/package-lock-guest.sh", "builder/lima/osq-signer.yaml"}
    )
    for required in ("scripts/repo/build.sh", "scripts/repo/verify-public-signing.sh",
                     "scripts/signer/run.sh", "scripts/builder/package-lock-guest.sh",
                     "builder/lima/osq-signer.yaml"):
        require(required in paths, f"source manifest lacks signing input: {required}")
    digest = hashlib.sha256()
    for path in paths:
        digest.update(f"{records[path]}  {path}\n".encode("utf-8"))
    return digest.hexdigest()


def workspace_head_state(root: pathlib.Path, source_manifest: dict[str, Any]) -> str:
    tracked = subprocess.run(
        ["/usr/bin/git", "ls-files", "-z"], cwd=root,
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
    )
    if tracked.returncode != 0:
        return "seeded-from-explicit-manifest"
    tracked_paths = {item.decode("utf-8") for item in tracked.stdout.split(b"\0") if item}
    source_paths = {str(entry["path"]) for entry in source_manifest.get("entries", []) if isinstance(entry, dict) and "path" in entry}
    if not source_paths or not source_paths <= tracked_paths:
        return "seeded-from-explicit-manifest"
    status = subprocess.run(
        ["/usr/bin/git", "status", "--porcelain=v1", "--untracked-files=all", "--", *sorted(source_paths)],
        cwd=root, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
    )
    return "normal-commit" if status.returncode == 0 and not status.stdout else "seeded-from-explicit-manifest"


def validate_json_schema(value: Any, root: pathlib.Path) -> None:
    contract_path = root / "scripts/contracts/validate.py"
    spec = importlib.util.spec_from_file_location("osq_contract_validator_for_summary", contract_path)
    require(spec is not None and spec.loader is not None, "contract schema validator import")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    schema = load_json(root / "config/schemas/test-summary.v1.schema.json")
    errors = module.schema_errors(value, schema, schema)
    require(not errors, "JSON schema: " + "; ".join(errors))


def sha256_file(path: pathlib.Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def safe_file(root: pathlib.Path, relative: str) -> pathlib.Path:
    pure = pathlib.PurePosixPath(relative)
    require(not pure.is_absolute() and pure.parts and pure.parts[0] == "out" and ".." not in pure.parts, f"unsafe evidence path: {relative}")
    path = root.joinpath(*pure.parts)
    require(path.exists() and not path.is_symlink(), f"evidence is missing or a symlink: {relative}")
    resolved_root = root.resolve()
    resolved_path = path.resolve()
    require(resolved_path == resolved_root.joinpath(*pure.parts) and resolved_path.is_relative_to(resolved_root), f"evidence path crosses a symlink or escapes the repository: {relative}")
    mode = path.lstat().st_mode
    require(stat.S_ISREG(mode), f"evidence is not a regular file: {relative}")
    return path


def load_validation_module(root: pathlib.Path, relative: str, name: str) -> Any:
    path = root / relative
    spec = importlib.util.spec_from_file_location(name, path)
    require(spec is not None and spec.loader is not None, f"cannot import {relative}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def validate_file_binding(root: pathlib.Path | None, value: Any, location: str) -> None:
    require(isinstance(value, dict) and set(value) == {"path", "sha256", "bytes"}, f"{location}: file binding contract")
    require(isinstance(value["path"], str), f"{location}: path")
    require(isinstance(value["sha256"], str) and SHA256.fullmatch(value["sha256"]) is not None, f"{location}: sha256")
    require(isinstance(value["bytes"], int) and not isinstance(value["bytes"], bool) and value["bytes"] >= 0, f"{location}: bytes")
    if root is not None:
        path = safe_file(root, value["path"])
        require(path.stat().st_size == value["bytes"], f"{location}: byte count drift")
        require(sha256_file(path) == value["sha256"], f"{location}: SHA-256 drift")


def derived_ac_result(test_records: dict[str, dict[str, Any]], test_ids: tuple[str, ...]) -> str:
    results = [test_records[test_id]["result"] for test_id in test_ids]
    if any(result == "FAIL" for result in results):
        return "FAIL"
    if any(result == "BLOCKED" for result in results):
        return "BLOCKED"
    if any(result == "SKIP" for result in results):
        require(test_ids == AC_MAP["AC17"] and test_records["CP-009"]["result"] == "SKIP", "only optional CP-009 may satisfy an AC by SKIP")
    return "PASS"


def validate_passed_owner_reports(
    root: pathlib.Path,
    stage_records: dict[str, dict[str, Any]],
    bindings: dict[str, Any],
    runner: dict[str, Any],
    source: dict[str, Any],
) -> None:
    if stage_records["STAGE-compat"]["result"] == "PASS":
        compatibility = load_json(safe_file(root, "out/reports/g007-compatibility-evidence.json"))
        compatibility_module = load_validation_module(root, "tests/compatibility/validate_evidence.py", "osq_summary_compatibility_validation")
        try:
            compatibility_module.validate_evidence(compatibility, root)
        except compatibility_module.EvidenceError as error:
            raise SummaryError(f"compatibility evidence semantic validation: {error}") from error

    if stage_records["STAGE-negative"]["result"] == "PASS":
        negative = load_json(safe_file(root, "out/reports/g008-negative-evidence.json"))
        negative_module = load_validation_module(root, "tests/g008/validate_negative.py", "osq_summary_negative_validation")
        try:
            negative_module.validate(negative, root)
        except negative_module.NegativeError as error:
            raise SummaryError(f"negative evidence semantic validation: {error}") from error

    if stage_records["STAGE-performance"]["result"] == "PASS":
        metrics = load_json(safe_file(root, "out/reports/metrics.json"))
        require(metrics.get("overall_result") == "PASS", "metrics report is not PASS")
        require(metrics.get("runner_binary_sha256") == runner["sha256"] and metrics.get("runner_build_id") == runner["build_id"], "runner summary binding does not match performance evidence")
        require(metrics.get("artifact_manifest_sha256") == bindings["artifact_manifest"]["sha256"], "metrics/manifest binding mismatch")
        performance_module = load_validation_module(root, "tests/performance/validate_metrics.py", "osq_summary_performance_validation")
        try:
            performance_module.validate(metrics, runner_binary_path=safe_file(root, runner["path"]))
        except performance_module.ValidationError as error:
            raise SummaryError(f"performance evidence semantic validation: {error}") from error

    if stage_records["STAGE-rehearsal"]["result"] == "PASS":
        rehearsal = load_json(safe_file(root, "out/reports/g008-rehearsal-evidence.json"))
        rehearsal_module = load_validation_module(root, "tests/g008/validate_rehearsal.py", "osq_summary_rehearsal_validation")
        try:
            rehearsal_module.validate(rehearsal, root)
        except rehearsal_module.RehearsalError as error:
            raise SummaryError(f"rehearsal evidence semantic validation: {error}") from error
        require(rehearsal.get("overall_result") == "PASS" and rehearsal.get("tests") == {"DOC-001": "PASS"}, "DOC-001 rehearsal result")
        rehearsal_source = rehearsal.get("source", {})
        require(rehearsal_source.get("source_tree_sha256") == source["source_tree_sha256"] and rehearsal_source.get("clone_source_tree_sha256") == source["source_tree_sha256"] and rehearsal_source.get("file_count") == source["file_count"], "DOC-001 source/clone binding")
        require(rehearsal_source.get("clone_method") == "git clone --no-local" and rehearsal_source.get("clone_initially_clean") is True and rehearsal_source.get("deterministic_commit") is True and isinstance(rehearsal_source.get("seed_commit"), str) and re.fullmatch(r"[0-9a-f]{40}", rehearsal_source["seed_commit"]), "DOC-001 seed/clone semantics")
        require(rehearsal_source.get("seed_commit") == rehearsal_source.get("clone_head") and rehearsal_source.get("seed_tree") == rehearsal_source.get("clone_tree"), "DOC-001 seed/clone commit and tree binding")
        signing = rehearsal.get("signing", {})
        require(signing.get("current_private_key_copied") is False and signing.get("new_key_differs_from_current") is True and signing.get("adoption_order") == ["fingerprint", "refresh-repository", "keyring-sha256"], "DOC-001 fresh signing adoption semantics")
        require(signing.get("source_diff_paths") == ["config/versions.lock"] and signing.get("source_diff_numstat") == "2\t2\tconfig/versions.lock", "DOC-001 exact reviewed source diff")
        lifecycle = rehearsal.get("lifecycle", {})
        require(lifecycle == {"strict_ssh_login_observed": True, "apt_v1_v2_lifecycle": "PASS", "terminal_stop_reason": "guestDidStop", "forced_stop_issued": False}, "DOC-001 run/login/APT/shutdown semantics")
        expected_steps = ["bootstrap", "ui-install", "key-generate", "adopt-fingerprint", "refresh-repository", "adopt-keyring", "contracts", "repository", "build", "run-login-apt-shutdown"]
        steps = rehearsal.get("steps", [])
        require([row.get("id") for row in steps] == expected_steps and all(row.get("result") == "PASS" and row.get("exit_status") == 0 for row in steps), "DOC-001 ordered step semantics")


def validate(value: Any, root: pathlib.Path | None = None) -> None:
    if root is not None:
        validate_json_schema(value, root)
    require(isinstance(value, dict) and set(value) == ROOT_KEYS, "root contract mismatch")
    require(value["schema_version"] == 1 and value["document_kind"] == "milestone-test-summary", "summary identity mismatch")
    require(value["overall_result"] in {"PASS", "FAIL"}, "overall result")
    require(re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", value["generated_at_utc"]) is not None, "generated timestamp")

    environment = value["environment"]
    require(isinstance(environment, dict) and set(environment) == {"product", "version", "architecture", "host_architecture", "host_os", "host_os_version", "host_os_build"}, "environment contract")
    require(environment["product"] == "OS-Q" and environment["version"] == "0.1.0-dev" and environment["architecture"] == "arm64", "guest identity")
    require(environment["host_architecture"] == "arm64" and environment["host_os"] == "macOS", "host identity")

    source = value["source_tree"]
    require(isinstance(source, dict) and set(source) == {"manifest", "source_tree_sha256", "file_count", "workspace_head_state", "verification"}, "source tree contract")
    validate_file_binding(root, source["manifest"], "source_tree.manifest")
    require(isinstance(source["source_tree_sha256"], str) and SHA256.fullmatch(source["source_tree_sha256"]) is not None, "source tree digest")
    require(isinstance(source["file_count"], int) and source["file_count"] > 0, "source tree count")
    require(source["workspace_head_state"] in {"normal-commit", "seeded-from-explicit-manifest"}, "workspace head state")
    verification = source["verification"]
    require(isinstance(verification, dict) and verification.get("result") in {"MATCHED", "DRIFTED"}, "source verification result")
    verification_base = {"result", "current_source_tree_sha256", "current_file_count"}
    if verification["result"] == "MATCHED":
        require(set(verification) == verification_base and verification["current_source_tree_sha256"] == source["source_tree_sha256"] and verification["current_file_count"] == source["file_count"], "matched source verification contract")
    else:
        require(set(verification) == verification_base | {"error"} and isinstance(verification["error"], str) and verification["error"], "drifted source verification contract")
        require((verification["current_source_tree_sha256"] is None and verification["current_file_count"] is None) or (isinstance(verification["current_source_tree_sha256"], str) and SHA256.fullmatch(verification["current_source_tree_sha256"]) is not None and isinstance(verification["current_file_count"], int) and verification["current_file_count"] > 0), "drifted source current aggregate")
        require(verification["current_source_tree_sha256"] is None or (verification["current_source_tree_sha256"], verification["current_file_count"]) != (source["source_tree_sha256"], source["file_count"]), "DRIFTED cannot repeat the original aggregate")
    source_manifest = None
    if root is not None:
        manifest_path = safe_file(root, source["manifest"]["path"])
        source_manifest = load_json(manifest_path)
        require(source_manifest.get("source_tree_sha256") == source["source_tree_sha256"], "source tree manifest digest binding")
        require(source_manifest.get("file_count") == source["file_count"], "source tree manifest count binding")
        module_path = root / "scripts/test/source-tree.py"
        spec = importlib.util.spec_from_file_location("osq_source_tree_validation", module_path)
        require(spec is not None and spec.loader is not None, "source tree validator import")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        try:
            current_source_manifest = module.build_manifest(root)
        except module.SourceTreeError as error:
            require(verification == {"result": "DRIFTED", "current_source_tree_sha256": None, "current_file_count": None, "error": str(error)}, "source policy failure verification mismatch")
        else:
            if current_source_manifest == source_manifest:
                expected_verification = {"result": "MATCHED", "current_source_tree_sha256": source["source_tree_sha256"], "current_file_count": source["file_count"]}
            else:
                expected_verification = {
                    "result": "DRIFTED", "current_source_tree_sha256": current_source_manifest["source_tree_sha256"],
                    "current_file_count": current_source_manifest["file_count"],
                    "error": f"source tree mismatch: expected {source['source_tree_sha256']}, got {current_source_manifest['source_tree_sha256']}",
                }
            require(verification == expected_verification, "current source verification mismatch")
        require(source["workspace_head_state"] == workspace_head_state(root, source_manifest), "workspace head state does not match original source manifest/Git state")

    bindings = value["bindings"]
    require(isinstance(bindings, dict) and set(bindings) == {"artifact_manifest", "base_disk", "runner"}, "bindings contract")
    artifact_manifest_binding = bindings["artifact_manifest"]
    base = bindings["base_disk"]
    runner = bindings["runner"]
    require(isinstance(artifact_manifest_binding, dict) and artifact_manifest_binding.get("status") in {"PRODUCED", "NOT_PRODUCED"}, "artifact manifest production status")
    require(isinstance(base, dict) and base.get("status") in {"PRODUCED", "NOT_PRODUCED"}, "base production status")
    require(isinstance(runner, dict) and runner.get("status") in {"PRODUCED", "NOT_PRODUCED"}, "runner production status")
    if artifact_manifest_binding["status"] == "PRODUCED":
        require(set(artifact_manifest_binding) == {"status", "path", "sha256", "bytes"}, "produced artifact manifest binding contract")
        validate_file_binding(root, {key: artifact_manifest_binding[key] for key in ("path", "sha256", "bytes")}, "bindings.artifact_manifest")
    else:
        require(artifact_manifest_binding == {"status": "NOT_PRODUCED"}, "not-produced artifact manifest contract")
    if base["status"] == "PRODUCED":
        require(set(base) == {"status", "path", "sha256", "bytes", "mode"} and base["mode"] == "0444", "produced base binding contract")
        validate_file_binding(root, {key: base[key] for key in ("path", "sha256", "bytes")}, "bindings.base_disk")
    else:
        require(base == {"status": "NOT_PRODUCED"}, "not-produced base contract")
    if runner["status"] == "PRODUCED":
        require(set(runner) == {"status", "path", "sha256", "bytes", "build_id"} and runner["build_id"] == "osq-vm-swift-2", "produced runner binding contract")
        validate_file_binding(root, {key: runner[key] for key in ("path", "sha256", "bytes")}, "bindings.runner")
    else:
        require(runner == {"status": "NOT_PRODUCED"}, "not-produced runner contract")
    if root is not None and artifact_manifest_binding["status"] == "PRODUCED":
        require(base["status"] == "PRODUCED", "produced manifest requires produced base")
        base_path = safe_file(root, base["path"])
        require(stat.S_IMODE(base_path.stat().st_mode) == 0o444, "base disk mode drift")
        manifest = load_json(safe_file(root, artifact_manifest_binding["path"]))
        require(manifest.get("product") == "OS-Q" and manifest.get("version") == "0.1.0-dev" and manifest.get("architecture") == "arm64", "artifact manifest identity")
        require(manifest.get("artifacts", {}).get("base_disk") == {"path": base["path"], "sha256": base["sha256"], "bytes": base["bytes"]}, "manifest/base binding")
        assert source_manifest is not None
        require(manifest.get("build_input_set_sha256") == manifest_build_input_digest(source_manifest), "artifact manifest does not bind the original source snapshot")
    if root is not None and runner["status"] == "PRODUCED":
        runner_path = safe_file(root, runner["path"])
        require(stat.S_IMODE(runner_path.stat().st_mode) & 0o111 != 0 and b"osq-vm-swift-2" in runner_path.read_bytes(), "runner executable/build identity")

    evidence = value["evidence"]
    require(isinstance(evidence, list) and evidence, "evidence array")
    evidence_records: dict[str, dict[str, Any]] = {}
    evidence_paths: set[str] = set()
    evidence_id_by_path: dict[str, str] = {}
    for index, record in enumerate(evidence):
        require(isinstance(record, dict) and set(record) == {"id", "kind", "path", "sha256", "bytes"}, f"evidence[{index}] contract")
        evidence_id = record["id"]
        require(isinstance(evidence_id, str) and re.fullmatch(r"EV-[A-Z0-9-]+", evidence_id) is not None and evidence_id not in evidence_records, f"evidence[{index}] id")
        require(record["kind"] in {"report", "log", "serial", "run-report", "source-manifest", "artifact", "receipt", "transcript"}, f"evidence[{index}] kind")
        require(record["path"] not in evidence_paths, f"duplicate evidence path: {record['path']}")
        validate_file_binding(root, {key: record[key] for key in ("path", "sha256", "bytes")}, f"evidence[{index}]")
        evidence_records[evidence_id] = record
        evidence_paths.add(record["path"])
        evidence_id_by_path[record["path"]] = evidence_id

    stages = value["stages"]
    require(isinstance(stages, list) and len(stages) == len(STAGE_ORDER), "stage cardinality")
    first_failure: str | None = None
    for index, (stage, expected) in enumerate(zip(stages, STAGE_ORDER)):
        expected_id, expected_layer, expected_command = expected
        required_keys = {"id", "layer", "command", "started_monotonic_ns", "ended_monotonic_ns", "exit_status", "result", "evidence_ids"}
        require(isinstance(stage, dict) and frozenset(stage) in {frozenset(required_keys), frozenset(required_keys | {"blocked_by"})}, f"stage[{index}] contract")
        require((stage["id"], stage["layer"], stage["command"]) == expected, f"stage[{index}] identity/order")
        require(isinstance(stage["started_monotonic_ns"], int) and isinstance(stage["ended_monotonic_ns"], int) and stage["ended_monotonic_ns"] >= stage["started_monotonic_ns"], f"stage[{index}] timing")
        require(isinstance(stage["exit_status"], int) and 0 <= stage["exit_status"] <= 255, f"stage[{index}] exit")
        require(isinstance(stage["evidence_ids"], list) and stage["evidence_ids"] and len(stage["evidence_ids"]) == len(set(stage["evidence_ids"])) and all(item in evidence_records for item in stage["evidence_ids"]), f"stage[{index}] evidence")
        if first_failure is None and stage["result"] == "FAIL":
            require(stage["exit_status"] != 0 and "blocked_by" not in stage, f"stage[{index}] failed status")
            first_failure = stage["id"]
        elif first_failure is None:
            require(stage["result"] == "PASS" and stage["exit_status"] == 0 and "blocked_by" not in stage, f"stage[{index}] pass before first failure")
        else:
            require(stage["result"] == "BLOCKED" and stage["exit_status"] == 125 and stage.get("blocked_by") == first_failure, f"stage[{index}] downstream block semantics")
    failure_target = None
    if first_failure is not None:
        failure_target = next(command.removeprefix("make ") for stage_id, _, command in STAGE_ORDER if stage_id == first_failure)
    for index, stage in enumerate(stages):
        target = stage["command"].removeprefix("make ")
        evidence_target = failure_target if stage["result"] == "BLOCKED" else target
        expected_paths = {f"out/logs/g008-stage-{evidence_target}.log"}
        if stage["result"] == "PASS" and stage["id"] in REPORT_PATHS:
            expected_paths.add(REPORT_PATHS[stage["id"]])
        actual_paths = {evidence_records[evidence_id]["path"] for evidence_id in stage["evidence_ids"]}
        require(actual_paths == expected_paths, f"stage[{index}] exact evidence mapping")

    tests = value["tests"]
    require(isinstance(tests, list), "tests array")
    test_records: dict[str, dict[str, Any]] = {}
    for index, record in enumerate(tests):
        required_keys = {"id", "mandatory", "result", "verification_level", "evidence_ids"}
        optional_keys = {"skip_reason", "blocked_by"}
        require(isinstance(record, dict) and required_keys <= set(record) and set(record) <= required_keys | optional_keys, f"test[{index}] contract")
        test_id = record["id"]
        require(test_id in TEST_IDS and test_id not in test_records, f"test[{index}] id")
        require(record["mandatory"] is (test_id != "CP-009"), f"test[{index}] mandatory policy")
        require(record["result"] in {"PASS", "FAIL", "SKIP", "BLOCKED"}, f"test[{index}] result")
        require(record["verification_level"] in {"static", "unit", "integration", "actual", "policy-static", "rehearsal", "composite"}, f"test[{index}] verification level")
        require(isinstance(record["evidence_ids"], list) and record["evidence_ids"] and len(record["evidence_ids"]) == len(set(record["evidence_ids"])) and all(item in evidence_records for item in record["evidence_ids"]), f"test[{index}] evidence")
        if record["result"] == "SKIP":
            require(test_id == "CP-009" and isinstance(record.get("skip_reason"), str) and record["skip_reason"], "optional skip contract")
        else:
            require("skip_reason" not in record, f"test[{index}] unexpected skip reason")
        if record["result"] == "BLOCKED":
            require(isinstance(record.get("blocked_by"), str), f"test[{index}] blocked_by")
        else:
            require("blocked_by" not in record, f"test[{index}] unexpected blocked_by")
        test_records[test_id] = record
    require(set(test_records) == TEST_IDS, f"test ID set mismatch missing={sorted(TEST_IDS - set(test_records))} extra={sorted(set(test_records) - TEST_IDS)}")
    require(test_records["NG-008"]["verification_level"] == "policy-static", "NG-008 no-install claim must be policy/static")
    stage_records = {stage["id"]: stage for stage in stages}
    image_passed = stage_records["STAGE-image"]["result"] == "PASS"
    vm_passed = stage_records["STAGE-vm"]["result"] == "PASS"
    require((artifact_manifest_binding["status"] == "PRODUCED") is image_passed and (base["status"] == "PRODUCED") is image_passed, "image output production status/stage provenance")
    require((runner["status"] == "PRODUCED") is vm_passed, "runner production status/STAGE-vm provenance")
    if image_passed:
        require(artifact_manifest_binding["path"] == "out/artifacts/0.1.0-dev/artifact-manifest.json" and base["path"] == "out/artifacts/0.1.0-dev/osq-0.1.0-dev-arm64.raw", "image output fixed paths")
    if vm_passed:
        require(runner["path"] == "out/bin/osq-vm", "runner fixed evidence path")
    for test_id, record in test_records.items():
        owner, expected_level = TEST_POLICY[test_id]
        require(record["verification_level"] == expected_level, f"{test_id} verification level does not match its owner")
        owner_result = stage_records[owner]["result"]
        if owner_result == "PASS":
            require(record["result"] == "PASS" or (test_id == "CP-009" and record["result"] == "SKIP"), f"{test_id} result does not match passing owner")
        elif owner_result == "FAIL":
            require(record["result"] == "FAIL", f"{test_id} result does not match failed owner")
        else:
            require(record["result"] == "BLOCKED" and record.get("blocked_by") == first_failure, f"{test_id} downstream block semantics")
        expected_evidence = set(stage_records[owner]["evidence_ids"])
        if stage_records["STAGE-performance"]["result"] == "PASS" and test_id in {"VM-002", "VM-003", "VM-010"}:
            expected_evidence.update(stage_records["STAGE-performance"]["evidence_ids"])
        if stage_records["STAGE-compat"]["result"] == "PASS" and test_id.startswith("CP-"):
            expected_evidence.update({
                evidence_id_by_path["out/logs/g007-compatibility-serial.log"],
                evidence_id_by_path["out/reports/g007-compatibility-run.json"],
            })
        if stage_records["STAGE-negative"]["result"] == "PASS" and test_id == "NG-008":
            expected_evidence.add(evidence_id_by_path["out/logs/g007-rosetta-install-api.log"])
        require(set(record["evidence_ids"]) == expected_evidence, f"{test_id} exact evidence mapping")

    acceptance = value["acceptance_criteria"]
    require(isinstance(acceptance, list) and len(acceptance) == 21, "AC cardinality")
    for index, (record, (expected_id, expected_tests)) in enumerate(zip(acceptance, AC_MAP.items())):
        require(isinstance(record, dict) and set(record) == {"id", "result", "test_ids", "evidence_ids"}, f"AC[{index}] contract")
        require(record["id"] == expected_id and tuple(record["test_ids"]) == expected_tests, f"{expected_id} exact test mapping")
        expected_evidence = sorted({evidence_id for test_id in expected_tests for evidence_id in test_records[test_id]["evidence_ids"]})
        require(record["evidence_ids"] == expected_evidence, f"{expected_id} exact evidence mapping")
        require(record["result"] == derived_ac_result(test_records, expected_tests), f"{expected_id} derived result")

    all_mandatory_pass = all(record["result"] == "PASS" for record in test_records.values() if record["mandatory"])
    all_ac_pass = all(record["result"] == "PASS" for record in acceptance)
    all_stages_pass = all(stage["result"] == "PASS" for stage in stages)
    expected_overall = "PASS" if all_mandatory_pass and all_ac_pass and all_stages_pass else "FAIL"
    require(value["overall_result"] == expected_overall, "overall result is not derived from mandatory tests, ACs, and stages")
    if root is not None:
        validate_passed_owner_reports(root, stage_records, bindings, runner, source)
    if value["overall_result"] == "PASS":
        require(verification["result"] == "MATCHED", "PASS summary requires an unchanged source tree")
        require(REQUIRED_PASS_EVIDENCE_PATHS <= evidence_paths, "G007 serial/run-report/no-install policy evidence is not separately bound")
        require(first_failure is None, "PASS summary contains a failed stage")
        actual_arch = subprocess.check_output(["/usr/bin/uname", "-m"], text=True).strip()
        actual_version = subprocess.check_output(["/usr/bin/sw_vers", "-productVersion"], text=True).strip()
        actual_build = subprocess.check_output(["/usr/bin/sw_vers", "-buildVersion"], text=True).strip()
        require((actual_arch, actual_version, actual_build) == (environment["host_architecture"], environment["host_os_version"], environment["host_os_build"]), "summary host identity is not current")
        expected_version = os.environ.get("OSQ_EXPECTED_MACOS")
        major = actual_version.split(".", 1)[0]
        require(actual_arch == "arm64" and (actual_version == expected_version if expected_version
                else major.isdigit() and int(major) >= 26), "reference host contract mismatch")
    else:
        require(first_failure is not None, "FAIL summary must retain the first failed stage")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("summary", type=pathlib.Path)
    parser.add_argument("--repo-root", type=pathlib.Path, default=pathlib.Path(__file__).resolve().parents[2])
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    try:
        path = args.summary
        require(path.is_file() and not path.is_symlink(), "summary must be a regular non-symlink file")
        value = load_json(path)
        validate(value, args.repo_root.resolve())
        print(f"OSQ: test-summary semantic validation PASS ({value['overall_result']})")
        return 0
    except (OSError, json.JSONDecodeError, SummaryError, KeyError, TypeError) as error:
        print(f"OSQ_E_TEST_SUMMARY: {error}", file=sys.stderr)
        return 65


if __name__ == "__main__":
    raise SystemExit(main())
