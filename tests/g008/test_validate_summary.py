#!/usr/bin/env python3
from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
import pathlib
import shutil
import subprocess
import tempfile


ROOT = pathlib.Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("summary_validator", ROOT / "scripts/test/validate-summary.py")
assert spec is not None and spec.loader is not None
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)

builder_spec = importlib.util.spec_from_file_location("summary_builder", ROOT / "scripts/test/milestone-summary.py")
assert builder_spec is not None and builder_spec.loader is not None
builder_module = importlib.util.module_from_spec(builder_spec)
builder_spec.loader.exec_module(builder_module)

for test_id, result, expected in (
    ("CP-009", "PASS", True),
    ("CP-009", "SKIP", True),
    ("CP-009", "FAIL", False),
    ("CP-001", "SKIP", False),
):
    assert builder_module.passing_test_result(test_id, result) is expected


def must_fail(label, operation):
    try:
        operation()
    except module.SummaryError:
        return
    raise AssertionError(f"hostile summary fixture passed: {label}")


def write_bound_json(root, relative, value):
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, sort_keys=True) + "\n", encoding="utf-8")
    binding = {
        "path": relative,
        "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        "bytes": path.stat().st_size,
    }
    module.validate_file_binding(root, binding, relative)
    return path


def deep_stages(**results):
    return {
        stage_id: {"result": results.get(stage_id, "FAIL")}
        for stage_id in ("STAGE-compat", "STAGE-negative", "STAGE-performance", "STAGE-rehearsal")
    }


def failure_ledger():
    rows = []
    for index, (stage_id, layer, command) in enumerate(module.STAGE_ORDER):
        row = {
            "id": stage_id, "layer": layer, "command": command,
            "started_monotonic_ns": index + 1, "ended_monotonic_ns": index + 2,
            "exit_status": 1 if index == 0 else 125,
            "result": "FAIL" if index == 0 else "BLOCKED",
            "log_target": "test-static",
        }
        if index:
            row["blocked_by"] = "STAGE-static"
        rows.append(row)
    return rows


def isolated_summary_modules(root):
    root = root.resolve()
    source_spec = importlib.util.spec_from_file_location("summary_test_source_tree", ROOT / "scripts/test/source-tree.py")
    assert source_spec is not None and source_spec.loader is not None
    source_module = importlib.util.module_from_spec(source_spec)
    source_spec.loader.exec_module(source_module)
    source_module.copy_from_manifest(ROOT, root, source_module.build_manifest(ROOT))
    milestone_spec = importlib.util.spec_from_file_location("summary_test_builder", ROOT / "scripts/test/milestone-summary.py")
    assert milestone_spec is not None and milestone_spec.loader is not None
    milestone = importlib.util.module_from_spec(milestone_spec)
    milestone_spec.loader.exec_module(milestone)
    milestone.ROOT = root
    milestone.REPORTS = root / "out/reports"
    milestone.LOGS = root / "out/logs"
    milestone.SUMMARY = milestone.REPORTS / "test-summary.json"
    milestone.SOURCE_MANIFEST = milestone.REPORTS / "g008-source-tree.json"
    milestone.LOGS.mkdir(parents=True)
    (milestone.LOGS / "g008-stage-test-static.log").write_text("fixture failure\n", encoding="utf-8")
    return milestone


evidence_id = "EV-FAILURE"
tests = {}
for test_id in sorted(module.TEST_IDS):
    owner, level = module.TEST_POLICY[test_id]
    result = "FAIL" if owner == "STAGE-static" else "BLOCKED"
    record = {
        "id": test_id,
        "mandatory": test_id != "CP-009",
        "result": result,
        "verification_level": level,
        "evidence_ids": [evidence_id],
    }
    if result == "BLOCKED":
        record["blocked_by"] = "STAGE-static"
    tests[test_id] = record

stages = []
for index, (stage_id, layer, command) in enumerate(module.STAGE_ORDER):
    stage = {
        "id": stage_id,
        "layer": layer,
        "command": command,
        "started_monotonic_ns": index + 1,
        "ended_monotonic_ns": index + 2,
        "exit_status": 1 if index == 0 else 125,
        "result": "FAIL" if index == 0 else "BLOCKED",
        "evidence_ids": [evidence_id],
    }
    if index:
        stage["blocked_by"] = "STAGE-static"
    stages.append(stage)

acceptance = []
for ac_id, test_ids in module.AC_MAP.items():
    acceptance.append({
        "id": ac_id,
        "result": module.derived_ac_result(tests, test_ids),
        "test_ids": list(test_ids),
        "evidence_ids": [evidence_id],
    })

value = {
    "schema_version": 1,
    "document_kind": "milestone-test-summary",
    "generated_at_utc": "2026-07-21T00:00:00Z",
    "overall_result": "FAIL",
    "environment": {
        "product": "OS-Q",
        "version": "0.1.0-dev",
        "architecture": "arm64",
        "host_architecture": "arm64",
        "host_os": "macOS",
        "host_os_version": "26.5.2",
        "host_os_build": "fixture",
    },
    "source_tree": {
        "manifest": {"path": "out/reports/g008-source-tree.json", "sha256": "a" * 64, "bytes": 1},
        "source_tree_sha256": "b" * 64,
        "file_count": 1,
        "workspace_head_state": "seeded-from-explicit-manifest",
        "verification": {"result": "MATCHED", "current_source_tree_sha256": "b" * 64, "current_file_count": 1},
    },
    "bindings": {
        "artifact_manifest": {"status": "NOT_PRODUCED"},
        "base_disk": {"status": "NOT_PRODUCED"},
        "runner": {"status": "NOT_PRODUCED"},
    },
    "stages": stages,
    "evidence": [{"id": evidence_id, "kind": "log", "path": "out/logs/g008-stage-test-static.log", "sha256": "f" * 64, "bytes": 1}],
    "tests": [tests[test_id] for test_id in sorted(tests)],
    "acceptance_criteria": acceptance,
}

module.validate(value)
with tempfile.TemporaryDirectory(prefix="osq-summary-root-aware-") as directory:
    root = pathlib.Path(directory)
    evidence_file = root / "out/logs/evidence.log"
    evidence_file.parent.mkdir(parents=True)
    evidence_file.write_text("bound\n", encoding="utf-8")
    assert module.safe_file(root, "out/logs/evidence.log") == evidence_file
    symlink = root / "out/logs/symlink.log"
    symlink.symlink_to(evidence_file)
    must_fail("root-aware symlink binding", lambda: module.safe_file(root, "out/logs/symlink.log"))

with tempfile.TemporaryDirectory(prefix="osq-summary-owner-reports-") as directory:
    root = pathlib.Path(directory)
    bindings = {"artifact_manifest": {"sha256": "a" * 64}}
    runner = {"path": "out/bin/osq-vm", "sha256": "b" * 64, "build_id": "fixture"}
    source = {"source_tree_sha256": "c" * 64, "file_count": 1}

    negative_validator = root / "tests/g008/validate_negative.py"
    negative_validator.parent.mkdir(parents=True)
    shutil.copyfile(ROOT / "tests/g008/validate_negative.py", negative_validator)
    write_bound_json(root, "out/reports/g008-negative-evidence.json", {})
    must_fail(
        "negative PASS followed by performance FAIL forged report",
        lambda: module.validate_passed_owner_reports(
            root,
            deep_stages(**{"STAGE-negative": "PASS", "STAGE-performance": "FAIL"}),
            bindings, runner, source,
        ),
    )

    write_bound_json(root, "out/reports/metrics.json", {})
    must_fail(
        "performance PASS followed by rehearsal FAIL forged report",
        lambda: module.validate_passed_owner_reports(
            root,
            deep_stages(**{"STAGE-performance": "PASS", "STAGE-rehearsal": "FAIL"}),
            bindings, runner, source,
        ),
    )

    rehearsal_validator = root / "tests/g008/validate_rehearsal.py"
    rehearsal_validator.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(ROOT / "tests/g008/validate_rehearsal.py", rehearsal_validator)
    write_bound_json(root, "out/reports/g008-rehearsal-evidence.json", {})
    must_fail(
        "rehearsal PASS forged report",
        lambda: module.validate_passed_owner_reports(
            root, deep_stages(**{"STAGE-rehearsal": "PASS"}), bindings, runner, source,
        ),
    )

    compatibility_validator = root / "tests/compatibility/validate_evidence.py"
    compatibility_validator.parent.mkdir(parents=True)
    compatibility_validator.write_text(
        "class EvidenceError(ValueError):\n"
        "    pass\n"
        "EXPECTED = ['CP-%03d' % index for index in range(1, 10)] + ['NG-008']\n"
        "def validate_evidence(document, root):\n"
        "    ids = [row.get('id') for row in document.get('tests', []) if isinstance(row, dict)]\n"
        "    if ids != EXPECTED:\n"
        "        raise EvidenceError('test IDs are missing, duplicated, or unexpected')\n",
        encoding="utf-8",
    )
    forged_compatibility = {
        "overall_result": "PASS",
        "tests": [{"id": "CP-001", "result": "PASS"}, {"id": "CP-001", "result": "FAIL"}, {"id": "UNEXPECTED", "result": "PASS"}],
    }
    write_bound_json(root, "out/reports/g007-compatibility-evidence.json", forged_compatibility)
    must_fail(
        "compatibility duplicate first-match and unexpected ID",
        lambda: module.validate_passed_owner_reports(
            root, deep_stages(**{"STAGE-compat": "PASS"}), bindings, runner, source,
        ),
    )

    module.validate_passed_owner_reports(root, deep_stages(), bindings, runner, source)

with tempfile.TemporaryDirectory(prefix="osq-summary-clean-failure-") as directory:
    isolated_root = pathlib.Path(directory)
    milestone = isolated_summary_modules(isolated_root)
    clean_failure = milestone.build_summary(failure_ledger())
    assert clean_failure["bindings"] == {
        "artifact_manifest": {"status": "NOT_PRODUCED"},
        "base_disk": {"status": "NOT_PRODUCED"},
        "runner": {"status": "NOT_PRODUCED"},
    }
    assert clean_failure["source_tree"]["verification"]["result"] == "MATCHED"
    assert clean_failure["stages"][0]["result"] == "FAIL" and all(row["result"] == "BLOCKED" for row in clean_failure["stages"][1:])
    module.validate(clean_failure, isolated_root)
    original_digest = clean_failure["source_tree"]["source_tree_sha256"]
    readme = isolated_root / "README.md"
    original_readme = readme.read_bytes()
    readme.write_bytes(original_readme + b"\nsource drift fixture\n")
    drift_failure = milestone.build_summary(failure_ledger())
    assert drift_failure["source_tree"]["source_tree_sha256"] == original_digest
    assert drift_failure["source_tree"]["verification"]["result"] == "DRIFTED"
    module.validate(drift_failure, isolated_root)
    readme.write_bytes(original_readme)
    must_fail("transient/forged source drift claim", lambda: module.validate(drift_failure, isolated_root))

with tempfile.TemporaryDirectory(prefix="osq-summary-git-state-") as directory:
    git_root = pathlib.Path(directory)
    milestone = isolated_summary_modules(git_root)
    subprocess.run(["/usr/bin/git", "init", "-q"], cwd=git_root, check=True)
    untracked = milestone.build_summary(failure_ledger())
    assert untracked["source_tree"]["workspace_head_state"] == "seeded-from-explicit-manifest"
    module.validate(untracked, git_root)
    subprocess.run(["/usr/bin/git", "config", "user.name", "OS-Q Fixture"], cwd=git_root, check=True)
    subprocess.run(["/usr/bin/git", "config", "user.email", "fixture@os-q.invalid"], cwd=git_root, check=True)
    subprocess.run(["/usr/bin/git", "add", "--all"], cwd=git_root, check=True)
    subprocess.run(["/usr/bin/git", "commit", "-q", "-m", "fixture"], cwd=git_root, check=True)
    tracked = milestone.build_summary(failure_ledger())
    assert tracked["source_tree"]["workspace_head_state"] == "normal-commit"
    module.validate(tracked, git_root)
    forged_state = copy.deepcopy(tracked)
    forged_state["source_tree"]["workspace_head_state"] = "seeded-from-explicit-manifest"
    must_fail("forged workspace head state", lambda: module.validate(forged_state, git_root))

hostile = copy.deepcopy(value)
hostile["tests"].append(copy.deepcopy(hostile["tests"][0]))
must_fail("duplicate test ID", lambda: module.validate(hostile))

hostile = copy.deepcopy(value)
hostile["acceptance_criteria"][0]["test_ids"] = ["ST-001"]
must_fail("changed AC mapping", lambda: module.validate(hostile))

hostile = copy.deepcopy(value)
hostile["overall_result"] = "PASS"
must_fail("self-asserted PASS", lambda: module.validate(hostile))

hostile = copy.deepcopy(value)
hostile["bindings"]["runner"] = {"status": "PRODUCED", "path": "out/bin/osq-vm", "sha256": "e" * 64, "bytes": 1, "build_id": "osq-vm-swift-2"}
must_fail("stale runner presented before STAGE-vm", lambda: module.validate(hostile))

hostile = copy.deepcopy(value)
hostile["source_tree"]["verification"] = {"result": "DRIFTED", "current_source_tree_sha256": "b" * 64, "current_file_count": 1, "error": "forged"}
must_fail("rootless forged source drift aggregate", lambda: module.validate(hostile))

hostile = copy.deepcopy(value)
del hostile["stages"][1]["blocked_by"]
must_fail("downstream stage without blocker", lambda: module.validate(hostile))

must_fail(
    "duplicate JSON key",
    lambda: json.loads('{"schema_version":1,"schema_version":1}', object_pairs_hook=module.reject_duplicate_pairs),
)

print("OSQ: G008 summary failure-ledger and hostile tests PASS")
