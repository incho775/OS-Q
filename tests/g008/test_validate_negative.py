#!/usr/bin/env python3
from __future__ import annotations

import copy
import importlib.util
import pathlib
import tempfile


ROOT = pathlib.Path(__file__).resolve().parents[2]
path = ROOT / "tests/g008/validate_negative.py"
spec = importlib.util.spec_from_file_location("negative_validator", path)
assert spec is not None and spec.loader is not None
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


def must_fail(label, operation):
    try:
        operation()
    except module.NegativeError:
        return
    raise AssertionError(f"negative fixture passed: {label}")


paths = sorted(module.SUPPORTING_PATHS)
logs = [{"path": item, "sha256": "a" * 64, "bytes": 1} for item in paths]
tests = []
for index in range(1, 13):
    level = "actual"
    injected = True
    if index == 7:
        level = "actual"
    if index == 8:
        level, injected = "policy-static", False
    if index == 12:
        level = "composite"
    test_id = f"NG-{index:03d}"
    tests.append({"id": test_id, "result": "PASS", "coverage_level": level, "fault_injected": injected, "evidence_paths": sorted(module.TEST_EVIDENCE[test_id])})
value = {
    "schema_version": 1,
    "document_kind": "g008-negative-evidence",
    "overall_result": "PASS",
    "source_tree": {"manifest_path": "out/reports/g008-negative-source-tree.json", "source_tree_sha256": "b" * 64, "file_count": 1},
    "bindings": {"artifact_manifest_path": "out/artifacts/0.1.0-dev/artifact-manifest.json", "artifact_manifest_sha256": "c" * 64, "base_path": "out/artifacts/0.1.0-dev/osq-0.1.0-dev-arm64.raw", "base_sha256_before": "d" * 64, "base_sha256_after": "d" * 64, "base_mode": "0444", "runner_path": module.expected_runner_path(), "runner_sha256": "e" * 64},
    "tests": tests,
    "supporting_logs": logs,
}
module.validate(value)
hostile = copy.deepcopy(value)
hostile["bindings"]["runner_path"] = "vm-runner/.build/release/osq-vm"
must_fail("SwiftPM release symlink alias", lambda: module.validate(hostile))
with tempfile.TemporaryDirectory(prefix="osq-negative-root-aware-") as directory:
    root = pathlib.Path(directory)
    evidence_file = root / "out/logs/evidence.log"
    evidence_file.parent.mkdir(parents=True)
    evidence_file.write_text("bound\n", encoding="utf-8")
    assert module.safe_file(root, "out/logs/evidence.log") == evidence_file
    symlink = root / "out/logs/symlink.log"
    symlink.symlink_to(evidence_file)
    must_fail("root-aware symlink binding", lambda: module.safe_file(root, "out/logs/symlink.log"))
with tempfile.TemporaryDirectory(prefix="osq-negative-compatibility-") as directory:
    root = pathlib.Path(directory)
    validator = root / "tests/compatibility/validate_evidence.py"
    validator.parent.mkdir(parents=True)
    validator.write_text(
        "class EvidenceError(ValueError):\n"
        "    pass\n"
        "EXPECTED = ['CP-%03d' % index for index in range(1, 10)] + ['NG-008']\n"
        "def validate_evidence(document, root):\n"
        "    ids = [row.get('id') for row in document.get('tests', []) if isinstance(row, dict)]\n"
        "    if ids != EXPECTED:\n"
        "        raise EvidenceError('test IDs are missing, duplicated, or unexpected')\n",
        encoding="utf-8",
    )
    forged = {"tests": [{"id": "CP-001"}, {"id": "CP-001"}, {"id": "UNEXPECTED"}]}
    must_fail("NG-008 duplicate compatibility source report", lambda: module.validate_compatibility_report(forged, root))
base_sha = "d" * 64
sigint_log = (
    "signal=SIGINT\nexit_status=130\nstarted_monotonic_ns=1\nended_monotonic_ns=2\n"
    "init_share_residue=0\ndisposable_disk_residue=0\nrunner_process_residue=0\n"
    f"base_sha256_before={base_sha}\nbase_sha256_after={base_sha}\nbase_mode_after=0444\nresult=PASS\n"
)
module.parse_sigint_log(sigint_log, base_sha)
must_fail("SIGINT duplicate log key", lambda: module.parse_sigint_log(sigint_log + "result=PASS\n", base_sha))
must_fail("SIGINT unexpected log key", lambda: module.parse_sigint_log(sigint_log + "extra=value\n", base_sha))
sigint_run = {
    "schema_version": 2, "run_id": "fixture", "login_prompt_ms": 1, "guest_records": [],
    "shutdown_trigger": "signal", "request_stop_issued": True, "forced_stop_issued": False,
    "terminal_stop_reason": "guestDidStop", "shutdown_duration_ms": 1,
}
module.validate_sigint_run(sigint_run)
for label, mutate in (
    ("negative shutdown duration", lambda item: item.update(shutdown_duration_ms=-1)),
    ("missing forced stop", lambda item: item.pop("forced_stop_issued")),
    ("contradictory forced stop", lambda item: item.update(forced_stop_issued=True)),
    ("boolean shutdown duration", lambda item: item.update(shutdown_duration_ms=True)),
):
    hostile_run = copy.deepcopy(sigint_run)
    mutate(hostile_run)
    must_fail(label, lambda item=hostile_run: module.validate_sigint_run(item))
with tempfile.TemporaryDirectory(prefix="osq-negative-sigint-root-") as directory:
    root = pathlib.Path(directory)
    log_path = root / "out/logs/g008-negative-sigint.log"
    run_path = root / "out/reports/g008-negative-sigint-run.json"
    log_path.parent.mkdir(parents=True)
    run_path.parent.mkdir(parents=True)
    log_path.write_text(sigint_log, encoding="utf-8")
    run_path.write_text(__import__("json").dumps(sigint_run) + "\n", encoding="utf-8")
    module.validate_sigint_evidence(root, base_sha)
    hostile_run = copy.deepcopy(sigint_run); hostile_run["shutdown_duration_ms"] = -1
    run_path.write_text(__import__("json").dumps(hostile_run) + "\n", encoding="utf-8")
    must_fail("root-aware negative shutdown duration", lambda: module.validate_sigint_evidence(root, base_sha))
    hostile_run = copy.deepcopy(sigint_run); hostile_run.pop("forced_stop_issued")
    run_path.write_text(__import__("json").dumps(hostile_run) + "\n", encoding="utf-8")
    must_fail("root-aware missing forced-stop field", lambda: module.validate_sigint_evidence(root, base_sha))
    hostile_run = copy.deepcopy(sigint_run); hostile_run["forced_stop_issued"] = True
    run_path.write_text(__import__("json").dumps(hostile_run) + "\n", encoding="utf-8")
    must_fail("root-aware contradictory terminal state", lambda: module.validate_sigint_evidence(root, base_sha))
hostile = copy.deepcopy(value)
hostile["tests"][7]["coverage_level"] = "actual"
hostile["tests"][7]["fault_injected"] = True
must_fail("NG-008 inferred runtime attempt", lambda: module.validate(hostile))
hostile = copy.deepcopy(value)
hostile["bindings"]["base_sha256_after"] = "f" * 64
must_fail("base changed", lambda: module.validate(hostile))
hostile = copy.deepcopy(value)
hostile["tests"][11]["coverage_level"] = "unit"
must_fail("missing actual SIGINT classification", lambda: module.validate(hostile))
hostile = copy.deepcopy(value)
hostile["tests"][6]["evidence_paths"] = sorted(module.TEST_EVIDENCE["NG-006"])
must_fail("NG-007 evidence substitution", lambda: module.validate(hostile))
hostile = copy.deepcopy(value)
hostile["supporting_logs"].pop()
must_fail("missing hashed support", lambda: module.validate(hostile))
must_fail("duplicate JSON key", lambda: __import__("json").loads('{"schema_version":1,"schema_version":1}', object_pairs_hook=module.reject_duplicate_pairs))
print("OSQ: G008 negative evidence hostile tests PASS")
