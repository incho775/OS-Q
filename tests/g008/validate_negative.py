#!/usr/bin/env python3
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import pathlib
import re
import stat
import subprocess
import sys


SUPPORTING_PATHS = frozenset({
    "out/logs/g008-negative-source-tree.log",
    "out/logs/g008-negative-fsd.log",
    "out/logs/g008-negative-test-repo.log",
    "out/logs/g008-negative-test-vm.log",
    "out/logs/g008-negative-test-ssh.log",
    "out/logs/g008-negative-test-compat.log",
    "out/logs/g008-negative-ng007.log",
    "out/logs/g008-negative-ng008.log",
    "out/logs/g008-negative-sigint.log",
    "out/logs/g008-negative-sigint.serial.log",
    "out/reports/g008-negative-sigint-run.json",
    "out/reports/g003-repository-evidence.json",
    "out/reports/g006-ssh-evidence.json",
    "out/reports/g007-compatibility-evidence.json",
    "out/reports/g008-negative-source-tree.json",
    "out/reports/g008-negative-build-input-binding.json",
})
def release_bin_dir() -> str:
    """Release product directory relative to vm-runner, as the installed Swift toolchain
    reports it (.build/arm64-apple-macosx/release before swiftbuild, .build/out/Products/Release after)."""
    package = pathlib.Path(__file__).resolve().parents[2] / "vm-runner"
    output = subprocess.check_output(["swift", "build", "-c", "release", "--show-bin-path"], cwd=package, text=True).strip()
    return pathlib.Path(output).resolve().relative_to(package.resolve()).as_posix()

def expected_runner_path() -> str:
    return f"vm-runner/{release_bin_dir()}/osq-vm"
TEST_EVIDENCE = {
    **{f"NG-{index:03d}": {"out/logs/g008-negative-test-repo.log", "out/reports/g003-repository-evidence.json"} for index in range(1, 6)},
    "NG-006": {"out/logs/g008-negative-test-ssh.log", "out/reports/g006-ssh-evidence.json"},
    "NG-007": {"out/logs/g008-negative-test-vm.log", "out/logs/g008-negative-ng007.log"},
    "NG-008": {"out/logs/g008-negative-test-compat.log", "out/logs/g008-negative-ng008.log", "out/reports/g007-compatibility-evidence.json"},
    "NG-009": {"out/logs/g008-negative-test-ssh.log", "out/reports/g006-ssh-evidence.json"},
    "NG-010": {"out/logs/g008-negative-test-ssh.log", "out/reports/g006-ssh-evidence.json"},
    "NG-011": {"out/logs/g008-negative-test-ssh.log", "out/reports/g006-ssh-evidence.json"},
    "NG-012": {"out/logs/g008-negative-test-ssh.log", "out/reports/g006-ssh-evidence.json", "out/logs/g008-negative-sigint.log", "out/reports/g008-negative-sigint-run.json"},
}
SIGINT_LOG_KEYS = frozenset({
    "signal", "exit_status", "started_monotonic_ns", "ended_monotonic_ns",
    "init_share_residue", "disposable_disk_residue", "runner_process_residue",
    "base_sha256_before", "base_sha256_after", "base_mode_after", "result",
})
SIGINT_RUN_KEYS = frozenset({
    "schema_version", "run_id", "login_prompt_ms", "guest_records", "shutdown_trigger",
    "request_stop_issued", "forced_stop_issued", "terminal_stop_reason", "shutdown_duration_ms",
})


class NegativeError(ValueError):
    pass


def require(condition: bool, message: str) -> None:
    if not condition:
        raise NegativeError(message)


def digest(path: pathlib.Path) -> str:
    value = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            value.update(chunk)
    return value.hexdigest()


def reject_duplicate_pairs(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise NegativeError(f"duplicate JSON key: {key}")
        value[key] = item
    return value


def load_json(path: pathlib.Path):
    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=reject_duplicate_pairs)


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


def validate_compatibility_report(report, root: pathlib.Path) -> None:
    compatibility_path = root / "tests/compatibility/validate_evidence.py"
    compatibility_spec = importlib.util.spec_from_file_location("osq_negative_compatibility_validation", compatibility_path)
    require(compatibility_spec is not None and compatibility_spec.loader is not None, "compatibility validator import")
    compatibility_module = importlib.util.module_from_spec(compatibility_spec)
    compatibility_spec.loader.exec_module(compatibility_module)
    try:
        compatibility_module.validate_evidence(report, root)
    except compatibility_module.EvidenceError as error:
        raise NegativeError(f"NG-008 compatibility evidence semantic validation: {error}") from error


def parse_sigint_log(text: str, expected_base_sha256: str) -> dict[str, str]:
    observations: dict[str, str] = {}
    for index, line in enumerate(text.splitlines(), 1):
        require(line.count("=") == 1, f"SIGINT log line {index} grammar")
        key, item = line.split("=", 1)
        require(key in SIGINT_LOG_KEYS and key not in observations, f"SIGINT log duplicate/unexpected key: {key}")
        observations[key] = item
    require(set(observations) == SIGINT_LOG_KEYS, "SIGINT log exact key set")
    require(observations["signal"] == "SIGINT" and observations["exit_status"] == "130" and observations["result"] == "PASS", "SIGINT result evidence")
    require(all(observations[key] == "0" for key in ("init_share_residue", "disposable_disk_residue", "runner_process_residue")), "SIGINT residue evidence")
    require(re.fullmatch(r"[0-9a-f]{64}", expected_base_sha256) is not None and observations["base_sha256_before"] == expected_base_sha256 == observations["base_sha256_after"] and observations["base_mode_after"] == "0444", "SIGINT base evidence")
    require(re.fullmatch(r"0|[1-9][0-9]*", observations["started_monotonic_ns"]) is not None and re.fullmatch(r"0|[1-9][0-9]*", observations["ended_monotonic_ns"]) is not None, "SIGINT monotonic timing grammar")
    started = int(observations["started_monotonic_ns"])
    ended = int(observations["ended_monotonic_ns"])
    require(started <= ended, "SIGINT monotonic timing")
    return observations


def validate_sigint_run(run) -> None:
    require(isinstance(run, dict) and set(run) == SIGINT_RUN_KEYS, "SIGINT run-report exact contract")
    require(run["schema_version"] == 2 and isinstance(run["run_id"], str) and run["run_id"], "SIGINT run-report identity")
    require((run["login_prompt_ms"] is None or (isinstance(run["login_prompt_ms"], int) and not isinstance(run["login_prompt_ms"], bool) and run["login_prompt_ms"] >= 0)) and isinstance(run["guest_records"], list), "SIGINT observation contract")
    require(run["shutdown_trigger"] == "signal" and run["request_stop_issued"] is True, "SIGINT run-report signal/request state")
    require(type(run["forced_stop_issued"]) is bool and run["terminal_stop_reason"] in {"guestDidStop", "forcedStop"}, "SIGINT terminal state")
    require(run["forced_stop_issued"] is (run["terminal_stop_reason"] == "forcedStop"), "SIGINT forced-stop/terminal consistency")
    duration = run["shutdown_duration_ms"]
    require(isinstance(duration, int) and not isinstance(duration, bool) and 0 <= duration <= 6000, "SIGINT shutdown timing")


def validate_sigint_evidence(root: pathlib.Path, expected_base_sha256: str) -> None:
    log_path = safe_file(root, "out/logs/g008-negative-sigint.log")
    run_path = safe_file(root, "out/reports/g008-negative-sigint-run.json")
    parse_sigint_log(log_path.read_text(encoding="utf-8"), expected_base_sha256)
    validate_sigint_run(load_json(run_path))


def validate(value, root: pathlib.Path | None = None) -> None:
    require(isinstance(value, dict) and set(value) == {"schema_version", "document_kind", "overall_result", "source_tree", "bindings", "tests", "supporting_logs"}, "root contract")
    require(value["schema_version"] == 1 and value["document_kind"] == "g008-negative-evidence" and value["overall_result"] == "PASS", "identity/result")
    source = value["source_tree"]
    require(isinstance(source, dict) and set(source) == {"manifest_path", "source_tree_sha256", "file_count"}, "source binding")
    require(source["manifest_path"] == "out/reports/g008-negative-source-tree.json", "source manifest path")
    bindings = value["bindings"]
    require(isinstance(bindings, dict) and set(bindings) == {"artifact_manifest_path", "artifact_manifest_sha256", "base_path", "base_sha256_before", "base_sha256_after", "base_mode", "runner_path", "runner_sha256"}, "artifact binding")
    require(bindings["artifact_manifest_path"] == "out/artifacts/0.1.0-dev/artifact-manifest.json" and bindings["base_path"] == "out/artifacts/0.1.0-dev/osq-0.1.0-dev-arm64.raw" and bindings["runner_path"] == expected_runner_path(), "artifact binding paths")
    require(bindings["base_sha256_before"] == bindings["base_sha256_after"] and bindings["base_mode"] == "0444", "base immutability")
    tests = value["tests"]
    require(isinstance(tests, list) and [row.get("id") for row in tests] == [f"NG-{index:03d}" for index in range(1, 13)], "NG-001..NG-012 exact order")
    for row in tests:
        require(isinstance(row, dict) and set(row) == {"id", "result", "coverage_level", "fault_injected", "evidence_paths"}, f"{row.get('id')} contract")
        require(row["result"] == "PASS" and row["coverage_level"] in {"actual", "unit", "policy-static", "composite"}, f"{row['id']} result/level")
        require(isinstance(row["fault_injected"], bool) and isinstance(row["evidence_paths"], list) and row["evidence_paths"], f"{row['id']} evidence")
        require(set(row["evidence_paths"]) == TEST_EVIDENCE[row["id"]] and len(row["evidence_paths"]) == len(TEST_EVIDENCE[row["id"]]), f"{row['id']} exact evidence mapping")
    ng007, ng008, ng012 = tests[6], tests[7], tests[11]
    require(ng007["coverage_level"] == "actual" and ng007["fault_injected"], "NG-007 must be actual CLI fault injection")
    require(ng008["coverage_level"] == "policy-static" and not ng008["fault_injected"], "NG-008 no-install must not be described as an observed unavailable branch")
    require(ng012["coverage_level"] == "composite" and ng012["fault_injected"], "NG-012 must include actual signal coverage")
    logs = value["supporting_logs"]
    require(isinstance(logs, list) and logs, "supporting logs")
    paths = []
    for row in logs:
        require(isinstance(row, dict) and set(row) == {"path", "sha256", "bytes"}, "supporting log contract")
        require(isinstance(row["path"], str) and re.fullmatch(r"out/[^\n]+", row["path"]) is not None, "supporting log path")
        require(isinstance(row["sha256"], str) and re.fullmatch(r"[0-9a-f]{64}", row["sha256"]) is not None, "supporting log digest")
        require(isinstance(row["bytes"], int) and row["bytes"] >= 0 and row["path"] not in paths, "supporting log bytes/duplicate")
        paths.append(row["path"])
        if root is not None:
            path = safe_file(root, row["path"])
            require(path.stat().st_size == row["bytes"] and digest(path) == row["sha256"], f"evidence drift: {row['path']}")
    require(set(paths) == SUPPORTING_PATHS, "supporting evidence set")
    all_paths = {path for row in tests for path in row["evidence_paths"]}
    require(all_paths <= set(paths), "test references unhashed evidence")
    require("out/logs/g008-negative-sigint.log" in set(paths) and "out/reports/g008-negative-sigint-run.json" in set(paths), "actual SIGINT evidence missing")
    if root is not None:
        source_path = safe_file(root, source["manifest_path"])
        source_value = load_json(source_path)
        require(source_value.get("source_tree_sha256") == source["source_tree_sha256"] and source_value.get("file_count") == source["file_count"], "source manifest aggregate binding")
        module_path = root / "scripts/test/source-tree.py"
        spec = importlib.util.spec_from_file_location("osq_negative_source", module_path)
        require(spec is not None and spec.loader is not None, "source validator import")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        try:
            module.verify(root, source_value)
        except module.SourceTreeError as error:
            raise NegativeError(f"current source mismatch: {error}") from error
        manifest_path = safe_file(root, bindings["artifact_manifest_path"])
        base_path = safe_file(root, bindings["base_path"])
        runner_path = safe_file(root, bindings["runner_path"])
        require(digest(manifest_path) == bindings["artifact_manifest_sha256"], "manifest digest drift")
        require(digest(base_path) == bindings["base_sha256_before"] and stat.S_IMODE(base_path.stat().st_mode) == 0o444, "base digest/mode drift")
        require(digest(runner_path) == bindings["runner_sha256"], "runner digest drift")
        manifest = load_json(manifest_path)
        base_record = manifest.get("artifacts", {}).get("base_disk", {})
        require(base_record.get("path") == bindings["base_path"] and base_record.get("sha256") == bindings["base_sha256_before"], "manifest/base path and digest binding")
        helper_path = root / "tests/performance/check_build_inputs.py"
        helper_spec = importlib.util.spec_from_file_location("osq_negative_build_inputs", helper_path)
        require(helper_spec is not None and helper_spec.loader is not None, "build input helper import")
        helper = importlib.util.module_from_spec(helper_spec)
        helper_spec.loader.exec_module(helper)
        try:
            current_input = helper.compute_input_digest(root)
        except helper.InputBindingError as error:
            raise NegativeError(f"current build input policy: {error}") from error
        build_binding = load_json(root / "out/reports/g008-negative-build-input-binding.json")
        require(build_binding == {"current_build_input_set_sha256": current_input, "manifest_build_input_set_sha256": current_input, "result": "PASS"} and manifest.get("build_input_set_sha256") == current_input, "current source/artifact build-input binding")
        def report_result(report, test_id):
            record = report.get("tests", {}).get(test_id)
            return record if isinstance(record, str) else record.get("result") if isinstance(record, dict) else None
        repository_report = load_json(root / "out/reports/g003-repository-evidence.json")
        require(all(report_result(repository_report, f"NG-{index:03d}") == "PASS" for index in range(1, 6)), "NG-001..NG-005 source report")
        ssh_report = load_json(root / "out/reports/g006-ssh-evidence.json")
        require(all(report_result(ssh_report, test_id) == "PASS" for test_id in ("NG-006", "NG-009", "NG-010", "NG-011", "NG-012")), "NG-006/009..012 source report")
        compatibility_report = load_json(root / "out/reports/g007-compatibility-evidence.json")
        validate_compatibility_report(compatibility_report, root)
        require(compatibility_report.get("overall_result") == "PASS" and compatibility_report.get("security", {}).get("rosetta_install_api_findings") == 0, "NG-008 compatibility/policy source report")
        require((root / "out/logs/g008-negative-ng007.log").read_text(encoding="utf-8") == "OSQ: NG-007 CLI writable-base preflight PASS\n", "NG-007 actual CLI evidence")
        require((root / "out/logs/g008-negative-ng008.log").read_text(encoding="utf-8") == "coverage=policy-static\nfault_injected=false\nresult=PASS\n", "NG-008 policy evidence")
        fsd_log = (root / "out/logs/g008-negative-fsd.log").read_text(encoding="utf-8")
        require("non_ui_ui_dependency_count=0\nresult=PASS\n" in fsd_log, "FSD isolation evidence")
        validate_sigint_evidence(root, bindings["base_sha256_before"])


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("evidence", type=pathlib.Path)
    parser.add_argument("--repo-root", type=pathlib.Path, default=pathlib.Path(__file__).resolve().parents[2])
    args = parser.parse_args()
    try:
        validate(load_json(args.evidence), args.repo_root.resolve())
        print("OSQ: G008 negative evidence semantic validation PASS")
        return 0
    except (OSError, json.JSONDecodeError, NegativeError, KeyError, TypeError) as error:
        print(f"OSQ_E_NEGATIVE_EVIDENCE: {error}", file=sys.stderr)
        return 65


if __name__ == "__main__":
    raise SystemExit(main())
