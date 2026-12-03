#!/usr/bin/env python3
"""Run the ordered OS-Q QA pipeline and always emit its evidence index."""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import importlib.util
import json
import os
import pathlib
import re
import shutil
import stat
import subprocess
import sys
import time
from typing import Any, Iterable


ROOT = pathlib.Path(__file__).resolve().parents[2]
REPORTS = ROOT / "out/reports"
LOGS = ROOT / "out/logs"
SUMMARY = REPORTS / "test-summary.json"
SOURCE_MANIFEST = REPORTS / "g008-source-tree.json"
STAGE_DEFINITIONS = (
    ("STAGE-static", "L0", "test-static"),
    ("STAGE-ui", "L0", "ui-test"),
    ("STAGE-builder", "L1", "test-builder"),
    ("STAGE-repo", "L2", "test-repo"),
    ("STAGE-image", "L2", "test-image"),
    ("STAGE-vm", "L3", "test-vm"),
    ("STAGE-ssh", "L3", "test-ssh"),
    ("STAGE-compat", "L4", "test-compat"),
    ("STAGE-negative", "L5", "test-negative"),
    ("STAGE-performance", "L6", "test-performance"),
    ("STAGE-rehearsal", "L7", "test-rehearsal"),
)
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


class BuildError(RuntimeError):
    pass


def load_validator():
    path = ROOT / "scripts/test/validate-summary.py"
    spec = importlib.util.spec_from_file_location("osq_summary_validator", path)
    if spec is None or spec.loader is None:
        raise BuildError("cannot import semantic summary validator")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


VALIDATOR = load_validator()
if TEST_ASSIGNMENTS != VALIDATOR.TEST_ASSIGNMENTS:
    raise BuildError("summary builder test ownership drifted from semantic validator")


def sha256_file(path: pathlib.Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def relative(path: pathlib.Path) -> str:
    return path.resolve().relative_to(ROOT).as_posix()


def read_json(relative_path: str) -> dict[str, Any]:
    path = ROOT / relative_path
    if not path.is_file() or path.is_symlink():
        raise BuildError(f"required report is missing or a symlink: {relative_path}")
    try:
        value = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=VALIDATOR.reject_duplicate_pairs)
    except (json.JSONDecodeError, VALIDATOR.SummaryError) as error:
        raise BuildError(f"invalid report JSON {relative_path}: {error}") from error
    if not isinstance(value, dict):
        raise BuildError(f"report root must be an object: {relative_path}")
    return value


def report_test_result(report: dict[str, Any], test_id: str) -> str | None:
    tests = report.get("tests")
    if isinstance(tests, dict):
        result = tests.get(test_id)
        if isinstance(result, str):
            return result
        if isinstance(result, dict) and isinstance(result.get("result"), str):
            return result["result"]
    if isinstance(tests, list):
        for record in tests:
            if isinstance(record, dict) and record.get("id") == test_id and isinstance(record.get("result"), str):
                return record["result"]
    return None


def passing_test_result(test_id: str, result: str | None) -> bool:
    return result == "PASS" or (test_id == "CP-009" and result == "SKIP")


def validate_compatibility_report(report: dict[str, Any]) -> None:
    module_path = ROOT / "tests/compatibility/validate_evidence.py"
    spec = importlib.util.spec_from_file_location("osq_milestone_compatibility_validation", module_path)
    if spec is None or spec.loader is None:
        raise BuildError("cannot import compatibility evidence validator")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    try:
        module.validate_evidence(report, ROOT)
    except module.EvidenceError as error:
        raise BuildError(f"compatibility evidence semantic validation: {error}") from error


def require_report_pass(stage_id: str, test_ids: Iterable[str]) -> None:
    report_path = REPORT_PATHS.get(stage_id)
    if report_path is None:
        return
    report = read_json(report_path)
    overall = report.get("overall_result", report.get("result"))
    if overall != "PASS" and stage_id not in {"STAGE-builder"}:
        raise BuildError(f"{report_path}: report is not PASS")
    if stage_id == "STAGE-builder":
        commands = report.get("verification_commands", [])
        if not any(isinstance(row, dict) and row.get("command") == "make test-builder" and row.get("exit_status") == 0 for row in commands):
            raise BuildError("builder evidence lacks a passing make test-builder record")
        return
    if stage_id == "STAGE-compat":
        validate_compatibility_report(report)
        records = {record["id"]: record["result"] for record in report["tests"]}
        for test_id in test_ids:
            if not passing_test_result(test_id, records[test_id]):
                raise BuildError(f"{report_path}: {test_id} is not evidenced PASS")
        return
    for test_id in test_ids:
        if stage_id in {"STAGE-image", "STAGE-repo", "STAGE-ssh", "STAGE-negative", "STAGE-performance", "STAGE-rehearsal"}:
            result = report_test_result(report, test_id)
            if not passing_test_result(test_id, result):
                raise BuildError(f"{report_path}: {test_id} is not evidenced PASS")


class EvidenceIndex:
    def __init__(self) -> None:
        self.by_path: dict[str, dict[str, Any]] = {}
        self.ids: set[str] = set()

    def add(self, relative_path: str, kind: str) -> str:
        if relative_path in self.by_path:
            return str(self.by_path[relative_path]["id"])
        path = ROOT / relative_path
        if not path.is_file() or path.is_symlink():
            raise BuildError(f"evidence must be a regular non-symlink file: {relative_path}")
        stem = re.sub(r"[^A-Z0-9]+", "-", pathlib.PurePosixPath(relative_path).name.upper()).strip("-") or "FILE"
        candidate = f"EV-{stem}"
        suffix = 2
        while candidate in self.ids:
            candidate = f"EV-{stem}-{suffix}"
            suffix += 1
        record = {
            "id": candidate,
            "kind": kind,
            "path": relative_path,
            "sha256": sha256_file(path),
            "bytes": path.stat().st_size,
        }
        self.by_path[relative_path] = record
        self.ids.add(candidate)
        return candidate

    def records(self) -> list[dict[str, Any]]:
        return sorted(self.by_path.values(), key=lambda record: str(record["id"]))


def stage_log_path(target: str) -> pathlib.Path:
    return LOGS / f"g008-stage-{target}.log"


def run_stage(target: str, environment: dict[str, str]) -> tuple[int, int, int]:
    log_path = stage_log_path(target)
    log_path.parent.mkdir(parents=True, exist_ok=True)
    started = time.monotonic_ns()
    with log_path.open("wb") as log:
        process = subprocess.Popen(
            ["/usr/bin/make", target], cwd=ROOT, env=environment,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        )
        assert process.stdout is not None
        for chunk in iter(lambda: process.stdout.read(8192), b""):
            log.write(chunk)
            sys.stdout.buffer.write(chunk)
            sys.stdout.buffer.flush()
        raw_status = process.wait()
        status = 128 + (-raw_status) if raw_status < 0 else min(raw_status, 255)
    ended = time.monotonic_ns()
    return started, ended, status


def run_pipeline() -> tuple[list[dict[str, Any]], int]:
    create_source_manifest()
    stages: list[dict[str, Any]] = []
    first_failure: str | None = None
    failure_status = 0
    failure_evidence_target: str | None = None
    environment = dict(os.environ)
    for stage_id, layer, target in STAGE_DEFINITIONS:
        if first_failure is not None:
            now = time.monotonic_ns()
            stages.append({
                "id": stage_id, "layer": layer, "command": f"make {target}",
                "started_monotonic_ns": now, "ended_monotonic_ns": now,
                "exit_status": 125, "result": "BLOCKED", "blocked_by": first_failure,
                "log_target": failure_evidence_target,
            })
            continue
        stage_environment = dict(environment)
        if target == "test-negative":
            stage_environment["OSQ_G008_REUSE_FRESH"] = "1"
        started, ended, status = run_stage(target, stage_environment)
        source_check = subprocess.run(
            [sys.executable, str(ROOT / "scripts/test/source-tree.py"), "verify", "--root", str(ROOT), "--manifest", str(SOURCE_MANIFEST)],
            cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        )
        with stage_log_path(target).open("a", encoding="utf-8") as log:
            log.write(source_check.stdout)
        if source_check.returncode != 0 and status == 0:
            status = source_check.returncode
        result = "PASS" if status == 0 else "FAIL"
        stages.append({
            "id": stage_id, "layer": layer, "command": f"make {target}",
            "started_monotonic_ns": started, "ended_monotonic_ns": ended,
            "exit_status": status, "result": result, "log_target": target,
        })
        if status != 0:
            first_failure = stage_id
            failure_status = status
            failure_evidence_target = target
    return stages, failure_status


def copy_runner() -> pathlib.Path:
    candidates = (ROOT / "vm-runner/.build/release/osq-vm", ROOT / "vm-runner/.build/arm64-apple-macosx/release/osq-vm")
    source = next((path for path in candidates if path.is_file() and not path.is_symlink()), None)
    if source is None:
        raise BuildError("release osq-vm binary is missing")
    if not os.access(source, os.X_OK) or b"osq-vm-swift-2" not in source.read_bytes():
        raise BuildError("release osq-vm binary is not executable or lacks the fixed build identity")
    destination = ROOT / "out/bin/osq-vm"
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.with_name(".osq-vm.tmp")
    shutil.copyfile(source, temporary)
    os.chmod(temporary, 0o755)
    os.replace(temporary, destination)
    return destination


def source_tree_module():
    path = ROOT / "scripts/test/source-tree.py"
    spec = importlib.util.spec_from_file_location("osq_milestone_source_tree", path)
    if spec is None or spec.loader is None:
        raise BuildError("cannot import source tree implementation")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def source_verification(source_manifest: dict[str, Any]) -> dict[str, Any]:
    module = source_tree_module()
    try:
        current = module.build_manifest(ROOT)
    except module.SourceTreeError as error:
        return {
            "result": "DRIFTED", "current_source_tree_sha256": None,
            "current_file_count": None, "error": str(error),
        }
    if current == source_manifest:
        return {
            "result": "MATCHED",
            "current_source_tree_sha256": current["source_tree_sha256"],
            "current_file_count": current["file_count"],
        }
    return {
        "result": "DRIFTED",
        "current_source_tree_sha256": current["source_tree_sha256"],
        "current_file_count": current["file_count"],
        "error": (
            f"source tree mismatch: expected {source_manifest.get('source_tree_sha256')}, "
            f"got {current.get('source_tree_sha256')}"
        ),
    }


def create_source_manifest() -> dict[str, Any]:
    subprocess.run(
        [sys.executable, str(ROOT / "scripts/test/source-tree.py"), "snapshot", "--root", str(ROOT), "--output", str(SOURCE_MANIFEST)],
        cwd=ROOT, check=True, stdout=subprocess.DEVNULL,
    )
    return read_json(relative(SOURCE_MANIFEST))


def workspace_head_state(source_manifest: dict[str, Any]) -> str:
    tracked = subprocess.run(
        ["/usr/bin/git", "ls-files", "-z"], cwd=ROOT,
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
        cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
    )
    return "normal-commit" if status.returncode == 0 and not status.stdout else "seeded-from-explicit-manifest"


def build_summary(stages: list[dict[str, Any]]) -> dict[str, Any]:
    REPORTS.mkdir(parents=True, exist_ok=True)
    LOGS.mkdir(parents=True, exist_ok=True)
    stage_result = {str(stage["id"]): str(stage["result"]) for stage in stages}
    image_produced = stage_result.get("STAGE-image") == "PASS"
    runner_produced = stage_result.get("STAGE-vm") == "PASS"
    runner_path = copy_runner() if runner_produced else None
    if not SOURCE_MANIFEST.is_file() or SOURCE_MANIFEST.is_symlink():
        source_manifest = create_source_manifest()
    else:
        source_manifest = read_json(relative(SOURCE_MANIFEST))
    source_status = source_verification(source_manifest)
    evidence = EvidenceIndex()
    source_evidence = evidence.add(relative(SOURCE_MANIFEST), "source-manifest")

    manifest_path = "out/artifacts/0.1.0-dev/artifact-manifest.json"
    manifest_evidence = None
    runner_evidence = None
    if image_produced:
        manifest = read_json(manifest_path)
        base_info = manifest.get("artifacts", {}).get("base_disk")
        if not isinstance(base_info, dict):
            raise BuildError("artifact manifest base disk binding is missing")
        base_path = ROOT / str(base_info.get("path"))
        if not base_path.is_file() or base_path.is_symlink() or stat.S_IMODE(base_path.stat().st_mode) != 0o444:
            raise BuildError("artifact manifest base disk is missing, a symlink, or not mode 0444")
        manifest_evidence = evidence.add(manifest_path, "artifact")
    else:
        manifest = {}
        base_info = None
        base_path = None
    if runner_path is not None:
        runner_evidence = evidence.add(relative(runner_path), "artifact")

    normalized_stages: list[dict[str, Any]] = []
    stage_evidence: dict[str, list[str]] = {}
    first_failure = next((stage["id"] for stage in stages if stage["result"] == "FAIL"), None)
    for stage in stages:
        stage = dict(stage)
        target = str(stage.pop("log_target"))
        log_id = evidence.add(relative(stage_log_path(target)), "log")
        ids = [log_id]
        report_path = REPORT_PATHS.get(str(stage["id"]))
        if stage["result"] == "PASS" and report_path is not None:
            ids.append(evidence.add(report_path, "report"))
        stage["evidence_ids"] = sorted(set(ids))
        stage_evidence[str(stage["id"])] = stage["evidence_ids"]
        normalized_stages.append(stage)

    # G007 lifecycle evidence is intentionally separate from the compatibility report.
    if all(stage["result"] == "PASS" for stage in normalized_stages):
        evidence.add("out/logs/g007-compatibility-serial.log", "serial")
        evidence.add("out/reports/g007-compatibility-run.json", "run-report")
        evidence.add("out/logs/g007-rosetta-install-api.log", "log")

    tests: dict[str, dict[str, Any]] = {}
    stage_by_id = {stage["id"]: stage for stage in normalized_stages}
    for stage_id, level_groups in TEST_ASSIGNMENTS.items():
        stage = stage_by_id[stage_id]
        all_ids = tuple(test_id for ids in level_groups.values() for test_id in ids)
        if stage["result"] == "PASS":
            require_report_pass(stage_id, all_ids)
        for level, test_ids in level_groups.items():
            for test_id in test_ids:
                if stage["result"] == "PASS":
                    result = "PASS"
                    record: dict[str, Any] = {
                        "id": test_id, "mandatory": test_id != "CP-009", "result": result,
                        "verification_level": level, "evidence_ids": list(stage_evidence[stage_id]),
                    }
                    if test_id == "CP-009":
                        report = read_json(REPORT_PATHS["STAGE-compat"])
                        cp_result = report_test_result(report, test_id)
                        if cp_result == "SKIP":
                            record["result"] = "SKIP"
                            cp = next(row for row in report["tests"] if row["id"] == "CP-009")
                            record["skip_reason"] = str(cp.get("skip_reason", "machine-detected optional capability unavailable"))
                elif stage["result"] == "FAIL":
                    record = {
                        "id": test_id, "mandatory": test_id != "CP-009", "result": "FAIL",
                        "verification_level": level, "evidence_ids": list(stage_evidence[stage_id]),
                    }
                else:
                    record = {
                        "id": test_id, "mandatory": test_id != "CP-009", "result": "BLOCKED",
                        "verification_level": level, "blocked_by": first_failure,
                        "evidence_ids": list(stage_evidence[stage_id]),
                    }
                tests[test_id] = record

    # Performance adds actual evidence to VM timing/lifecycle claims already unit-covered.
    if stage_by_id["STAGE-performance"]["result"] == "PASS":
        performance_ids = stage_evidence["STAGE-performance"]
        for test_id in ("VM-002", "VM-003", "VM-010"):
            tests[test_id]["evidence_ids"] = sorted(set(tests[test_id]["evidence_ids"] + performance_ids))
    if stage_by_id["STAGE-compat"]["result"] == "PASS":
        g007_ids = [
            evidence.add("out/logs/g007-compatibility-serial.log", "serial"),
            evidence.add("out/reports/g007-compatibility-run.json", "run-report"),
        ]
        for test_id in tuple(f"CP-{index:03d}" for index in range(1, 10)):
            tests[test_id]["evidence_ids"] = sorted(set(tests[test_id]["evidence_ids"] + g007_ids))
    if stage_by_id["STAGE-negative"]["result"] == "PASS":
        install_policy = evidence.add("out/logs/g007-rosetta-install-api.log", "log")
        tests["NG-008"]["evidence_ids"] = sorted(set(tests["NG-008"]["evidence_ids"] + [install_policy]))

    missing = VALIDATOR.TEST_IDS - set(tests)
    if missing:
        raise BuildError(f"summary builder has no owner for test IDs: {sorted(missing)}")

    acceptance = []
    for ac_id, test_ids in VALIDATOR.AC_MAP.items():
        result = VALIDATOR.derived_ac_result(tests, test_ids)
        evidence_ids = sorted({evidence_id for test_id in test_ids for evidence_id in tests[test_id]["evidence_ids"]})
        acceptance.append({"id": ac_id, "result": result, "test_ids": list(test_ids), "evidence_ids": evidence_ids})

    mandatory_pass = all(record["result"] == "PASS" for record in tests.values() if record["mandatory"])
    ac_pass = all(record["result"] == "PASS" for record in acceptance)
    stages_pass = all(stage["result"] == "PASS" for stage in normalized_stages)
    metrics = read_json("out/reports/metrics.json") if stage_by_id["STAGE-performance"]["result"] == "PASS" else {}
    if image_produced:
        assert isinstance(base_info, dict) and base_path is not None
        manifest_binding = {"status": "PRODUCED", **{key: evidence.by_path[manifest_path][key] for key in ("path", "sha256", "bytes")}}
        base_binding = {
            "status": "PRODUCED", "path": str(base_info["path"]), "sha256": str(base_info["sha256"]),
            "bytes": int(base_info["bytes"]), "mode": "0444",
        }
    else:
        manifest_binding = {"status": "NOT_PRODUCED"}
        base_binding = {"status": "NOT_PRODUCED"}
    if runner_path is not None:
        runner_sha = sha256_file(runner_path)
        runner_binding = {
            "status": "PRODUCED", "path": relative(runner_path), "sha256": runner_sha,
            "bytes": runner_path.stat().st_size, "build_id": "osq-vm-swift-2",
        }
    else:
        runner_binding = {"status": "NOT_PRODUCED"}
    value = {
        "schema_version": 1,
        "document_kind": "milestone-test-summary",
        "generated_at_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "overall_result": "PASS" if mandatory_pass and ac_pass and stages_pass else "FAIL",
        "environment": {
            "product": "OS-Q", "version": "0.1.0-dev", "architecture": "arm64",
            "host_architecture": os.uname().machine, "host_os": "macOS",
            "host_os_version": subprocess.check_output(["/usr/bin/sw_vers", "-productVersion"], text=True).strip(),
            "host_os_build": subprocess.check_output(["/usr/bin/sw_vers", "-buildVersion"], text=True).strip(),
        },
        "source_tree": {
            "manifest": {key: evidence.by_path[relative(SOURCE_MANIFEST)][key] for key in ("path", "sha256", "bytes")},
            "source_tree_sha256": source_manifest["source_tree_sha256"],
            "file_count": source_manifest["file_count"],
            "workspace_head_state": workspace_head_state(source_manifest),
            "verification": source_status,
        },
        "bindings": {
            "artifact_manifest": manifest_binding,
            "base_disk": base_binding,
            "runner": runner_binding,
        },
        "stages": normalized_stages,
        "evidence": evidence.records(),
        "tests": [tests[test_id] for test_id in sorted(tests)],
        "acceptance_criteria": acceptance,
    }
    # Produced objects are retained even when no test references them directly.
    assert source_evidence
    assert not image_produced or manifest_evidence
    assert not runner_produced or runner_evidence
    return value


def write_summary(value: dict[str, Any]) -> None:
    REPORTS.mkdir(parents=True, exist_ok=True)
    temporary = SUMMARY.with_name(".test-summary.json.tmp")
    temporary.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.chmod(temporary, 0o644)
    os.replace(temporary, SUMMARY)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("run", "build"))
    parser.add_argument("--stage-ledger", type=pathlib.Path)
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    try:
        if args.command == "run":
            stages, pipeline_status = run_pipeline()
        else:
            if args.stage_ledger is None:
                raise BuildError("build requires --stage-ledger")
            stages = json.loads(args.stage_ledger.read_text(encoding="utf-8"), object_pairs_hook=VALIDATOR.reject_duplicate_pairs)
            pipeline_status = next((stage["exit_status"] for stage in stages if stage["result"] == "FAIL"), 0)
        value = build_summary(stages)
        write_summary(value)
        VALIDATOR.validate(value, ROOT)
        print(f"OSQ: AC1-AC21 milestone summary {value['overall_result']} at {relative(SUMMARY)}")
        if pipeline_status != 0:
            return pipeline_status
        return 0 if value["overall_result"] == "PASS" else 1
    except (BuildError, VALIDATOR.SummaryError, OSError, json.JSONDecodeError, subprocess.SubprocessError, KeyError, TypeError, ValueError) as error:
        print(f"OSQ_E_MILESTONE_SUMMARY: {error}", file=sys.stderr)
        return 65


if __name__ == "__main__":
    raise SystemExit(main())
