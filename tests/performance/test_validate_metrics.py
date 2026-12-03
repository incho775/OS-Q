#!/usr/bin/env python3
"""Hostile, VM-free tests for the G008 aggregate builder and validator."""

from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
import shutil
import subprocess
import tempfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
BUILD = ROOT / "tests/performance/build_metrics.py"
VALIDATE = ROOT / "tests/performance/validate_metrics.py"
VALIDATOR_MODULE = None
FIXTURE_INPUT_DIGEST = ""
FIXTURE_WORK_PREFIX = ""
FIXTURE_RUNNER = None


def write_json(path: Path, value: dict) -> None:
    path.write_text(json.dumps(value, sort_keys=True) + "\n", encoding="utf-8")


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(*argv: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(argv, cwd=ROOT, check=False, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)


def replace_hash(report: dict, path: Path) -> None:
    relative = path.relative_to(ROOT).as_posix()
    value = digest(path)
    for item in report["supporting_logs"]:
        if item["path"] == relative:
            item["sha256"] = value
    for candidate in report["runs"]:
        for item in candidate["evidence"].values():
            if item["path"] == relative:
                item["sha256"] = value
    if report.get("build_input_binding", {}).get("evidence", {}).get("path") == relative:
        report["build_input_binding"]["evidence"]["sha256"] = value
    for key in ("before_evidence", "after_evidence"):
        if report.get("host_conditions", {}).get(key, {}).get("path") == relative:
            report["host_conditions"][key]["sha256"] = value


def expect_failure(report_path: Path, name: str) -> None:
    assert VALIDATOR_MODULE is not None
    try:
        validate_fixture(report_path)
    except VALIDATOR_MODULE.ValidationError:
        return
    raise AssertionError(f"hostile case accepted: {name}")


def validate_fixture(report_path: Path) -> None:
    assert VALIDATOR_MODULE is not None
    original = VALIDATOR_MODULE.current_build_input_digest
    try:
        VALIDATOR_MODULE.current_build_input_digest = lambda: FIXTURE_INPUT_DIGEST
        VALIDATOR_MODULE.validate(
            VALIDATOR_MODULE.read_json(report_path),
            work_prefix=FIXTURE_WORK_PREFIX,
            runner_binary_path=FIXTURE_RUNNER,
        )
    finally:
        VALIDATOR_MODULE.current_build_input_digest = original


def main() -> int:
    global FIXTURE_INPUT_DIGEST, FIXTURE_RUNNER, FIXTURE_WORK_PREFIX, VALIDATOR_MODULE
    work = Path(tempfile.mkdtemp(prefix="performance-unit.", dir=ROOT / "out"))
    try:
        host = {
            "architecture": "arm64", "model_identifier": "MacFixture", "chip": "Apple Fixture",
            "physical_memory_bytes": 34359738368, "logical_cpu_count": 12,
            "macos_version": "26.5.2", "macos_build": "25F84", "storage_type": "SSD",
            "storage_bus": "Apple Fabric", "storage_free_bytes": 500000000000,
            "power_source": "AC Power", "low_power_mode": False, "thermal_state": "nominal",
            "load_average_1m_milli": 1000, "osq_runner_count": 0,
            "valid_for_thresholds": True, "invalid_reasons": [],
        }
        before, after = work / "host-before.json", work / "host-after.json"
        write_json(before, host); write_json(after, host)
        validator_spec = importlib.util.spec_from_file_location("performance_validator", VALIDATE)
        if validator_spec is None or validator_spec.loader is None:
            raise AssertionError("cannot import performance validator")
        VALIDATOR_MODULE = importlib.util.module_from_spec(validator_spec)
        validator_spec.loader.exec_module(VALIDATOR_MODULE)
        manifest_input_digest = json.loads((ROOT / "out/artifacts/0.1.0-dev/artifact-manifest.json").read_text(encoding="utf-8"))["build_input_set_sha256"]
        FIXTURE_INPUT_DIGEST = manifest_input_digest
        write_json(work / "build-input-binding.json", {
            "current_build_input_set_sha256": manifest_input_digest,
            "manifest_build_input_set_sha256": manifest_input_digest,
            "result": "PASS",
        })
        runner = work / "osq-vm"; runner.write_bytes(b"runner fixture")
        FIXTURE_RUNNER = runner
        FIXTURE_WORK_PREFIX = work.relative_to(ROOT).as_posix()
        manifest_hash = digest(ROOT / "out/artifacts/0.1.0-dev/artifact-manifest.json")
        # The fixture binds to the current finalized base, not a past build's hash.
        current_base_sha256 = json.loads((ROOT / "out/artifacts/0.1.0-dev/artifact-manifest.json").read_text(encoding="utf-8"))["artifacts"]["base_disk"]["sha256"]
        for sequence in range(1, 6):
            prefix = work / f"run-{sequence}"
            run_id = f"fixture-{sequence}"
            login, ready = 4000 + sequence, 2500 + sequence
            ssh_payload = "{\"nonce\":\"" + "a" * 64 + "\",\"fingerprint\":\"SHA256:" + "A" * 43 + "\"}"
            ip_payload = "{\"address\":\"192.0.2.10\"}"
            ready_payload = "{\"network\":true,\"ssh\":true,\"boot_id\":\"00000000-0000-0000-0000-000000000001\"}"
            Path(str(prefix) + "-serial.log").write_text(
                "OSQ_SSH_KEY " + ssh_payload + "\n"
                "OSQ_IP " + ip_payload + "\n"
                "OSQ_READY " + ready_payload + "\n"
                "osq login: [  OK  ] shutdown\n", encoding="utf-8")
            write_json(Path(str(prefix) + "-run.json"), {
                "schema_version": 2, "run_id": run_id, "login_prompt_ms": login,
                "guest_records": [
                    {"kind": "OSQ_SSH_KEY", "json": ssh_payload, "milliseconds": ready - 2},
                    {"kind": "OSQ_IP", "json": ip_payload, "milliseconds": ready - 1},
                    {"kind": "OSQ_READY", "json": ready_payload, "milliseconds": ready},
                ],
                "request_stop_issued": False, "forced_stop_issued": False,
                "terminal_stop_reason": "guestDidStop", "shutdown_duration_ms": 0,
            })
            write_json(Path(str(prefix) + "-metrics.json"), {
                "schema_version": 1, "document_kind": "runner", "artifact_manifest_sha256": manifest_hash,
                "runner_build_id": "osq-vm-swift-2", "runs": [{"run_id": run_id, "login_prompt_ms": login,
                "osq_ready_ms": ready, "assigned_memory_mib": 768, "balloon_device_count": 1}],
            })
            Path(str(prefix) + "-stderr.log").write_bytes(b"")
            write_json(Path(str(prefix) + "-poweroff.json"), {"exit_code": 0})
            known_hosts = Path(str(prefix) + "-known_hosts")
            known_hosts.write_text(f"192.0.2.10 ssh-ed25519 fixture-host-key-{sequence}\n", encoding="utf-8")
            known_hosts.chmod(0o600)
            write_json(Path(str(prefix) + "-lifecycle.json"), {
                "runner_exit_code": 0, "observed_runner_count": 1, "observed_init_share_count": 1,
                "observed_disposable_count": 1,
                "base_sha256_before": current_base_sha256,
                "base_sha256_after": current_base_sha256,
                "base_mode_before": "0444", "base_mode_after": "0444", "no_residue": True,
                "init_share_baseline_count": 0, "init_share_final_count": 0,
                "disposable_baseline_count": 0, "disposable_final_count": 0,
                "runner_baseline_count": 0, "runner_final_count": 0,
            })
        write_json(work / "run-1-observe.json", {
            "schema_version": 1, "wait_seconds": 60, "sample_interval_seconds": 5,
            "balloon_device_count": 1, "failed_units": [],
            "samples": [{"index": index, "offset_ms": 60000 + (index - 1) * 5000, "used_memory_bytes": 200000000 + index} for index in range(1, 6)],
        })
        report_path = work / "metrics.json"
        built = run("python3", str(BUILD), "--work-dir", str(work), "--host-before", str(before), "--host-after", str(after), "--runner-binary", str(runner), "--output", str(report_path))
        if built.returncode != 0:
            raise AssertionError(built.stderr)
        validate_fixture(report_path)
        assert VALIDATOR_MODULE is not None
        original_validate = VALIDATOR_MODULE.validate
        try:
            def unrelated_runtime_error(*_args, **_kwargs):
                raise RuntimeError("unrelated validator bug")

            VALIDATOR_MODULE.validate = unrelated_runtime_error
            try:
                expect_failure(report_path, "unrelated runtime error sentinel")
            except RuntimeError as error:
                if str(error) != "unrelated validator bug":
                    raise
            else:
                raise AssertionError("unrelated RuntimeError was swallowed as hostile rejection")
        finally:
            VALIDATOR_MODULE.validate = original_validate
        original = json.loads(report_path.read_text(encoding="utf-8"))

        forged = copy.deepcopy(original); forged["boot_summary"]["login_prompt_median_ms"] += 1; write_json(report_path, forged); expect_failure(report_path, "forged median")
        forged = copy.deepcopy(original); forged["supporting_logs"][0]["sha256"] = "0" * 64; write_json(report_path, forged); expect_failure(report_path, "stale support hash")
        forged = copy.deepcopy(original); forged["runs"][1]["run_id"] = forged["runs"][0]["run_id"]; write_json(report_path, forged); expect_failure(report_path, "duplicate run identity")
        forged = copy.deepcopy(original); forged["host_conditions"]["before"]["model_identifier"] = "DetachedModel"; write_json(report_path, forged); expect_failure(report_path, "detached host aggregate")
        forged = copy.deepcopy(original); forged["services"]["run_id"] = "detached-service-run"; write_json(report_path, forged); expect_failure(report_path, "detached services run")
        forged = copy.deepcopy(original); forged["runs"][0], forged["runs"][3] = forged["runs"][3], forged["runs"][0]; forged["runs"][0]["sequence"] = 1; forged["runs"][3]["sequence"] = 4; write_json(report_path, forged); expect_failure(report_path, "relabeled chronological runs")

        serial_path = work / "run-1-serial.log"
        serial_original = serial_path.read_text(encoding="utf-8")
        serial_path.write_text(serial_original.replace('"network":true', '"network":false'), encoding="utf-8")
        forged = copy.deepcopy(original); replace_hash(forged, serial_path); write_json(report_path, forged); expect_failure(report_path, "rehashed malformed READY payload")
        serial_path.write_text(serial_original, encoding="utf-8")
        serial_path.write_text(serial_original.replace('"network":true', '"network":true,"network":true'), encoding="utf-8")
        forged = copy.deepcopy(original); replace_hash(forged, serial_path); write_json(report_path, forged); expect_failure(report_path, "rehashed duplicate-key READY payload")
        serial_path.write_text(serial_original, encoding="utf-8")

        host_before_path = work / "host-before.json"
        host_before_original = host_before_path.read_text(encoding="utf-8")
        hostile_host = json.loads(host_before_original); hostile_host["load_average_1m_milli"] = hostile_host["logical_cpu_count"] * 1000 + 1; write_json(host_before_path, hostile_host)
        forged = copy.deepcopy(original); forged["host_conditions"]["before"] = hostile_host; replace_hash(forged, host_before_path); write_json(report_path, forged); expect_failure(report_path, "rehashed host policy violation")
        host_before_path.write_text(host_before_original, encoding="utf-8")

        atomic_path = work / "run-1-metrics.json"
        atomic_original = atomic_path.read_text(encoding="utf-8")
        atomic = json.loads(atomic_original); atomic["runs"][0]["idle_used_memory_bytes"] = 0; write_json(atomic_path, atomic)
        forged = copy.deepcopy(original); replace_hash(forged, atomic_path); write_json(report_path, forged); expect_failure(report_path, "idle-memory placeholder")
        atomic_path.write_text(atomic_original, encoding="utf-8")

        for field, value, name in (
            ("schema_version", 2, "runner schema version"),
            ("assigned_memory_mib", 1024, "runner assigned memory"),
            ("balloon_device_count", 2, "runner balloon count"),
        ):
            atomic = json.loads(atomic_original)
            if field == "schema_version": atomic[field] = value
            else: atomic["runs"][0][field] = value
            write_json(atomic_path, atomic)
            forged = copy.deepcopy(original); replace_hash(forged, atomic_path); write_json(report_path, forged); expect_failure(report_path, "rehashed " + name)
        atomic_path.write_text(atomic_original, encoding="utf-8")

        run_report_path = work / "run-1-run.json"
        run_report_original = run_report_path.read_text(encoding="utf-8")
        run_report = json.loads(run_report_original); run_report["forced_stop_issued"] = True; write_json(run_report_path, run_report)
        forged = copy.deepcopy(original); replace_hash(forged, run_report_path); write_json(report_path, forged); expect_failure(report_path, "forced shutdown")
        run_report_path.write_text(run_report_original, encoding="utf-8")
        run_report = json.loads(run_report_original); run_report["invented"] = True; write_json(run_report_path, run_report)
        forged = copy.deepcopy(original); replace_hash(forged, run_report_path); write_json(report_path, forged); expect_failure(report_path, "rehashed run-report extra field")
        run_report_path.write_text(run_report_original, encoding="utf-8")

        forged = copy.deepcopy(original); forged["runner_binary_sha256"] = "0" * 64; write_json(report_path, forged); expect_failure(report_path, "forged runner binary hash")
        forged = copy.deepcopy(original); forged["filesystem_integrity"]["fsck"]["path"] = forged["runs"][0]["evidence"]["serial"]["path"]; forged["filesystem_integrity"]["fsck"]["sha256"] = forged["runs"][0]["evidence"]["serial"]["sha256"]; write_json(report_path, forged); expect_failure(report_path, "substituted fsck evidence path")

        lifecycle_path = work / "run-1-lifecycle.json"
        lifecycle_original = lifecycle_path.read_text(encoding="utf-8")
        lifecycle = json.loads(lifecycle_original); lifecycle["init_share_final_count"] = 1; lifecycle["no_residue"] = True
        write_json(lifecycle_path, lifecycle)
        forged = copy.deepcopy(original); replace_hash(forged, lifecycle_path); write_json(report_path, forged); expect_failure(report_path, "rehashed forged no_residue")
        lifecycle_path.write_text(lifecycle_original, encoding="utf-8")

        forged = copy.deepcopy(original); forged["cleanup"]["runner_final_count"] += 1; write_json(report_path, forged); expect_failure(report_path, "aggregate cleanup raw mismatch")
        forged = copy.deepcopy(original); forged["runs"][1]["evidence"]["known_hosts"] = copy.deepcopy(forged["runs"][0]["evidence"]["known_hosts"]); write_json(report_path, forged); expect_failure(report_path, "reused known_hosts evidence")

        binding_path = work / "build-input-binding.json"
        binding_original = binding_path.read_text(encoding="utf-8")
        binding = json.loads(binding_original); binding["current_build_input_set_sha256"] = "0" * 64; write_json(binding_path, binding)
        forged = copy.deepcopy(original); forged["build_input_binding"]["current_build_input_set_sha256"] = "0" * 64; replace_hash(forged, binding_path); write_json(report_path, forged); expect_failure(report_path, "rehashed stale build input")
        binding_path.write_text(binding_original, encoding="utf-8")

        report_path.write_text('{"schema_version":1,"schema_version":1}\n', encoding="utf-8")
        expect_failure(report_path, "duplicate JSON key")
        print("OSQ: performance semantic validator hostile tests PASS")
        return 0
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
