#!/usr/bin/env python3
"""Fail-closed schema and semantic validation for G008 performance evidence."""

from __future__ import annotations

import hashlib
import importlib.util
import ipaddress
import json
import re
import statistics
import sys
import uuid
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
SCHEMA = ROOT / "config/schemas/metrics.v1.schema.json"
HEX64 = re.compile(r"^[0-9a-f]{64}$")


class ValidationError(ValueError):
    pass


def no_duplicates(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValidationError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def read_json(path: Path) -> dict:
    try:
        value = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=no_duplicates)
    except (OSError, json.JSONDecodeError) as exc:
        raise ValidationError(f"invalid JSON {path}: {exc}") from exc
    if not isinstance(value, dict):
        raise ValidationError(f"JSON root is not an object: {path}")
    return value


def parse_json_object(raw: str, context: str) -> dict:
    try:
        value = json.loads(raw, object_pairs_hook=no_duplicates)
    except (json.JSONDecodeError, ValidationError) as exc:
        raise ValidationError(f"invalid strict JSON {context}: {exc}") from exc
    if not isinstance(value, dict):
        raise ValidationError(f"JSON payload is not an object: {context}")
    return value


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def current_build_input_digest() -> str:
    helper_path = ROOT / "tests/performance/check_build_inputs.py"
    spec = importlib.util.spec_from_file_location("osq_build_input_binding", helper_path)
    if spec is None or spec.loader is None:
        raise ValidationError("cannot load build input binding helper")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.compute_input_digest(ROOT)


def evidence_path(record: dict) -> Path:
    if set(record) != {"path", "sha256"} or not HEX64.fullmatch(record.get("sha256", "")):
        raise ValidationError("malformed supporting hash record")
    raw = record["path"]
    if not isinstance(raw, str) or not raw.startswith("out/") or "\n" in raw:
        raise ValidationError(f"unsafe evidence path: {raw!r}")
    path = ROOT / raw
    try:
        resolved = path.resolve(strict=True)
        resolved.relative_to(ROOT)
    except (OSError, ValueError) as exc:
        raise ValidationError(f"missing or escaping evidence: {raw}") from exc
    if path.is_symlink() or not path.is_file() or resolved != path.absolute():
        raise ValidationError(f"evidence must be a regular non-symlink canonical path: {raw}")
    if sha256(path) != record["sha256"]:
        raise ValidationError(f"supporting hash mismatch: {raw}")
    return path


def schema_errors(instance: dict) -> list[str]:
    module_path = ROOT / "scripts/contracts/validate.py"
    spec = importlib.util.spec_from_file_location("osq_contract_validator", module_path)
    if spec is None or spec.loader is None:
        raise ValidationError("cannot load contract validator")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    schema = read_json(SCHEMA)
    return module.schema_errors(instance, schema, schema)


def validate(
    document: dict,
    *,
    work_prefix: str = "out/performance/g008",
    runner_binary_path: Path | None = None,
) -> None:
    errors = schema_errors(document)
    if errors:
        raise ValidationError("schema: " + "; ".join(errors))
    if document.get("document_kind") != "performance" or document.get("overall_result") != "PASS":
        raise ValidationError("only a passing performance aggregate is accepted")
    if document.get("tests") != {f"PF-00{index}": "PASS" for index in range(1, 6)}:
        raise ValidationError("PF result set mismatch")
    runner_binary = runner_binary_path or (ROOT / "vm-runner/.build/release/osq-vm")
    if runner_binary.is_symlink() or not runner_binary.is_file() or sha256(runner_binary) != document.get("runner_binary_sha256"):
        raise ValidationError("runner binary hash/path policy mismatch")
    if document.get("runner_build_id") != "osq-vm-swift-2":
        raise ValidationError("runner build identity mismatch")

    supporting = document.get("supporting_logs", [])
    support_map = {}
    for record in supporting:
        path = evidence_path(record)
        if record["path"] in support_map:
            raise ValidationError(f"duplicate supporting path: {record['path']}")
        support_map[record["path"]] = path

    manifest_path = ROOT / "out/artifacts/0.1.0-dev/artifact-manifest.json"
    if sha256(manifest_path) != document["artifact_manifest_sha256"]:
        raise ValidationError("artifact manifest hash mismatch")
    manifest = read_json(manifest_path)
    binding = document["build_input_binding"]
    if binding["evidence"]["path"] != f"{work_prefix}/build-input-binding.json":
        raise ValidationError("build-input evidence path mismatch")
    binding_path = evidence_path(binding["evidence"])
    referenced = {binding["evidence"]["path"]}
    raw_binding = read_json(binding_path)
    current_input = current_build_input_digest()
    manifest_input = manifest.get("build_input_set_sha256")
    expected_binding = {
        "current_build_input_set_sha256": current_input,
        "manifest_build_input_set_sha256": manifest_input,
        "result": "PASS",
    }
    if raw_binding != expected_binding or {key: binding[key] for key in expected_binding} != expected_binding or current_input != manifest_input:
        raise ValidationError("current build inputs are not manifest-bound")
    host = document["host_conditions"]
    expected_host_paths = {
        "before_evidence": f"{work_prefix}/host-before.json",
        "after_evidence": f"{work_prefix}/host-after.json",
    }
    for evidence_key, expected_path in expected_host_paths.items():
        if host[evidence_key]["path"] != expected_path:
            raise ValidationError("host evidence path mismatch")
        raw_host = read_json(evidence_path(host[evidence_key]))
        referenced.add(host[evidence_key]["path"])
        document_key = evidence_key.removesuffix("_evidence")
        if raw_host != host[document_key]:
            raise ValidationError(f"host {document_key} is not raw-evidence bound")
        if raw_host.get("valid_for_thresholds") is not True or raw_host.get("invalid_reasons") != [] or raw_host.get("load_average_1m_milli", sys.maxsize) > raw_host.get("logical_cpu_count", 0) * 1000:
            raise ValidationError(f"host {document_key} violates current threshold policy")
    image = document["image"]
    base, compressed = ROOT / image["base_path"], ROOT / image["compressed_path"]
    if base.is_symlink() or not base.is_file() or (base.stat().st_mode & 0o7777) != 0o444:
        raise ValidationError("base disk input policy mismatch")
    if sha256(base) != image["base_sha256"] or base.stat().st_size != image["base_bytes"]:
        raise ValidationError("base disk aggregate mismatch")
    if image["base_sha256"] != manifest["artifacts"]["base_disk"]["sha256"]:
        raise ValidationError("base disk is not manifest-bound")
    if sha256(compressed) != image["compressed_sha256"] or compressed.stat().st_size != image["compressed_bytes"] or image["compressed_bytes"] > 1_000_000_000:
        raise ValidationError("PF-002 compressed image mismatch")

    runs = document["runs"]
    if len(runs) != 5 or [run["sequence"] for run in runs] != [1, 2, 3, 4, 5] or len({run["run_id"] for run in runs}) != 5:
        raise ValidationError("five sequential unique runs are required")
    raw_lifecycles = []
    known_hosts_paths = set()
    for run in runs:
        evidence = run["evidence"]
        if set(evidence) != {"serial", "run_report", "runner_metrics", "stderr", "poweroff", "lifecycle", "known_hosts"}:
            raise ValidationError("run evidence set mismatch")
        sequence = run["sequence"]
        expected_paths = {
            "serial": f"{work_prefix}/run-{sequence}-serial.log",
            "run_report": f"{work_prefix}/run-{sequence}-run.json",
            "runner_metrics": f"{work_prefix}/run-{sequence}-metrics.json",
            "stderr": f"{work_prefix}/run-{sequence}-stderr.log",
            "poweroff": f"{work_prefix}/run-{sequence}-poweroff.json",
            "lifecycle": f"{work_prefix}/run-{sequence}-lifecycle.json",
            "known_hosts": f"{work_prefix}/run-{sequence}-known_hosts",
        }
        if {name: record["path"] for name, record in evidence.items()} != expected_paths:
            raise ValidationError(f"run {sequence} evidence path/chronology mismatch")
        paths = {name: evidence_path(record) for name, record in evidence.items()}
        referenced.update(record["path"] for record in evidence.values())
        serial = paths["serial"].read_text(encoding="utf-8", errors="replace")
        serial_events: dict[str, tuple[str, dict]] = {}
        for kind in ("OSQ_SSH_KEY", "OSQ_IP", "OSQ_READY"):
            rows = [line.removesuffix("\r") for line in serial.splitlines() if line.removesuffix("\r").startswith(kind + " ")]
            if len(rows) != 1:
                raise ValidationError(f"serial marker cardinality mismatch: run {sequence} {kind}")
            raw_payload = rows[0][len(kind) + 1:]
            serial_events[kind] = (raw_payload, parse_json_object(raw_payload, f"run {sequence} {kind}"))
        if len(re.findall(r"(?m)^[^\r\n]* login: ?", serial)) != 1:
            raise ValidationError(f"serial marker cardinality mismatch: run {run['sequence']}")
        ssh_key = serial_events["OSQ_SSH_KEY"][1]
        ip_record = serial_events["OSQ_IP"][1]
        ready_record = serial_events["OSQ_READY"][1]
        if set(ssh_key) != {"nonce", "fingerprint"} or not re.fullmatch(r"[0-9a-f]{64}", ssh_key.get("nonce", "")) or not re.fullmatch(r"SHA256:[A-Za-z0-9+/]{43}", ssh_key.get("fingerprint", "")):
            raise ValidationError("OSQ_SSH_KEY payload contract mismatch")
        if set(ip_record) != {"address"}:
            raise ValidationError("OSQ_IP payload field mismatch")
        try:
            if ipaddress.ip_address(ip_record["address"]).version != 4:
                raise ValidationError("OSQ_IP is not IPv4")
        except (ValueError, TypeError, KeyError) as exc:
            raise ValidationError("OSQ_IP payload contract mismatch") from exc
        if set(ready_record) != {"network", "ssh", "boot_id"} or ready_record.get("network") is not True or ready_record.get("ssh") is not True:
            raise ValidationError("OSQ_READY payload field/type mismatch")
        try:
            uuid.UUID(ready_record["boot_id"])
        except (ValueError, TypeError, KeyError, AttributeError) as exc:
            raise ValidationError("OSQ_READY boot UUID mismatch") from exc
        report, atomic, lifecycle = read_json(paths["run_report"]), read_json(paths["runner_metrics"]), read_json(paths["lifecycle"])
        report_fields = {"schema_version", "run_id", "login_prompt_ms", "guest_records", "request_stop_issued", "forced_stop_issued", "terminal_stop_reason", "shutdown_duration_ms"}
        if set(report) != report_fields or report.get("schema_version") != 2 or not isinstance(report.get("run_id"), str) or not isinstance(report.get("login_prompt_ms"), int) or isinstance(report.get("login_prompt_ms"), bool) or not isinstance(report.get("shutdown_duration_ms"), int) or isinstance(report.get("shutdown_duration_ms"), bool) or report.get("request_stop_issued") is not False or report.get("forced_stop_issued") is not False:
            raise ValidationError("raw run-report schema/field/type mismatch")
        guest_records = report.get("guest_records")
        if not isinstance(guest_records, list) or [record.get("kind") for record in guest_records if isinstance(record, dict)] != ["OSQ_SSH_KEY", "OSQ_IP", "OSQ_READY"]:
            raise ValidationError("run-report structured event order/cardinality mismatch")
        for record in guest_records:
            if set(record) != {"kind", "json", "milliseconds"} or not isinstance(record["json"], str) or not isinstance(record["milliseconds"], int) or isinstance(record["milliseconds"], bool):
                raise ValidationError("run-report guest record field/type mismatch")
            serial_raw, serial_value = serial_events[record["kind"]]
            if record["json"] != serial_raw or parse_json_object(record["json"], f"run-report {record['kind']}") != serial_value:
                raise ValidationError("serial/run-report structured event mismatch")
        if [record["milliseconds"] for record in guest_records] != sorted(record["milliseconds"] for record in guest_records):
            raise ValidationError("run-report structured event chronology mismatch")
        lifecycle_fields = {
            "runner_exit_code", "observed_runner_count", "observed_init_share_count", "observed_disposable_count",
            "base_sha256_before", "base_sha256_after", "base_mode_before", "base_mode_after", "no_residue",
            "init_share_baseline_count", "init_share_final_count", "disposable_baseline_count", "disposable_final_count",
            "runner_baseline_count", "runner_final_count",
        }
        if set(lifecycle) != lifecycle_fields:
            raise ValidationError("raw lifecycle field set mismatch")
        raw_lifecycles.append(lifecycle)
        atomic_runs = atomic.get("runs", [])
        if atomic.get("schema_version") != 1 or atomic.get("document_kind") != "runner" or set(atomic) != {"schema_version", "document_kind", "artifact_manifest_sha256", "runner_build_id", "runs"} or len(atomic_runs) != 1:
            raise ValidationError("runner metrics contract mismatch")
        measured = atomic_runs[0]
        if set(measured) != {"run_id", "login_prompt_ms", "osq_ready_ms", "assigned_memory_mib", "balloon_device_count"}:
            raise ValidationError("runner metrics contains an unmeasured or missing field")
        ready = [record for record in guest_records if record.get("kind") == "OSQ_READY"]
        if len(ready) != 1 or report.get("run_id") != run["run_id"] or measured.get("run_id") != run["run_id"]:
            raise ValidationError("run/report identity mismatch")
        if report.get("login_prompt_ms") != run["login_prompt_ms"] or ready[0].get("milliseconds") != run["osq_ready_ms"]:
            raise ValidationError("run timing is not raw-report bound")
        if measured.get("login_prompt_ms") != run["login_prompt_ms"] or measured.get("osq_ready_ms") != run["osq_ready_ms"]:
            raise ValidationError("aggregate timing is not runner-metrics bound")
        if measured.get("assigned_memory_mib") != run["assigned_memory_mib"] or measured.get("assigned_memory_mib") != 768 or measured.get("balloon_device_count") != run["balloon_device_count"] or measured.get("balloon_device_count") != 1:
            raise ValidationError("runner resource metrics are not aggregate-bound")
        if atomic.get("artifact_manifest_sha256") != document["artifact_manifest_sha256"] or atomic.get("runner_build_id") != document["runner_build_id"]:
            raise ValidationError("runner identity changed between runs")
        if report.get("terminal_stop_reason") != "guestDidStop" or report.get("forced_stop_issued") is not False or lifecycle.get("runner_exit_code") != 0:
            raise ValidationError("PF-005 clean shutdown mismatch")
        if paths["stderr"].stat().st_size != 0 or read_json(paths["poweroff"]) != {"exit_code": 0}:
            raise ValidationError("runner/poweroff command failure")
        for field in ("observed_runner_count", "observed_init_share_count", "observed_disposable_count", "base_sha256_before", "base_sha256_after", "base_mode_before", "base_mode_after"):
            if run[field] != lifecycle.get(field):
                raise ValidationError(f"lifecycle binding mismatch: {field}")
        if any(run[field] != 1 for field in ("observed_runner_count", "observed_init_share_count", "observed_disposable_count")):
            raise ValidationError("exactly-one runtime resource observation failed")
        recomputed_no_residue = (
            lifecycle["init_share_baseline_count"] == lifecycle["init_share_final_count"] and
            lifecycle["disposable_baseline_count"] == lifecycle["disposable_final_count"] and
            lifecycle["runner_baseline_count"] == lifecycle["runner_final_count"]
        )
        if lifecycle.get("no_residue") is not recomputed_no_residue or not recomputed_no_residue:
            raise ValidationError("raw lifecycle no_residue is not independently reproducible")
        known_hosts = paths["known_hosts"]
        if (known_hosts.stat().st_mode & 0o7777) != 0o600 or len([line for line in known_hosts.read_text(encoding="utf-8").splitlines() if line]) != 1 or evidence["known_hosts"]["path"] in known_hosts_paths:
            raise ValidationError("per-run known_hosts isolation/mode/cardinality mismatch")
        known_hosts_paths.add(evidence["known_hosts"]["path"])
        if run["base_sha256_before"] != image["base_sha256"] or run["base_sha256_after"] != image["base_sha256"] or run["base_mode_before"] != "0444" or run["base_mode_after"] != "0444":
            raise ValidationError("base preservation or cleanup mismatch")

    cleanup = document["cleanup"]
    expected_cleanup = {
        "init_share_baseline_count": raw_lifecycles[0]["init_share_baseline_count"],
        "init_share_final_count": raw_lifecycles[-1]["init_share_final_count"],
        "disposable_baseline_count": raw_lifecycles[0]["disposable_baseline_count"],
        "disposable_final_count": raw_lifecycles[-1]["disposable_final_count"],
        "runner_baseline_count": raw_lifecycles[0]["runner_baseline_count"],
        "runner_final_count": raw_lifecycles[-1]["runner_final_count"],
        "no_residue": all(item["no_residue"] is True for item in raw_lifecycles),
    }
    if cleanup != expected_cleanup:
        raise ValidationError("aggregate cleanup is not fully raw-lifecycle bound")

    first_three = [run["login_prompt_ms"] for run in runs[:3]]
    summary = document["boot_summary"]
    if summary["login_prompt_median_ms"] != int(statistics.median(first_three)) or summary["login_prompt_worst_ms"] != max(first_three) or not all(value < 15000 for value in first_three):
        raise ValidationError("PF-001 summary/threshold mismatch")
    idle = document["idle_memory"]
    if idle["observation"]["path"] != f"{work_prefix}/run-1-observe.json":
        raise ValidationError("idle observation evidence path mismatch")
    observation_path = evidence_path(idle["observation"])
    referenced.add(idle["observation"]["path"])
    observation = read_json(observation_path)
    samples = observation.get("samples", [])
    if idle["run_id"] != runs[0]["run_id"] or document["services"]["run_id"] != runs[0]["run_id"] or document["services"]["run_id"] != idle["run_id"] or observation.get("wait_seconds") != 60 or observation.get("sample_interval_seconds") != 5 or observation.get("balloon_device_count") != 1 or observation.get("failed_units") != []:
        raise ValidationError("PF-003/PF-004 observation contract mismatch")
    if len(samples) != 5 or [item.get("index") for item in samples] != [1, 2, 3, 4, 5] or samples[0].get("offset_ms", 0) < 60000:
        raise ValidationError("idle sample cardinality/offset mismatch")
    gaps = [samples[index]["offset_ms"] - samples[index - 1]["offset_ms"] for index in range(1, 5)]
    if not all(4500 <= gap <= 6500 for gap in gaps):
        raise ValidationError("idle samples are not at fixed five-second intervals")
    maximum = max(item["used_memory_bytes"] for item in samples)
    if idle["samples"] != samples or idle["max_used_memory_bytes"] != maximum or maximum > 536_870_912 or idle["balloon_device_count"] != 1 or document["services"]["failed_units"] != []:
        raise ValidationError("PF-003/PF-004 aggregate mismatch")

    integrity = document["filesystem_integrity"]
    fixed_integrity_paths = {"fsck": "out/artifacts/0.1.0-dev/fsck.log", "im002": "out/logs/IM-002.log", "checksums": "out/artifacts/0.1.0-dev/SHA256SUMS"}
    for field in ("fsck", "im002", "checksums"):
        if integrity[field]["path"] != fixed_integrity_paths[field]:
            raise ValidationError("filesystem integrity evidence path mismatch")
        evidence_path(integrity[field])
        referenced.add(integrity[field]["path"])
    fsck_text = evidence_path(integrity["fsck"]).read_text(encoding="utf-8", errors="replace")
    sums_text = evidence_path(integrity["checksums"]).read_text(encoding="utf-8", errors="replace")
    if "Pass 5: Checking group summary information" not in fsck_text or "UNEXPECTED INCONSISTENCY" in fsck_text or integrity["fsck"]["sha256"] not in sums_text:
        raise ValidationError("base-bound fsck evidence mismatch")
    if integrity["clean_guest_shutdowns"] != 5 or integrity["base_unchanged"] is not True or document["cleanup"]["no_residue"] is not True:
        raise ValidationError("PF-005 aggregate mismatch")
    if referenced != set(support_map):
        raise ValidationError("supporting_logs must be the exact referenced evidence set")


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: validate_metrics.py METRICS.json", file=sys.stderr)
        return 64
    try:
        report = Path(argv[1])
        if report.is_symlink() or not report.is_file():
            raise ValidationError("metrics report must be a regular non-symlink file")
        validate(read_json(report))
        print("OSQ: metrics schema semantic hash recomputation PASS")
        return 0
    except (ValidationError, KeyError, OSError, TypeError, ValueError) as exc:
        print(f"OSQ_E_PERFORMANCE_VALIDATE: {exc}", file=sys.stderr)
        return 65


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
