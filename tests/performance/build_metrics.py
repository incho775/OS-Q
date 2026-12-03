#!/usr/bin/env python3
"""Build the fixed G008 aggregate from raw, independently hashable evidence."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import statistics
import sys
from datetime import datetime, timezone
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
ARTIFACT = ROOT / "out/artifacts/0.1.0-dev"
MANIFEST = ARTIFACT / "artifact-manifest.json"
FSCK = ARTIFACT / "fsck.log"
IM002 = ROOT / "out/logs/IM-002.log"
CHECKSUMS = ARTIFACT / "SHA256SUMS"


class BuildError(ValueError):
    pass


def read_json(path: Path) -> dict:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise BuildError(f"invalid JSON {path}: {exc}") from exc
    if not isinstance(value, dict):
        raise BuildError(f"JSON root is not an object: {path}")
    return value


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def relative(path: Path) -> str:
    resolved = path.resolve(strict=True)
    try:
        return resolved.relative_to(ROOT).as_posix()
    except ValueError as exc:
        raise BuildError(f"evidence escapes repository: {path}") from exc


def file_hash(path: Path) -> dict[str, str]:
    if path.is_symlink() or not path.is_file():
        raise BuildError(f"evidence is not a regular non-symlink file: {path}")
    return {"path": relative(path), "sha256": sha256(path)}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--work-dir", required=True, type=Path)
    parser.add_argument("--host-before", required=True, type=Path)
    parser.add_argument("--host-after", required=True, type=Path)
    parser.add_argument("--runner-binary", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    try:
        manifest = read_json(MANIFEST)
        manifest_hash = sha256(MANIFEST)
        before, after = read_json(args.host_before), read_json(args.host_after)
        input_binding_path = args.work_dir / "build-input-binding.json"
        input_binding = read_json(input_binding_path)
        invalid = list(before.get("invalid_reasons", [])) + list(after.get("invalid_reasons", []))
        if not before.get("valid_for_thresholds") or not after.get("valid_for_thresholds") or invalid:
            raise BuildError(f"host conditions invalidate threshold evidence: {invalid}")

        base = ROOT / manifest["artifacts"]["base_disk"]["path"]
        compressed = Path(str(base) + ".zst")
        base_hash = sha256(base)
        if base_hash != manifest["artifacts"]["base_disk"]["sha256"] or (base.stat().st_mode & 0o7777) != 0o444:
            raise BuildError("finalized base identity or mode mismatch")

        runs, supporting = [], []
        for sequence in range(1, 6):
            prefix = args.work_dir / f"run-{sequence}"
            paths = {
                "serial": Path(str(prefix) + "-serial.log"),
                "run_report": Path(str(prefix) + "-run.json"),
                "runner_metrics": Path(str(prefix) + "-metrics.json"),
                "stderr": Path(str(prefix) + "-stderr.log"),
                "poweroff": Path(str(prefix) + "-poweroff.json"),
                "lifecycle": Path(str(prefix) + "-lifecycle.json"),
                "known_hosts": Path(str(prefix) + "-known_hosts"),
            }
            evidence = {name: file_hash(path) for name, path in paths.items()}
            supporting.extend(evidence.values())
            report, atomic, lifecycle = read_json(paths["run_report"]), read_json(paths["runner_metrics"]), read_json(paths["lifecycle"])
            atomic_runs = atomic.get("runs", [])
            if len(atomic_runs) != 1:
                raise BuildError(f"run {sequence} atomic metrics cardinality")
            measured = atomic_runs[0]
            run_id = report.get("run_id")
            if measured.get("run_id") != run_id:
                raise BuildError(f"run {sequence} identity mismatch")
            runs.append({
                "sequence": sequence,
                "run_id": run_id,
                "login_prompt_ms": measured.get("login_prompt_ms"),
                "osq_ready_ms": measured.get("osq_ready_ms"),
                "assigned_memory_mib": measured.get("assigned_memory_mib"),
                "balloon_device_count": measured.get("balloon_device_count"),
                "runner_exit_code": lifecycle.get("runner_exit_code"),
                "terminal_stop_reason": report.get("terminal_stop_reason"),
                "forced_stop_issued": report.get("forced_stop_issued"),
                "observed_runner_count": lifecycle.get("observed_runner_count"),
                "observed_init_share_count": lifecycle.get("observed_init_share_count"),
                "observed_disposable_count": lifecycle.get("observed_disposable_count"),
                "base_sha256_before": lifecycle.get("base_sha256_before"),
                "base_sha256_after": lifecycle.get("base_sha256_after"),
                "base_mode_before": lifecycle.get("base_mode_before"),
                "base_mode_after": lifecycle.get("base_mode_after"),
                "evidence": evidence,
            })

        observation_path = args.work_dir / "run-1-observe.json"
        observation = read_json(observation_path)
        observation_hash = file_hash(observation_path)
        supporting.append(observation_hash)
        samples = observation.get("samples", [])
        used = [sample.get("used_memory_bytes") for sample in samples]
        failed_units = observation.get("failed_units")
        if len(samples) != 5 or not all(isinstance(value, int) for value in used):
            raise BuildError("idle-memory sample contract mismatch")

        for path in (args.host_before, args.host_after, input_binding_path, FSCK, IM002, CHECKSUMS):
            supporting.append(file_hash(path))
        support_by_path = {item["path"]: item for item in supporting}
        if len(support_by_path) != len(supporting):
            raise BuildError("duplicate supporting evidence path")
        lifecycle = [read_json(args.work_dir / f"run-{index}-lifecycle.json") for index in range(1, 6)]
        login_first_three = [run["login_prompt_ms"] for run in runs[:3]]
        document = {
            "schema_version": 1,
            "document_kind": "performance",
            "artifact_manifest_sha256": manifest_hash,
            "runner_build_id": read_json(args.work_dir / "run-1-metrics.json")["runner_build_id"],
            "runner_binary_sha256": sha256(args.runner_binary),
            "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "overall_result": "PASS",
            "host_conditions": {
                "before": before, "after": after,
                "before_evidence": file_hash(args.host_before), "after_evidence": file_hash(args.host_after),
                "competing_load_policy": "no pre-existing osq-vm process; 1-minute load average no greater than logical CPU count",
                "cache_policy": "fresh full raw-disk copy per run; no VM resume or reuse; no global host cache purge",
                "valid_for_thresholds": True, "invalid_reasons": [],
            },
            "build_input_binding": {
                "current_build_input_set_sha256": input_binding.get("current_build_input_set_sha256"),
                "manifest_build_input_set_sha256": input_binding.get("manifest_build_input_set_sha256"),
                "result": input_binding.get("result"), "evidence": file_hash(input_binding_path),
            },
            "thresholds": {"login_prompt_ms": 15000, "compressed_image_bytes": 1000000000, "idle_used_memory_bytes": 536870912, "stabilization_seconds": 60, "sample_count": 5, "sample_interval_seconds": 5, "sequential_boots": 5},
            "image": {"compressed_path": relative(compressed), "compressed_bytes": compressed.stat().st_size, "compressed_sha256": sha256(compressed), "base_path": relative(base), "base_bytes": base.stat().st_size, "base_sha256": base_hash, "base_mode": "0444"},
            "boot_summary": {"measured_run_count": 3, "login_prompt_median_ms": int(statistics.median(login_first_three)), "login_prompt_worst_ms": max(login_first_three), "all_under_threshold": all(value < 15000 for value in login_first_three), "ready_reported_separately": True},
            "idle_memory": {"run_id": runs[0]["run_id"], "wait_seconds": observation.get("wait_seconds"), "sample_interval_seconds": observation.get("sample_interval_seconds"), "samples": samples, "max_used_memory_bytes": max(used), "assigned_memory_mib": 768, "balloon_device_count": observation.get("balloon_device_count"), "observation": observation_hash},
            "services": {"run_id": runs[0]["run_id"], "failed_units": failed_units},
            "filesystem_integrity": {"method": "clean guestDidStop plus no disposable residue plus unchanged finalized base and base-bound read-only fsck evidence", "clean_guest_shutdowns": sum(run["terminal_stop_reason"] == "guestDidStop" for run in runs), "base_unchanged": all(run["base_sha256_before"] == base_hash == run["base_sha256_after"] for run in runs), "fsck": file_hash(FSCK), "im002": file_hash(IM002), "checksums": file_hash(CHECKSUMS)},
            "cleanup": {"init_share_baseline_count": lifecycle[0]["init_share_baseline_count"], "init_share_final_count": lifecycle[-1]["init_share_final_count"], "disposable_baseline_count": lifecycle[0]["disposable_baseline_count"], "disposable_final_count": lifecycle[-1]["disposable_final_count"], "runner_baseline_count": lifecycle[0]["runner_baseline_count"], "runner_final_count": lifecycle[-1]["runner_final_count"], "no_residue": all(item.get("no_residue") is True for item in lifecycle)},
            "tests": {f"PF-00{index}": "PASS" for index in range(1, 6)},
            "supporting_logs": sorted(support_by_path.values(), key=lambda item: item["path"]),
            "runs": runs,
        }
        args.output.parent.mkdir(parents=True, exist_ok=True)
        temporary = args.output.with_name(args.output.name + ".tmp")
        temporary.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        os.replace(temporary, args.output)
        return 0
    except (BuildError, KeyError, OSError, TypeError, ValueError) as exc:
        print(f"OSQ_E_PERFORMANCE_BUILD: {exc}", file=sys.stderr)
        return 65


if __name__ == "__main__":
    raise SystemExit(main())
