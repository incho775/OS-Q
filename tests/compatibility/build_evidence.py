#!/usr/bin/env python3
"""Build deterministic G007 JSON from narrowly structured guest/host logs."""

from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import sys
from typing import Any


EXPECTED_IDS = [
    "CP-001", "CP-002", "CP-003", "CP-004", "CP-005",
    "CP-006", "CP-007", "CP-008", "CP-009", "NG-008",
]
COMMANDS = {
    "CP-001": "sudo -n /usr/lib/osq/osq-compat-root cp-001",
    "CP-002": "readelf/ldd and execute representative AArch64 glibc ELF binaries",
    "CP-003": "bash tests/compatibility/fixtures/bash-tooling.sh",
    "CP-004": "python3 tests/compatibility/fixtures/python-tooling.py",
    "CP-005": "curl pinned runtime localhost HTTPS fixture with CA/hostname negatives",
    "CP-006": "pkg-config/GCC/binutils dynamic shared-library and zlib fixtures",
    "CP-007": "sudo -n /usr/lib/osq/osq-compat-root cp-007",
    "CP-008": "sudo -n /usr/lib/osq/osq-compat-root cp-008",
    "CP-009": "VZLinuxRosettaDirectoryShare plus guest binfmt static/dynamic x86_64 fixtures",
    "NG-008": "verify optional translation skip policy, native completion and no silent install",
}


class BuildError(ValueError):
    pass


def coerce(value: str) -> Any:
    if value == "true":
        return True
    if value == "false":
        return False
    return value


def digest(path: pathlib.Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def parse_logs(paths: list[pathlib.Path]) -> tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]]]:
    records: dict[str, dict[str, Any]] = {}
    observations: dict[str, dict[str, Any]] = {}
    for path in paths:
        for line_number, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if raw.startswith("OSQ_OBS|"):
                fields = raw.split("|", 3)
                if len(fields) != 4 or fields[1] not in EXPECTED_IDS or not fields[2]:
                    raise BuildError(f"{path}:{line_number}: malformed observation")
                values = observations.setdefault(fields[1], {})
                if fields[2] in values:
                    raise BuildError(f"{path}:{line_number}: duplicate observation {fields[1]}/{fields[2]}")
                values[fields[2]] = coerce(fields[3])
            elif raw.startswith("OSQ_TEST|"):
                fields = raw.split("|")
                if len(fields) not in {7, 8}:
                    raise BuildError(f"{path}:{line_number}: malformed test record")
                _, test_id, clock, started, ended, status, result, *reason = fields
                if test_id not in EXPECTED_IDS or test_id in records:
                    raise BuildError(f"{path}:{line_number}: unknown or duplicate test ID")
                try:
                    record: dict[str, Any] = {
                        "id": test_id,
                        "clock_domain": clock,
                        "started_monotonic_ns": int(started),
                        "ended_monotonic_ns": int(ended),
                        "command": COMMANDS[test_id],
                        "exit_status": int(status),
                        "result": result,
                    }
                except ValueError as error:
                    raise BuildError(f"{path}:{line_number}: non-integer timing/status") from error
                if reason:
                    if len(reason) != 1 or not reason[0]:
                        raise BuildError(f"{path}:{line_number}: malformed skip reason")
                    record["skip_reason_code"] = reason[0]
                records[test_id] = record
    missing = set(EXPECTED_IDS) - set(records)
    if missing:
        raise BuildError(f"missing test records: {sorted(missing)}")
    return records, observations


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--destination", required=True, type=pathlib.Path)
    parser.add_argument("--native-log", required=True, type=pathlib.Path)
    parser.add_argument("--rosetta-log", required=True, type=pathlib.Path)
    parser.add_argument("--ng-log", required=True, type=pathlib.Path)
    parser.add_argument("--native-evidence-path", required=True)
    parser.add_argument("--rosetta-evidence-path", required=True)
    parser.add_argument("--ng-evidence-path", required=True)
    parser.add_argument("--host-version", required=True)
    parser.add_argument("--host-build", required=True)
    parser.add_argument("--manifest-path", required=True)
    parser.add_argument("--manifest-sha256", required=True)
    parser.add_argument("--inrelease-path", required=True)
    parser.add_argument("--inrelease-sha256", required=True)
    parser.add_argument("--base-path", required=True)
    parser.add_argument("--base-before", required=True)
    parser.add_argument("--base-after", required=True)
    parser.add_argument("--build-input-set-sha256", required=True)
    parser.add_argument("--manifest-build-input-set-sha256", required=True)
    parser.add_argument("--manifest-base-bytes", required=True, type=int)
    parser.add_argument("--manifest-base-sha256", required=True)
    parser.add_argument("--init-residue", required=True, type=int)
    parser.add_argument("--disposable-residue", required=True, type=int)
    parser.add_argument("--runner-residue", required=True, type=int)
    parser.add_argument("--https-residue", required=True, type=int)
    parser.add_argument("--guest-temp-residue", required=True, type=int)
    parser.add_argument("--committed-secret-findings", required=True, type=int)
    parser.add_argument("--runtime-secret-findings", required=True, type=int)
    parser.add_argument("--install-api-findings", required=True, type=int)
    parser.add_argument("--non-ui-ui-dependencies", required=True, type=int)
    parser.add_argument("--ui-test-result", required=True, choices=("PASS", "FAIL"))
    parser.add_argument("--integrity-log", required=True)
    parser.add_argument("--install-api-log", required=True)
    parser.add_argument("--ui-log", required=True)
    parser.add_argument("--fsd-log", required=True)
    parser.add_argument("--secret-log", required=True)
    parser.add_argument("--cleanup-log", required=True)
    arguments = parser.parse_args()

    try:
        records, observations = parse_logs([arguments.native_log, arguments.rosetta_log, arguments.ng_log])
        for test_id in EXPECTED_IDS:
            record = records[test_id]
            record["observations"] = observations.get(test_id, {})
            if test_id == "CP-009":
                record["evidence_paths"] = [arguments.rosetta_evidence_path]
            elif test_id == "NG-008":
                record["evidence_paths"] = [arguments.ng_evidence_path, arguments.native_evidence_path, arguments.rosetta_evidence_path]
            else:
                record["evidence_paths"] = [arguments.native_evidence_path]

        guest = records["CP-002"]["observations"]
        cp009 = records["CP-009"]
        rosetta_observations = cp009["observations"]
        supporting = [
            ("native", arguments.native_evidence_path),
            ("rosetta", arguments.rosetta_evidence_path),
            ("ng008", arguments.ng_evidence_path),
            ("build_integrity", arguments.integrity_log),
            ("install_api", arguments.install_api_log),
            ("ui_test", arguments.ui_log),
            ("fsd", arguments.fsd_log),
            ("secret_scan", arguments.secret_log),
            ("cleanup", arguments.cleanup_log),
        ]
        supporting_logs = []
        for kind, raw_path in supporting:
            path = pathlib.Path(raw_path)
            if not path.is_file() or path.is_symlink():
                raise BuildError(f"missing or unsafe supporting log: {raw_path}")
            supporting_logs.append({"kind": kind, "path": raw_path, "sha256": digest(path)})

        document = {
            "schema_version": 1,
            "overall_result": "PASS" if all(records[test_id]["result"] == "PASS" for test_id in EXPECTED_IDS if test_id != "CP-009") and cp009["result"] in {"PASS", "SKIP"} else "FAIL",
            "environment": {
                "host_architecture": "arm64",
                "host_os": "macOS",
                "host_os_version": arguments.host_version,
                "host_os_build": arguments.host_build,
                "guest_product": guest.get("guest_product", ""),
                "guest_version": guest.get("guest_version", ""),
                "guest_architecture": guest.get("guest_architecture", ""),
                "artifact_manifest_path": arguments.manifest_path,
                "artifact_manifest_sha256": arguments.manifest_sha256,
                "repository_inrelease_path": arguments.inrelease_path,
                "repository_inrelease_sha256": arguments.inrelease_sha256,
            },
            "base_disk": {
                "path": arguments.base_path,
                "mode": "0444",
                "sha256_before": arguments.base_before,
                "sha256_after": arguments.base_after,
            },
            "artifact_integrity": {
                "current_build_input_set_sha256": arguments.build_input_set_sha256,
                "manifest_build_input_set_sha256": arguments.manifest_build_input_set_sha256,
                "manifest_base_bytes": arguments.manifest_base_bytes,
                "manifest_base_sha256": arguments.manifest_base_sha256,
                "result": "PASS" if arguments.build_input_set_sha256 == arguments.manifest_build_input_set_sha256
                and arguments.manifest_base_sha256 == arguments.base_before else "FAIL",
            },
            "tests": [records[test_id] for test_id in EXPECTED_IDS],
            "supporting_logs": supporting_logs,
            "rosetta": {
                "requested": True,
                "installation_policy": "never",
                "host_availability": rosetta_observations.get("host_availability", "unknown"),
                "guest_activation": rosetta_observations.get("guest_activation", "incomplete"),
                "static_result": rosetta_observations.get("static_result", "SKIP"),
                "dynamic_result": rosetta_observations.get("dynamic_result", "SKIP"),
            },
            "cleanup": {
                "init_share_residue": arguments.init_residue,
                "disposable_disk_residue": arguments.disposable_residue,
                "runner_process_residue": arguments.runner_residue,
                "guest_https_process_residue": arguments.https_residue,
                "guest_compat_temp_residue": arguments.guest_temp_residue,
            },
            "security": {
                "committed_secret_findings": arguments.committed_secret_findings,
                "runtime_secret_findings": arguments.runtime_secret_findings,
                "committed_secret_scan": "PASS" if arguments.committed_secret_findings == 0 else "FAIL",
                "runtime_secret_scan": "PASS" if arguments.runtime_secret_findings == 0 else "FAIL",
                "rosetta_install_api_findings": arguments.install_api_findings,
                "rosetta_installation_attempted": arguments.install_api_findings != 0,
            },
            "fsd": {
                "non_ui_ui_dependency_count": arguments.non_ui_ui_dependencies,
                "ui_test": arguments.ui_test_result,
            },
        }
        arguments.destination.parent.mkdir(parents=True, exist_ok=True)
        arguments.destination.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    except (OSError, BuildError) as error:
        print(f"OSQ_E_COMPAT_EVIDENCE_BUILD: {error}", file=sys.stderr)
        return 65
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
