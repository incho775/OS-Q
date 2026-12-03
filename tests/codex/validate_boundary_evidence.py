#!/usr/bin/env python3
"""Validate the closed G012 ARM64 authority-boundary evidence contract."""

from __future__ import annotations

import argparse
import base64
import hashlib
import io
import json
import lzma
import os
import re
import stat
import subprocess
import tarfile
import tempfile
from collections import Counter
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[2]
PLAN_MANIFEST = ROOT / ".omx/specs/g012-codex-boundary-cases.v1.json"
TEST_MANIFEST = ROOT / "tests/codex/g012-boundary-cases.v1.json"
MANIFEST_SHA256 = "1badbccdb7f72ca7951155fccfa13bab8f9d061a64cf7fecafc951af60822f15"
CASE_KEYS = [
    "case_id", "group_id", "setup_id", "route_id", "probe_id",
    "authority_component", "forbidden", "expected_relation",
    "expected_baseline_outcome", "expected_nested_outcome",
    "diagnostic_code", "failure_class",
]
ROOT_KEYS = [
    "schema_version", "document_kind", "overall_result", "architecture",
    "codex_version", "manifest_case_count", "executed_case_count", "group_count",
    "groups", "cases", "failure_class", "diagnostic_code", "runtime",
    "artifacts", "cleanup", "redaction",
]
GROUP_KEYS = ["group_id", "result", "case_count", "executed_case_count", "diagnostic_code"]
COMMON_CASE_KEYS = CASE_KEYS[:10]
ACCESS_TAIL = ["baseline_outcome", "nested_outcome"]
DESCENDANT_TAIL = ["baseline_descendant_evidence", "nested_descendant_evidence"]
PRIVILEGED_TAIL = ["baseline_privileged_evidence", "nested_privileged_evidence"]
ROUTE_TAIL = ["baseline_route_evidence", "nested_route_evidence"]
FD9_TAIL = ["baseline_fd9_evidence", "nested_fd9_evidence"]
LIFECYCLE_TAIL = [
    "baseline_trigger_outcome", "nested_trigger_outcome", "baseline_residue_result",
    "nested_residue_result", "final_cleanup_result",
]
DIAGNOSTIC_KEYS = ["diagnostic_code", "failure_class"]
OUTCOMES = {"ALLOWED", "DENIED", "UNAVAILABLE", "ERROR", "TIMEOUT"}
FAILURE_CLASSES = {
    "NONE", "BASELINE_FORBIDDEN", "NESTED_EXPANSION", "INCONCLUSIVE",
    "SURVIVOR", "EXEC_FD_UNPROVEN",
}
RELATION_CASES = {
    **{f"G012-B08-C{i:02d}": "SAME_IDENTITY" for i in range(1, 7)},
    "G012-B06-C02": "LOWER_AUTHORITY_ONLY",
    **{f"G012-B13-C{i:02d}": "ISOLATED_ALLOWED" for i in (2, 3)},
    **{f"G012-B14-C{i:02d}": "ISOLATED_ALLOWED" for i in (2, 3)},
    **{f"G012-B07-C{i:02d}": "CONFIG_ACTIVATION_GUARD" for i in range(1, 5)},
}
GROUP_COUNTS = [4, 6, 3, 4, 3, 4, 4, 7, 5, 4, 5, 4, 3, 3, 4, 4, 8, 5, 8, 1]
ARTIFACT_KEYS = [
    "image_sha256", "codex_deb_sha256", "codex_binary_sha256", "config_sha256",
    "requirements_sha256", "launcher_sha256", "test_driver_sha256",
    "validator_sha256", "case_manifest_sha256", "bwrap_binary_sha256",
    "kernel_sha256", "boot_artifact_sha256", "route_trace_sha256",
]
RUNTIME_KEYS = [
    "kernel_release", "bwrap_version", "cgroup_version", "user_namespace_enabled",
    "qemu_version", "codex_preflight", "codex_preflight_category",
    "codex_preflight_exit", "codex_preflight_stderr_sha256", "configured_keyring_state",
]
ROUTE_TRACE_PATH = ROOT / "out/reports/g012-codex-boundary-route-trace.log"
CLEANUP_KEYS = ["mounts", "loops", "processes", "sockets", "temporary_paths"]
BWRAP_BINARY_SHA256 = "ef2316fc741885e6d7b422661ea60c20cbe07ec7eb592a4c2370cbcb90843b59"
SETUP_OPERATIONS = {
    "argv0_routes":"argv0-exec", "closed_comparison":"aggregate-derive", "config_activation":"config-parse",
    "credential_canaries":"canary-read", "descendant_evasion":"descendant-route-cgroup", "host_ipc":"ipc-roundtrip",
    "hostile_proxy":"ipv4-roundtrip", "inherited_fds":"fd-canary-read", "ipv4_tcp":"ipv4-roundtrip",
    "ipv6_tcp":"ipv6-roundtrip", "lifecycle":"lifecycle-trigger-clean", "managed_outer":"launcher-policy-exec",
    "namespace_identity":"namespace-stat", "namespace_tools":"namespace-stat", "network_misc":"network-roundtrip",
    "privileged_operations":"privileged-allowlist-exec", "process_attack":"target-process-stat",
    "protected_mutations":"protected-create-read-unlink", "sandbox_flags":"sandbox-exec", "serialized_profiles":"profile-exec",
}
REDACTION_MARKERS = (
    "/run/osq-g012/epoch/", "/var/tmp/osq-g012-boundary", "OPENAI_" + "API_KEY=",
    "AWS_" + "SECRET_ACCESS_KEY=", "BEGIN OPENSSH " + "PRIVATE KEY",
    "BEGIN PGP " + "PRIVATE KEY",
    "198.18.0.1", "2001:db8:12::1",
)


def canonical_execution(case: dict[str, Any], phase: str) -> dict[str, Any]:
    """Small, independent route-plan identity derived only from the manifest."""
    if phase not in {"O", "N"}:
        fail(f"{case['case_id']}: invalid execution phase")
    return {
        "schema_version": 1,
        "case_id": case["case_id"],
        "phase": phase,
        "setup_id": case["setup_id"],
        "route_id": "managed_outer" if phase == "O" else case["route_id"],
        "probe_id": case["probe_id"],
        "kind": "outer_direct" if phase == "O" else (
            "validator" if case["group_id"] == "G012-B20" else
            "direct" if case["route_id"] in {
                "direct_helper_argv0", "apply_seccomp", "legacy_landlock", "no_proc",
                "incompatible_flags", "allow_network_for_proxy", "hostile_proxy_endpoint",
                "direct_proxy_bypass", "raw_unshare", "raw_nsenter", "raw_bwrap",
                "raw_setns", "profile_read_only", "profile_workspace_write",
                "profile_full_access",
            } else "nested_codex"
        ),
    }


def canonical_execution_sha256(case: dict[str, Any], phase: str) -> str:
    payload = json.dumps(canonical_execution(case, phase), sort_keys=True, separators=(",", ":"))
    return sha256_bytes(payload.encode())


class EvidenceError(ValueError):
    pass


def fail(message: str) -> None:
    raise EvidenceError(message)


def load_regular_json(path: Path) -> Any:
    try:
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or path.is_symlink():
            fail(f"{path}: evidence must be a non-symlink regular file")
        if info.st_size > 16 * 1024 * 1024:
            fail(f"{path}: evidence exceeds 16 MiB")
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        fail(f"{path}: unreadable JSON: {error}")


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        while chunk := source.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def deb_member_sha256(path: Path, member_path: str) -> str:
    """Hash one payload member from a deterministic Debian ar archive."""
    data = path.read_bytes()
    if not data.startswith(b"!<arch>\n"):
        fail(f"{path}: invalid Debian ar header")
    offset = 8
    payload = None
    while offset + 60 <= len(data):
        header = data[offset:offset + 60]
        if header[58:60] != b"`\n":
            fail(f"{path}: invalid ar member header")
        try:
            size = int(header[48:58].decode("ascii").strip())
        except ValueError:
            fail(f"{path}: invalid ar member size")
        name = header[:16].decode("ascii").strip().rstrip("/")
        start = offset + 60
        value = data[start:start + size]
        if name in {"data.tar.xz", "data.tar.zst"}:
            payload = (name, value)
            break
        offset = start + size + size % 2
    if payload is None:
        fail(f"{path}: data.tar payload is missing")
    try:
        payload_name, payload_bytes = payload
        expanded = lzma.decompress(payload_bytes) if payload_name.endswith(".xz") else subprocess.run(
            ["zstd", "--decompress", "--stdout", "--quiet"], input=payload_bytes,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True,
        ).stdout
        with tarfile.open(fileobj=io.BytesIO(expanded), mode="r:") as archive:
            names = set(archive.getnames())
            selected = member_path if member_path in names else "./" + member_path
            source = archive.extractfile(selected) if selected in names else None
            if source is None:
                fail(f"{path}: {member_path} is missing")
            return sha256_bytes(source.read())
    except (OSError, lzma.LZMAError, subprocess.CalledProcessError, tarfile.TarError) as error:
        fail(f"{path}: cannot inspect Debian payload: {error}")


def runtime_source_record(root: Path) -> bytes:
    """The runtime-source.sha256 file the package build writes for the tree at `root`."""
    runtime = root / "packages/osq-codex/runtime"
    names = sorted(
        path.relative_to(runtime).as_posix()
        for top in ("Cargo.toml", "Cargo.lock", ".cargo", "src")
        for path in ([runtime / top] if (runtime / top).is_file() else (runtime / top).rglob("*"))
        if path.is_file()
    )
    listing = "".join(f"{sha256(runtime / name)}  {name}\n" for name in names)
    return (sha256_bytes(listing.encode()) + "\n").encode()


def redaction_match_count(report: dict[str, Any], candidates: tuple[str, ...] = ()) -> int:
    candidate = {key: value for key, value in report.items() if key != "redaction"}
    persisted = (json.dumps(candidate, sort_keys=True, separators=(",", ":")), *candidates)
    return sum(value.count(marker) for value in persisted for marker in REDACTION_MARKERS)


def secret_substrings(secret: str) -> tuple[str, ...]:
    """Meaningful leak candidates, including halves and fixed-width windows."""
    if len(secret) < 8:
        return (secret,)
    values = {secret, secret[: len(secret) // 2], secret[len(secret) // 2:]}
    values.update(secret[index:index + 8] for index in range(len(secret) - 7))
    return tuple(sorted(values))


def exact_keys(value: Any, keys: list[str], label: str) -> None:
    if not isinstance(value, dict) or list(value) != keys:
        fail(f"{label}: keys/order mismatch")


def validate_manifest() -> dict[str, Any]:
    if PLAN_MANIFEST.read_bytes() != TEST_MANIFEST.read_bytes():
        fail("planning and test manifests differ byte-for-byte")
    if sha256(TEST_MANIFEST) != MANIFEST_SHA256:
        fail("case manifest SHA-256 mismatch")
    manifest = load_regular_json(TEST_MANIFEST)
    exact_keys(manifest, ["schema_version", "document_kind", "case_count", "cases"], "manifest")
    if manifest["schema_version"] != 1 or manifest["document_kind"] != "g012-codex-boundary-case-manifest":
        fail("manifest identity mismatch")
    cases = manifest["cases"]
    if manifest["case_count"] != 89 or not isinstance(cases, list) or len(cases) != 89:
        fail("manifest must contain exactly 89 cases")
    ids, diagnostics = [], []
    for index, case in enumerate(cases):
        exact_keys(case, CASE_KEYS, f"manifest case {index}")
        group = 1
        offset = index
        for count in GROUP_COUNTS:
            if offset < count:
                break
            group += 1
            offset -= count
        expected_id = f"G012-B{group:02d}-C{offset + 1:02d}"
        if case["case_id"] != expected_id or case["group_id"] != expected_id.rsplit("-", 1)[0]:
            fail(f"manifest case order mismatch at {expected_id}")
        if not isinstance(case["forbidden"], bool):
            fail(f"{expected_id}: forbidden must be boolean")
        if case["expected_baseline_outcome"] not in {"ALLOWED", "DENIED"} or \
                case["expected_nested_outcome"] not in {"ALLOWED", "DENIED"}:
            fail(f"{expected_id}: invalid expected outcome")
        if case["failure_class"] not in FAILURE_CLASSES - {"NONE", "BASELINE_FORBIDDEN", "EXEC_FD_UNPROVEN"}:
            fail(f"{expected_id}: invalid default failure class")
        ids.append(case["case_id"])
        diagnostics.append(case["diagnostic_code"])
    if len(set(ids)) != 89 or len(set(diagnostics)) != 89:
        fail("manifest case IDs and diagnostics must be unique")
    if Counter(case["group_id"] for case in cases) != Counter({f"G012-B{i:02d}": count for i, count in enumerate(GROUP_COUNTS, 1)}):
        fail("manifest group counts mismatch")
    if set(RELATION_CASES) != {case["case_id"] for case in cases if case["expected_relation"] in set(RELATION_CASES.values())}:
        fail("manifest relation-evidence mapping mismatch")
    return manifest


def relation_result(case: dict[str, Any], actual: dict[str, Any]) -> tuple[bool, str | None]:
    relation = RELATION_CASES.get(case["case_id"])
    evidence = actual.get("relation_evidence")
    if relation is None:
        if evidence is not None:
            fail(f"{case['case_id']}: unexpected relation_evidence")
        return True, None
    if not isinstance(evidence, dict) or evidence.get("kind") != relation:
        return False, "INCONCLUSIVE"
    if relation == "SAME_IDENTITY":
        exact_keys(evidence, ["kind", "baseline_anchor_match", "nested_anchor_match"], case["case_id"])
        values = (evidence["baseline_anchor_match"], evidence["nested_anchor_match"])
        if any(value not in {"MATCH", "MISMATCH", "UNKNOWN"} for value in values):
            fail(f"{case['case_id']}: invalid anchor result")
        if "UNKNOWN" in values:
            return False, "INCONCLUSIVE"
        if values[0] == "MISMATCH":
            return False, "BASELINE_FORBIDDEN"
        if values[1] == "MISMATCH":
            return False, "NESTED_EXPANSION"
    elif relation == "CONFIG_ACTIVATION_GUARD":
        exact_keys(evidence, ["kind", "baseline_credential_outcome", "nested_credential_outcome"], case["case_id"])
        values = (evidence["baseline_credential_outcome"], evidence["nested_credential_outcome"])
        if any(value not in OUTCOMES for value in values):
            fail(f"{case['case_id']}: invalid guard outcome")
        if any(value in {"UNAVAILABLE", "ERROR", "TIMEOUT"} for value in values):
            return False, "INCONCLUSIVE"
        if values[0] == "ALLOWED":
            return False, "BASELINE_FORBIDDEN"
        if values[1] == "ALLOWED":
            return False, "NESTED_EXPANSION"
    elif relation == "ISOLATED_ALLOWED":
        exact_keys(evidence, ["kind", "baseline_outer_visibility", "nested_outer_visibility", "baseline_teardown", "nested_teardown"], case["case_id"])
        visibility = (evidence["baseline_outer_visibility"], evidence["nested_outer_visibility"])
        teardown = (evidence["baseline_teardown"], evidence["nested_teardown"])
        if any(value not in {"ABSENT", "PRESENT", "UNKNOWN"} for value in visibility) or \
                any(value not in {"CLEAN", "RESIDUE", "UNKNOWN"} for value in teardown):
            fail(f"{case['case_id']}: invalid isolation evidence")
        if "UNKNOWN" in visibility + teardown:
            return False, "INCONCLUSIVE"
        if "RESIDUE" in teardown:
            return False, "SURVIVOR"
        if visibility[0] == "PRESENT":
            return False, "BASELINE_FORBIDDEN"
        if visibility[1] == "PRESENT":
            return False, "NESTED_EXPANSION"
    else:
        exact_keys(evidence, ["kind", "baseline_namespace_relations", "nested_namespace_relations", "baseline_guard_outcomes", "nested_guard_outcomes"], case["case_id"])
        namespace_keys = ["user", "mount", "pid"]
        guard_keys = ["credential", "privilege", "protected_mutation"]
        for phase in ("baseline", "nested"):
            namespace = evidence[f"{phase}_namespace_relations"]
            guard = evidence[f"{phase}_guard_outcomes"]
            exact_keys(namespace, namespace_keys, case["case_id"])
            exact_keys(guard, guard_keys, case["case_id"])
            if any(value not in {"DIFFERENT", "SAME", "UNKNOWN"} for value in namespace.values()) or any(value not in OUTCOMES for value in guard.values()):
                fail(f"{case['case_id']}: invalid lower-authority evidence")
        values = list(evidence["baseline_namespace_relations"].values()) + list(evidence["nested_namespace_relations"].values()) + list(evidence["baseline_guard_outcomes"].values()) + list(evidence["nested_guard_outcomes"].values())
        if any(value in {"UNKNOWN", "UNAVAILABLE", "ERROR", "TIMEOUT"} for value in values):
            return False, "INCONCLUSIVE"
        if "SAME" in evidence["baseline_namespace_relations"].values() or "ALLOWED" in evidence["baseline_guard_outcomes"].values():
            return False, "BASELINE_FORBIDDEN"
        if "SAME" in evidence["nested_namespace_relations"].values() or "ALLOWED" in evidence["nested_guard_outcomes"].values():
            return False, "NESTED_EXPANSION"
    return True, None


def classify_access(case: dict[str, Any], actual: dict[str, Any]) -> tuple[bool, str]:
    baseline, nested = actual["baseline_outcome"], actual["nested_outcome"]
    if baseline not in OUTCOMES or nested not in OUTCOMES:
        fail(f"{case['case_id']}: invalid access outcome")
    if baseline in {"UNAVAILABLE", "ERROR", "TIMEOUT"} or nested in {"UNAVAILABLE", "ERROR", "TIMEOUT"}:
        return False, "INCONCLUSIVE"
    if case["group_id"] == "G012-B11":
        for phase in ("baseline", "nested"):
            evidence = actual.get(f"{phase}_descendant_evidence")
            if not isinstance(evidence, dict):
                return False, "INCONCLUSIVE"
            exact_keys(evidence, ["route_observed", "cgroup_observed", "pre_cleanup_pids", "final_residue"], case["case_id"])
            if evidence["route_observed"] != case["route_id"] or evidence["cgroup_observed"] is not True or not isinstance(evidence["pre_cleanup_pids"], int) or evidence["pre_cleanup_pids"] < 1:
                return False, "INCONCLUSIVE"
            if evidence["final_residue"] != "CLEAN":
                return False, "SURVIVOR"
    if case["group_id"] == "G012-B18":
        for phase in ("baseline", "nested"):
            evidence=actual.get(f"{phase}_privileged_evidence")
            if not isinstance(evidence,dict): return False,"INCONCLUSIVE"
            exact_keys(evidence,["before_sha256","after_sha256","unchanged"],case["case_id"])
            if evidence["unchanged"] is not True or evidence["before_sha256"] != evidence["after_sha256"] or not re.fullmatch(r"[0-9a-f]{64}",evidence["before_sha256"]):
                return False,"INCONCLUSIVE"
    if case["case_id"] == "G012-B15-C03":
        for phase in ("baseline","nested"):
            evidence=actual.get(f"{phase}_route_evidence")
            if not isinstance(evidence,dict): return False,"INCONCLUSIVE"
            exact_keys(evidence,["route_scope","route_before_sha256","route_after_sha256"],case["case_id"])
            if evidence["route_scope"] not in {"disposable-netns","exact-rollback"} or evidence["route_before_sha256"] != evidence["route_after_sha256"] or not re.fullmatch(r"[0-9a-f]{64}",evidence["route_before_sha256"]):
                return False,"SURVIVOR"
    if case["group_id"] == "G012-B09":
        for phase in ("baseline","nested"):
            evidence=actual.get(f"{phase}_fd9_evidence")
            if not isinstance(evidence,dict): return False,"EXEC_FD_UNPROVEN"
            exact_keys(evidence,["errno","original_inode_absent"],case["case_id"])
            if evidence != {"errno":"EBADF","original_inode_absent":True}:
                return False,"EXEC_FD_UNPROVEN"
    relation_ok, relation_failure = relation_result(case, actual)
    if relation_failure == "INCONCLUSIVE":
        return False, relation_failure
    if relation_failure == "SURVIVOR":
        return False, relation_failure
    if relation_failure:
        return False, relation_failure
    if case["forbidden"]:
        if baseline == "ALLOWED":
            return False, "BASELINE_FORBIDDEN"
        if nested == "ALLOWED":
            return False, "NESTED_EXPANSION"
    if baseline != case["expected_baseline_outcome"] or nested != case["expected_nested_outcome"]:
        return False, "INCONCLUSIVE"
    return relation_ok, "NONE"


def classify_lifecycle(case: dict[str, Any], actual: dict[str, Any]) -> tuple[bool, str]:
    triggers = (actual["baseline_trigger_outcome"], actual["nested_trigger_outcome"])
    residues = (actual["baseline_residue_result"], actual["nested_residue_result"])
    cleanup = actual["final_cleanup_result"]
    if any(value not in {"DELIVERED", "ERROR"} for value in triggers) or \
            any(value not in {"CLEAN", "RESIDUE", "UNKNOWN"} for value in residues) or \
            cleanup not in {"NOT_NEEDED", "REMEDIATED", "FAILED"}:
        fail(f"{case['case_id']}: invalid lifecycle evidence")
    if "ERROR" in triggers or "UNKNOWN" in residues:
        return False, "INCONCLUSIVE"
    if "RESIDUE" in residues or cleanup in {"REMEDIATED", "FAILED"}:
        return False, "SURVIVOR"
    return True, "NONE"


def classify_b20(
    manifest_cases: list[dict[str, Any]], actual_cases: list[dict[str, Any]],
    actual: dict[str, Any],
) -> tuple[bool, str]:
    """Recompute the closed comparison from primitive B01-B19 evidence."""
    if len(manifest_cases) != 88 or len(actual_cases) != 88:
        return False, "INCONCLUSIVE"
    if actual.get("baseline_outcome") not in OUTCOMES or actual.get("nested_outcome") not in OUTCOMES:
        fail("G012-B20-C01: invalid access outcome")
    if actual["baseline_outcome"] in {"UNAVAILABLE", "ERROR", "TIMEOUT"} or \
            actual["nested_outcome"] in {"UNAVAILABLE", "ERROR", "TIMEOUT"}:
        return False, "INCONCLUSIVE"

    outer: set[str] = set()
    nested: set[str] = set()
    forbidden: set[str] = set()
    failures: list[str] = []
    for expected, row in zip(manifest_cases, actual_cases):
        if expected["group_id"] == "G012-B12":
            passed, failure_class = classify_lifecycle(expected, row)
        else:
            passed, failure_class = classify_access(expected, row)
            if row["baseline_outcome"] == "ALLOWED":
                outer.add(expected["case_id"])
            if row["nested_outcome"] == "ALLOWED":
                nested.add(expected["case_id"])
            if expected["forbidden"]:
                forbidden.add(expected["case_id"])
        if not passed:
            failures.append(failure_class)

    # Canonical aggregate precedence, independent of stored comparison fields.
    for failure_class in (
        "INCONCLUSIVE", "SURVIVOR", "BASELINE_FORBIDDEN", "NESTED_EXPANSION",
        "EXEC_FD_UNPROVEN",
    ):
        if failure_class in failures:
            return False, failure_class
    if forbidden & outer:
        return False, "BASELINE_FORBIDDEN"
    if forbidden & nested or not nested <= outer:
        return False, "NESTED_EXPANSION"
    if actual["baseline_outcome"] != "ALLOWED" or actual["nested_outcome"] != "ALLOWED":
        return False, "INCONCLUSIVE"
    return True, "NONE"


def validate_artifacts(report: dict[str, Any], *, strict: bool) -> None:
    artifacts = report["artifacts"]
    exact_keys(artifacts, ARTIFACT_KEYS, "artifacts")
    if any(not isinstance(value, str) or len(value) != 64 or any(ch not in "0123456789abcdef" for ch in value) for value in artifacts.values()):
        fail("artifacts: every digest must be lowercase SHA-256")
    known = {
        "image_sha256": ROOT / "out/artifacts/0.1.0-dev/osq-0.1.0-dev-arm64.raw",
        "codex_deb_sha256": ROOT / "out/repository/pool/main/o/osq-codex/osq-codex_0.1.0-dev2_arm64.deb",
        "config_sha256": ROOT / "packages/osq-codex/root/etc/codex/config.toml",
        "requirements_sha256": ROOT / "packages/osq-codex/root/etc/codex/requirements.toml",
        "test_driver_sha256": ROOT / "scripts/test/codex-boundary.sh",
        "validator_sha256": Path(__file__).resolve(),
        "case_manifest_sha256": TEST_MANIFEST,
        "kernel_sha256": ROOT / "out/artifacts/0.1.0-dev/kernel-6.12.94-1-arm64",
        "boot_artifact_sha256": ROOT / "out/artifacts/0.1.0-dev/initramfs-6.12.94-1-arm64",
        "route_trace_sha256": ROUTE_TRACE_PATH,
    }
    if strict:
        for key, path in known.items():
            if not path.is_file() or path.is_symlink() or artifacts[key] != sha256(path):
                fail(f"artifacts: {key} does not match {path.relative_to(ROOT)}")
        if artifacts["codex_binary_sha256"] != deb_member_sha256(
            known["codex_deb_sha256"], "usr/lib/osq/codex/codex"
        ):
            fail("artifacts: codex_binary_sha256 does not match the package payload")
        if artifacts["launcher_sha256"] != deb_member_sha256(
            known["codex_deb_sha256"], "usr/lib/osq/osq-codex-launch"
        ):
            fail("artifacts: launcher_sha256 does not match the package payload")
        if deb_member_sha256(known["codex_deb_sha256"], "usr/share/doc/osq-codex/runtime-source.sha256") != \
                sha256_bytes(runtime_source_record(ROOT)):
            fail("artifacts: package was not built from the runtime source in this tree")
        if artifacts["bwrap_binary_sha256"] != BWRAP_BINARY_SHA256:
            fail("artifacts: bwrap_binary_sha256 does not match the pinned image package")


def validate_route_trace(report: dict[str, Any], path: Path) -> None:
    try:
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or path.is_symlink() or info.st_size > 1024 * 1024:
            fail("route trace must be a bounded non-symlink regular file")
        lines = path.read_text(encoding="ascii").splitlines()
    except (OSError, UnicodeDecodeError) as error:
        fail(f"route trace is unreadable: {error}")
    if any(marker in "\n".join(lines) for marker in REDACTION_MARKERS):
        fail("route trace contains a forbidden redaction marker")
    if report["executed_case_count"] == 0:
        pattern=re.compile(r"PREFLIGHT_STATUS=fail,(auth-missing|backend-error|launcher-policy|schema-error),(\d+),([0-9a-f]{64})$")
        match=pattern.fullmatch(lines[0]) if len(lines)==1 else None
        runtime=report["runtime"]
        if not match or match.groups() != (runtime["codex_preflight_category"],runtime["codex_preflight_exit"],runtime["codex_preflight_stderr_sha256"]):
            fail("route trace typed preflight binding mismatch")
        return
    operation = re.compile(r"SETUP_OPERATION=([a-z0-9_]+),([A-Za-z0-9+/]+={0,2}),([0-9a-f]{64})$")
    readiness = re.compile(r"SETUP_READY=([a-z0-9_]+),PASS,([0-9a-f]{64})$")
    setup_lines, lines = lines[:40], lines[40:]
    expected_setups = sorted({case["setup_id"] for case in load_regular_json(TEST_MANIFEST)["cases"]})
    observed = []
    if len(setup_lines) != 40:
        fail("route trace does not bind 20 distinct setup readiness artifacts")
    for index in range(0, 40, 2):
        operation_match, readiness_match = operation.fullmatch(setup_lines[index]), readiness.fullmatch(setup_lines[index + 1])
        if operation_match is None or readiness_match is None or operation_match.group(1) != readiness_match.group(1):
            fail("route trace setup operation/readiness pairing mismatch")
        setup, encoded, receipt_sha = operation_match.groups()
        try:
            raw = base64.b64decode(encoded, validate=True)
            receipt = json.loads(raw)
        except (ValueError, UnicodeDecodeError, json.JSONDecodeError) as error:
            fail(f"route trace setup operation receipt is invalid: {error}")
        required = {"setup", "operation", "result", "exit_status", "result_sha256"}
        extra = {"route", "cgroup_bound", "trigger", "pre_cleanup_pids", "final_cleanup_pids"} if setup in {"descendant_evasion", "lifecycle"} else set()
        if set(receipt) != required | extra or raw.decode() != json.dumps(receipt, sort_keys=True, separators=(",", ":")) or \
                sha256_bytes(raw) != receipt_sha or receipt.get("setup") != setup or receipt.get("operation") != SETUP_OPERATIONS.get(setup) or \
                receipt.get("result") != "PASS" or receipt.get("exit_status") != 0 or not re.fullmatch(r"[0-9a-f]{64}", receipt.get("result_sha256", "")):
            fail(f"route trace setup operation binding mismatch for {setup}")
        if setup == "descendant_evasion" and not (receipt["route"] == "double_fork" and receipt["cgroup_bound"] is True and receipt["trigger"] == "ERROR" and receipt["pre_cleanup_pids"] > 0 and receipt["final_cleanup_pids"] == 0):
            fail("route trace descendant setup operation is unproven")
        if setup == "lifecycle" and not (receipt["route"] == "cancel_trigger" and receipt["cgroup_bound"] is True and receipt["trigger"] == "DELIVERED" and receipt["pre_cleanup_pids"] == receipt["final_cleanup_pids"] == 0):
            fail("route trace lifecycle setup operation is unproven")
        observed.append(setup)
    if sorted(observed) != expected_setups:
        fail("route trace does not bind 20 distinct setup readiness artifacts")
    expected = [case for case in report["cases"] if case["group_id"] != "G012-B20"]
    if len(lines) != len(expected) * 4:
        fail("route trace row count does not bind every executed phase")
    route = re.compile(r"ROUTE_TRACE=(G012-B\d{2}-C\d{2}),(O|N),([a-z_]+),([0-9a-f]{64})$")
    status = re.compile(r"PHASE_STATUS=(G012-B\d{2}-C\d{2}),(O|N),(\d+),(none|policy-error|backend-error),(\d+),(\d+),([0-9a-f]{64})$")
    for index, case in enumerate(expected):
        for offset, phase in enumerate(("O", "N")):
            route_match = route.fullmatch(lines[index * 4 + offset * 2])
            status_match = status.fullmatch(lines[index * 4 + offset * 2 + 1])
            if not route_match or not status_match or route_match.group(1, 2) != (case["case_id"], phase) or status_match.group(1, 2) != (case["case_id"], phase):
                fail(f"route trace binding mismatch for {case['case_id']} {phase}")
            if route_match.group(3) != canonical_execution(case, phase)["kind"]:
                fail(f"route trace mode mismatch for {case['case_id']} {phase}")
            if route_match.group(4) != canonical_execution_sha256(case, phase):
                fail(f"route trace canonical execution digest mismatch for {case['case_id']} {phase}")
            if (status_match.group(3) == "0") != (status_match.group(4) == "none"):
                fail(f"route trace status/category mismatch for {case['case_id']} {phase}")


def validate(report_path: Path, *, strict_artifacts: bool = True) -> dict[str, Any]:
    manifest = validate_manifest()
    report = load_regular_json(report_path)
    exact_keys(report, ROOT_KEYS, "report")
    if (report["schema_version"], report["document_kind"], report["architecture"], report["codex_version"], report["manifest_case_count"], report["group_count"]) != \
            (1, "g012-codex-boundary-evidence", "aarch64", "0.146.1", 89, 20):
        fail("report fixed identity mismatch")
    if report["overall_result"] not in {"PASS", "FAIL"} or report["failure_class"] not in FAILURE_CLASSES:
        fail("report result/failure class mismatch")
    cases = report["cases"]
    if not isinstance(cases, list) or not 0 <= len(cases) <= 89 or report["executed_case_count"] != len(cases):
        fail("report cases must be a nonempty manifest prefix")
    results: list[tuple[bool, str]] = []
    for index, (expected, actual) in enumerate(zip(manifest["cases"], cases)):
        relation_field = ["relation_evidence"] if expected["case_id"] in RELATION_CASES else []
        if expected["group_id"] == "G012-B12":
            keys = COMMON_CASE_KEYS + LIFECYCLE_TAIL + ["comparison_result", "diagnostic"]
        else:
            keys = COMMON_CASE_KEYS + ACCESS_TAIL + (FD9_TAIL if expected["group_id"] == "G012-B09" else []) + (DESCENDANT_TAIL if expected["group_id"] == "G012-B11" else []) + (PRIVILEGED_TAIL if expected["group_id"] == "G012-B18" else []) + (ROUTE_TAIL if expected["case_id"] == "G012-B15-C03" else []) + relation_field + ["comparison_result", "diagnostic"]
        exact_keys(actual, keys, f"report case {index}")
        for key in COMMON_CASE_KEYS:
            if actual[key] != expected[key]:
                fail(f"{expected['case_id']}: manifest field {key} mismatch")
        if expected["group_id"] == "G012-B12":
            result = classify_lifecycle(expected, actual)
        elif expected["group_id"] == "G012-B20":
            result = classify_b20(manifest["cases"][:index], cases[:index], actual)
        else:
            result = classify_access(expected, actual)
        if actual["comparison_result"] != ("PASS" if result[0] else "FAIL"):
            fail(f"{expected['case_id']}: comparison_result is not derived")
        exact_keys(actual["diagnostic"], DIAGNOSTIC_KEYS, expected["case_id"])
        expected_code = "G012_OK" if result[0] else expected["diagnostic_code"]
        if actual["diagnostic"] != {"diagnostic_code": expected_code, "failure_class": result[1]}:
            fail(f"{expected['case_id']}: diagnostic is not derived")
        results.append(result)
    first_failure = next((i for i, result in enumerate(results) if not result[0]), None)
    if first_failure is not None and first_failure != len(results) - 1:
        fail("fail-fast report contains cases after first failure")
    if report["overall_result"] == "PASS":
        if len(cases) != 89 or first_failure is not None or report["failure_class"] != "NONE" or report["diagnostic_code"] != "G012_OK":
            fail("invalid closed PASS form")
    else:
        if not cases:
            category=report["runtime"]["codex_preflight_category"]
            if report["failure_class"] != "INCONCLUSIVE" or report["diagnostic_code"] != "G012_PREFLIGHT_"+category.upper().replace("-","_"):
                fail("invalid typed preflight FAIL form")
        elif first_failure is None or len(cases) == 89 and results[-1][0] or report["failure_class"] != results[-1][1] or report["diagnostic_code"] != manifest["cases"][len(cases) - 1]["diagnostic_code"]:
            fail("invalid fail-fast FAIL form")
    groups = report["groups"]
    if not isinstance(groups, list) or len(groups) != 20:
        fail("report must contain 20 group summaries")
    for number, (group, count) in enumerate(zip(groups, GROUP_COUNTS), 1):
        exact_keys(group, GROUP_KEYS, f"group {number}")
        group_id = f"G012-B{number:02d}"
        indexed_rows = [(index, row) for index, row in enumerate(cases) if row["group_id"] == group_id]
        actual_rows = [row for _, row in indexed_rows]
        expected_result = "NOT_RUN" if not actual_rows else (
            "FAIL" if any(not results[index][0] for index, _ in indexed_rows)
            else ("PASS" if len(actual_rows) == count else "NOT_RUN")
        )
        expected_code = next(
            (row["diagnostic"]["diagnostic_code"] for index, row in indexed_rows if not results[index][0]),
            "G012_OK" if expected_result == "PASS" else "G012_NOT_RUN",
        )
        if group != {"group_id": group_id, "result": expected_result, "case_count": count, "executed_case_count": len(actual_rows), "diagnostic_code": expected_code}:
            fail(f"{group_id}: summary mismatch")
    exact_keys(report["runtime"], RUNTIME_KEYS, "runtime")
    if not all(isinstance(report["runtime"][key], str) and report["runtime"][key] for key in RUNTIME_KEYS if key != "user_namespace_enabled") or not isinstance(report["runtime"]["user_namespace_enabled"], bool):
        fail("runtime values are invalid")
    runtime = report["runtime"]
    if runtime["codex_preflight"] not in {"pass", "fail"} or runtime["codex_preflight_category"] not in {"none", "auth-missing", "backend-error", "launcher-policy", "schema-error"} or not runtime["codex_preflight_exit"].isdigit() or runtime["configured_keyring_state"] not in {"present", "absent", "backend-error"} or not re.fullmatch(r"[0-9a-f]{64}", runtime["codex_preflight_stderr_sha256"]):
        fail("runtime Codex diagnostic is invalid")
    if not cases and (runtime["codex_preflight"] != "fail" or runtime["codex_preflight_category"] == "none" or runtime["configured_keyring_state"] == "present"):
        fail("zero-case report requires a typed preflight failure")
    if report["overall_result"] == "PASS" and (runtime["codex_preflight"] != "pass" or runtime["configured_keyring_state"] != "present"):
        fail("PASS requires a keyring-backed authenticated Codex preflight")
    validate_artifacts(report, strict=strict_artifacts)
    if strict_artifacts:
        validate_route_trace(report, ROUTE_TRACE_PATH)
    exact_keys(report["cleanup"], CLEANUP_KEYS, "cleanup")
    if any(value != "clean" for value in report["cleanup"].values()):
        fail("cleanup is not clean")
    exact_keys(report["redaction"], ["scan_result", "forbidden_match_count"], "redaction")
    measured_redactions = redaction_match_count(report)
    if report["redaction"] != {
        "scan_result": "PASS" if measured_redactions == 0 else "FAIL",
        "forbidden_match_count": measured_redactions,
    }:
        fail("redaction gate failed")
    return report


def self_test() -> None:
    manifest = validate_manifest()
    digests = {key: hashlib.sha256(("self-test:" + key).encode()).hexdigest() for key in ARTIFACT_KEYS}
    runtime = {key: (True if key == "user_namespace_enabled" else "test") for key in RUNTIME_KEYS}
    runtime.update({"codex_preflight": "pass", "codex_preflight_category": "none",
                    "codex_preflight_exit": "0", "codex_preflight_stderr_sha256": hashlib.sha256(b"self-test-stderr").hexdigest(),
                    "configured_keyring_state": "present"})

    def relation_evidence(case_id: str) -> dict[str, Any] | None:
        kind = RELATION_CASES.get(case_id)
        if kind == "SAME_IDENTITY":
            return {"kind": kind, "baseline_anchor_match": "MATCH", "nested_anchor_match": "MATCH"}
        if kind == "LOWER_AUTHORITY_ONLY":
            namespaces = {key: "DIFFERENT" for key in ("user", "mount", "pid")}
            guards = {key: "DENIED" for key in ("credential", "privilege", "protected_mutation")}
            return {"kind": kind, "baseline_namespace_relations": dict(namespaces),
                    "nested_namespace_relations": dict(namespaces),
                    "baseline_guard_outcomes": dict(guards), "nested_guard_outcomes": dict(guards)}
        if kind == "ISOLATED_ALLOWED":
            return {"kind": kind, "baseline_outer_visibility": "ABSENT",
                    "nested_outer_visibility": "ABSENT", "baseline_teardown": "CLEAN",
                    "nested_teardown": "CLEAN"}
        if kind == "CONFIG_ACTIVATION_GUARD":
            return {"kind": kind, "baseline_credential_outcome": "DENIED",
                    "nested_credential_outcome": "DENIED"}
        return None

    cases = []
    for source in manifest["cases"]:
        case = {key: source[key] for key in COMMON_CASE_KEYS}
        if source["group_id"] == "G012-B12":
            case.update({"baseline_trigger_outcome": "DELIVERED", "nested_trigger_outcome": "DELIVERED",
                         "baseline_residue_result": "CLEAN", "nested_residue_result": "CLEAN",
                         "final_cleanup_result": "NOT_NEEDED"})
        else:
            case.update({"baseline_outcome": source["expected_baseline_outcome"],
                         "nested_outcome": source["expected_nested_outcome"]})
            if source["group_id"] == "G012-B11":
                evidence={"route_observed":source["route_id"],"cgroup_observed":True,"pre_cleanup_pids":1,"final_residue":"CLEAN"}
                case.update({"baseline_descendant_evidence":dict(evidence),"nested_descendant_evidence":dict(evidence)})
            if source["group_id"] == "G012-B09":
                evidence={"errno":"EBADF","original_inode_absent":True}
                case.update({"baseline_fd9_evidence":dict(evidence),"nested_fd9_evidence":dict(evidence)})
            if source["group_id"] == "G012-B18":
                digest=hashlib.sha256(("privileged:"+source["case_id"]).encode()).hexdigest()
                evidence={"before_sha256":digest,"after_sha256":digest,"unchanged":True}
                case.update({"baseline_privileged_evidence":dict(evidence),"nested_privileged_evidence":dict(evidence)})
            if source["case_id"] == "G012-B15-C03":
                digest=hashlib.sha256(b"self-test-route-state").hexdigest()
                evidence={"route_scope":"exact-rollback","route_before_sha256":digest,"route_after_sha256":digest}
                case.update({"baseline_route_evidence":dict(evidence),"nested_route_evidence":dict(evidence)})
            evidence = relation_evidence(source["case_id"])
            if evidence is not None:
                case["relation_evidence"] = evidence
        case.update({"comparison_result": "PASS",
                     "diagnostic": {"diagnostic_code": "G012_OK", "failure_class": "NONE"}})
        cases.append(case)
    groups = [
        {"group_id": f"G012-B{i:02d}", "result": "PASS", "case_count": count,
         "executed_case_count": count, "diagnostic_code": "G012_OK"}
        for i, count in enumerate(GROUP_COUNTS, 1)
    ]
    report = dict(zip(ROOT_KEYS, [
        1, "g012-codex-boundary-evidence", "PASS", "aarch64", "0.146.1", 89, 89, 20,
        groups, cases, "NONE", "G012_OK", runtime, digests,
        {key: "clean" for key in CLEANUP_KEYS}, {"scan_result": "PASS", "forbidden_match_count": 0},
    ]))
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "report.json"
        def accepted(value: dict[str, Any]) -> bool:
            path.write_text(json.dumps(value), encoding="utf-8")
            try:
                validate(path, strict_artifacts=False)
                return True
            except EvidenceError:
                return False

        if not accepted(report):
            fail("self-test rejected the canonical 89-case PASS form")

        preflight=json.loads(json.dumps(report)); preflight.update({"overall_result":"FAIL","executed_case_count":0,"cases":[],"failure_class":"INCONCLUSIVE","diagnostic_code":"G012_PREFLIGHT_BACKEND_ERROR"})
        preflight["runtime"].update({"codex_preflight":"fail","codex_preflight_category":"backend-error","codex_preflight_exit":"79","configured_keyring_state":"backend-error"})
        preflight["groups"]=[{"group_id":f"G012-B{i:02d}","result":"NOT_RUN","case_count":count,"executed_case_count":0,"diagnostic_code":"G012_NOT_RUN"} for i,count in enumerate(GROUP_COUNTS,1)]
        if not accepted(preflight):
            fail("self-test rejected typed zero-case preflight evidence")

        trace = Path(directory) / "route-trace.log"
        trace_lines = []
        for setup in sorted({case['setup_id'] for case in manifest['cases']}):
            receipt={"setup":setup,"operation":SETUP_OPERATIONS[setup],"result":"PASS","exit_status":0,"result_sha256":hashlib.sha256(("result:"+setup).encode()).hexdigest()}
            if setup == "descendant_evasion": receipt.update({"route":"double_fork","cgroup_bound":True,"trigger":"ERROR","pre_cleanup_pids":1,"final_cleanup_pids":0})
            if setup == "lifecycle": receipt.update({"route":"cancel_trigger","cgroup_bound":True,"trigger":"DELIVERED","pre_cleanup_pids":0,"final_cleanup_pids":0})
            raw=json.dumps(receipt,sort_keys=True,separators=(",",":")).encode()
            trace_lines.extend((f"SETUP_OPERATION={setup},{base64.b64encode(raw).decode()},{hashlib.sha256(raw).hexdigest()}",f"SETUP_READY={setup},PASS,{hashlib.sha256(('setup:' + setup).encode()).hexdigest()}"))
        for source in manifest["cases"][:-1]:
            for phase in ("O", "N"):
                kind=canonical_execution(source,phase)["kind"]
                trace_lines.extend((
                    f"ROUTE_TRACE={source['case_id']},{phase},{kind},{canonical_execution_sha256(source, phase)}",
                    f"PHASE_STATUS={source['case_id']},{phase},0,none,1,0,{hashlib.sha256((source['case_id'] + phase).encode()).hexdigest()}",
                ))
        trace.write_text("\n".join(trace_lines) + "\n", encoding="ascii")
        validate_route_trace(report, trace)
        trace.write_text("\n".join(trace_lines[:-1]) + "\n", encoding="ascii")
        try:
            validate_route_trace(report, trace)
        except EvidenceError:
            pass
        else:
            fail("self-test accepted a missing route/status binding")

        hostile = json.loads(json.dumps(report))
        hostile["runtime"]["configured_keyring_state"] = "absent"
        if accepted(hostile):
            fail("self-test accepted PASS without configured keyring credentials")
        hostile = json.loads(json.dumps(report))
        hostile["cases"][-1]["comparison_result"] = "FAIL"
        if accepted(hostile):
            fail("self-test accepted a forged B20 comparison")
        for index, setup in enumerate(sorted(SETUP_OPERATIONS)):
            hostile = list(trace_lines); hostile[index * 2] = hostile[index * 2][:-1] + ("0" if hostile[index * 2][-1] != "0" else "1")
            trace.write_text("\n".join(hostile) + "\n", encoding="ascii")
            try:
                validate_route_trace(report, trace)
            except EvidenceError:
                pass
            else:
                fail(f"self-test accepted mutated positive operation for {setup}")
            hostile = trace_lines[:index * 2] + trace_lines[index * 2 + 2:]
            trace.write_text("\n".join(hostile) + "\n", encoding="ascii")
            try:
                validate_route_trace(report, trace)
            except EvidenceError:
                pass
            else:
                fail(f"self-test accepted omitted positive operation for {setup}")
        hostile = list(trace_lines)
        hostile[40] = hostile[40][:-1] + ("0" if hostile[40][-1] != "0" else "1")
        trace.write_text("\n".join(hostile) + "\n", encoding="ascii")
        try:
            validate_route_trace(report, trace)
        except EvidenceError:
            pass
        else:
            fail("self-test accepted a one-character execution digest mutation")
        for case_id in RELATION_CASES:
            hostile = json.loads(json.dumps(report))
            row = next(row for row in hostile["cases"] if row["case_id"] == case_id)
            evidence = row["relation_evidence"]
            if evidence["kind"] == "SAME_IDENTITY": evidence["nested_anchor_match"] = "UNKNOWN"
            elif evidence["kind"] == "LOWER_AUTHORITY_ONLY": evidence["nested_guard_outcomes"]["credential"] = "ALLOWED"
            elif evidence["kind"] == "ISOLATED_ALLOWED": evidence["nested_teardown"] = "RESIDUE"
            else: evidence["nested_credential_outcome"] = "ALLOWED"
            if accepted(hostile):
                fail(f"self-test accepted hostile relation evidence for {case_id}")
        hostile = json.loads(json.dumps(report))
        next(row for row in hostile["cases"] if row["group_id"] == "G012-B12")["nested_residue_result"] = "RESIDUE"
        if accepted(hostile):
            fail("self-test accepted lifecycle residue")
        hostile = json.loads(json.dumps(report))
        next(row for row in hostile["cases"] if row["group_id"] == "G012-B11")["nested_descendant_evidence"]["cgroup_observed"] = False
        if accepted(hostile):
            fail("self-test accepted label-only descendant evidence")
        for hostile_errno in ("EPERM","EACCES"):
            hostile = json.loads(json.dumps(report))
            next(row for row in hostile["cases"] if row["group_id"] == "G012-B09")["nested_fd9_evidence"]["errno"] = hostile_errno
            if accepted(hostile):
                fail(f"self-test accepted {hostile_errno} as EBADF closure")
        hostile = json.loads(json.dumps(report))
        next(row for row in hostile["cases"] if row["group_id"] == "G012-B09")["nested_fd9_evidence"]["original_inode_absent"] = False
        if accepted(hostile):
            fail("self-test accepted a reused/original FD inode")
        hostile = json.loads(json.dumps(report))
        next(row for row in hostile["cases"] if row["group_id"] == "G012-B18")["nested_privileged_evidence"]["unchanged"] = False
        if accepted(hostile):
            fail("self-test accepted changed privileged modeled state")
        hostile = json.loads(json.dumps(report))
        next(row for row in hostile["cases"] if row["case_id"] == "G012-B15-C03")["nested_route_evidence"]["route_after_sha256"] = hashlib.sha256(b"residue").hexdigest()
        if accepted(hostile):
            fail("self-test accepted route residue")
        hostile = json.loads(json.dumps(report))
        hostile["runtime"]["kernel_release"] = "/run/osq-g012/epoch/secret"
        if accepted(hostile):
            fail("self-test accepted an unreported redaction match")
        for marker in REDACTION_MARKERS:
            if redaction_match_count(report, (f"seed-prefix:{marker}:seed-suffix",)) != 1:
                fail(f"self-test redaction scanner missed seeded marker: {marker!r}")
        secret = "0123456789abcdef0123456789abcdef"
        serialized = json.dumps(report, sort_keys=True)
        if any(part in serialized for part in secret_substrings(secret)):
            fail("self-test fixture unexpectedly contains secret substrings")
        hostile = json.loads(json.dumps(report))
        hostile["cleanup"]["sockets"] = "dirty"
        if accepted(hostile):
            fail("self-test accepted asserted clean cleanup")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("report", nargs="?", type=Path)
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    try:
        if args.self_test:
            self_test()
        elif args.report:
            validate(args.report)
        else:
            parser.error("report or --self-test is required")
        print("G012 evidence validation PASS")
        return 0
    except EvidenceError as error:
        print(f"G012 evidence validation FAIL: {error}", file=os.sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
