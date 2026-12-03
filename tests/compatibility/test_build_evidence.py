#!/usr/bin/env python3
"""Hostile parser checks for G007 structured marker logs."""

from __future__ import annotations

import importlib.util
import pathlib
import tempfile


SPEC = importlib.util.spec_from_file_location("compat_builder", pathlib.Path(__file__).with_name("build_evidence.py"))
assert SPEC and SPEC.loader
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


def must_fail(label: str, path: pathlib.Path) -> None:
    try:
        MODULE.parse_logs([path])
    except MODULE.BuildError:
        return
    raise AssertionError(f"malformed marker unexpectedly passed: {label}")


with tempfile.TemporaryDirectory(prefix="osq-compat-parser-") as directory:
    root = pathlib.Path(directory)
    valid = root / "valid.log"
    lines = []
    for index, test_id in enumerate(MODULE.EXPECTED_IDS, 1):
        result = "SKIP" if test_id == "CP-009" else "PASS"
        status = 78 if result == "SKIP" else 0
        suffix = "|HOST_NOT_INSTALLED" if result == "SKIP" else ""
        lines.append(f"OSQ_OBS|{test_id}|probe|true")
        lines.append(f"OSQ_TEST|{test_id}|host_monotonic|{index}|{index + 1}|{status}|{result}{suffix}")
    valid.write_text("\n".join(lines) + "\n", encoding="utf-8")
    records, observations = MODULE.parse_logs([valid])
    assert list(records) == MODULE.EXPECTED_IDS
    assert records["CP-001"]["result"] == "PASS"
    assert records["CP-009"]["skip_reason_code"] == "HOST_NOT_INSTALLED"
    assert observations["NG-008"]["probe"] is True

    malformed_short = root / "short.log"
    malformed_short.write_text("OSQ_TEST|CP-001|host_monotonic|1|2|0\n", encoding="utf-8")
    must_fail("too few fields", malformed_short)
    malformed_long = root / "long.log"
    malformed_long.write_text("OSQ_TEST|CP-001|host_monotonic|1|2|0|PASS|EXTRA|EXTRA\n", encoding="utf-8")
    must_fail("too many fields", malformed_long)
    duplicate = root / "duplicate.log"
    duplicate.write_text("OSQ_TEST|CP-001|host_monotonic|1|2|0|PASS\nOSQ_TEST|CP-001|host_monotonic|3|4|0|PASS\n", encoding="utf-8")
    must_fail("duplicate ID", duplicate)

print("OSQ: G007 structured marker parser hostile self-test PASS")
