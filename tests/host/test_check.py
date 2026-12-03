#!/usr/bin/env python3
"""Regression checks for host command and cold Swift compile timeouts."""

from __future__ import annotations

import importlib.util
import subprocess
from pathlib import Path
from unittest import mock


ROOT = Path(__file__).resolve().parents[2]
CHECK = ROOT / "scripts/host/check.py"


def load_check():
    spec = importlib.util.spec_from_file_location("osq_host_check", CHECK)
    if spec is None or spec.loader is None:
        raise AssertionError("cannot load host check module")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def main() -> int:
    check = load_check()
    observed: list[dict[str, object]] = []

    def ordinary(command, **kwargs):
        observed.append({"command": command, **kwargs})
        return subprocess.CompletedProcess(command, 0, stdout="ok\n")

    with mock.patch.object(check.subprocess, "run", side_effect=ordinary):
        result = check.run("ordinary-command", "--probe")
    if result != (0, "ok") or observed[0]["timeout"] != check.DEFAULT_COMMAND_TIMEOUT_SECONDS:
        raise AssertionError("ordinary host commands no longer use the 30-second bound")

    def timeout(command, **kwargs):
        observed.append({"command": command, **kwargs})
        raise subprocess.TimeoutExpired(command, kwargs["timeout"])

    with mock.patch.object(check.subprocess, "run", side_effect=timeout):
        rc, detail = check.run("ordinary-command", "--slow")
    if rc != 124 or detail != "command timed out after 30s: ordinary-command --slow":
        raise AssertionError("bounded command timeout is not fail-closed and diagnostic")

    calls: list[tuple[tuple[str, ...], int]] = []

    def fake_run(*command: str, timeout_seconds: int = check.DEFAULT_COMMAND_TIMEOUT_SECONDS):
        calls.append((command, timeout_seconds))
        if command[:4] == ("xcrun", "--sdk", "macosx", "--show-sdk-path"):
            return 0, "/fixture/MacOSX.sdk"
        return 0, "fixture"

    with mock.patch.object(check, "run", side_effect=fake_run), \
            mock.patch.object(check.shutil, "which", return_value="/fixture/swift"):
        toolchain = check.apple_toolchain()
    compile_calls = [call for call in calls if call[0][0] == "/fixture/swift" and "-module-cache-path" in call[0]]
    if len(compile_calls) != 1 or compile_calls[0][1] != check.SWIFT_COMPILE_TIMEOUT_SECONDS:
        raise AssertionError("Virtualization Swift compile lacks its explicit larger bound")
    if any(timeout_seconds != check.DEFAULT_COMMAND_TIMEOUT_SECONDS
           for command, timeout_seconds in calls if (command, timeout_seconds) != compile_calls[0]):
        raise AssertionError("non-compile toolchain commands inherited the Swift timeout")
    if toolchain["virtualization_compile"] != {"ok": True, "detail": "fixture"}:
        raise AssertionError("fixture Virtualization compile did not pass")

    print("OSQ: ordinary timeout30 and explicit Swift compile timeout120 PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
