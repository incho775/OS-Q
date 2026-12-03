#!/usr/bin/env python3
"""Collect the minimal, non-sensitive reference-host performance whitelist."""

from __future__ import annotations

import json
import os
import plistlib
import re
import subprocess
import sys


def command(*argv: str) -> str:
    completed = subprocess.run(argv, check=False, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    if completed.returncode != 0:
        raise RuntimeError(f"command failed ({completed.returncode}): {argv[0]}")
    return completed.stdout


def sysctl(name: str) -> str:
    return command("/usr/sbin/sysctl", "-n", name).strip()


def current_low_power_mode(custom: str, power_source: str) -> bool:
    match = re.search(rf"(?ms)^{re.escape(power_source)}:\s*(.*?)(?=^[A-Za-z ]+:\s*$|\Z)", custom)
    if not match:
        raise RuntimeError("current pmset power profile is missing")
    value = re.search(r"(?m)^\s*lowpowermode\s+([01])\s*$", match.group(1))
    if not value:
        raise RuntimeError("pmset lowpowermode is missing")
    return value.group(1) == "1"


def macos_supported(version: str) -> bool:
    """Follow the running macOS; OSQ_EXPECTED_MACOS pins an exact reference host when set."""
    expected = os.environ.get("OSQ_EXPECTED_MACOS")
    if expected:
        return version == expected
    major = version.split(".", 1)[0]
    return major.isdigit() and int(major) >= 26


def main() -> int:
    try:
        architecture = command("/usr/bin/uname", "-m").strip()
        model = sysctl("hw.model")
        chip = sysctl("machdep.cpu.brand_string")
        memory = int(sysctl("hw.memsize"))
        logical_cpus = int(sysctl("hw.logicalcpu"))
        version = command("/usr/bin/sw_vers", "-productVersion").strip()
        build = command("/usr/bin/sw_vers", "-buildVersion").strip()

        disk = plistlib.loads(subprocess.check_output(["/usr/sbin/diskutil", "info", "-plist", "/"]))
        storage_type = "SSD" if disk.get("SolidState") is True else "non-SSD"
        storage_bus = str(disk.get("BusProtocol", ""))
        storage_free = int(disk.get("FreeSpace") or disk.get("APFSContainerFree") or 0)

        battery = command("/usr/bin/pmset", "-g", "batt")
        source_match = re.search(r"Now drawing from '([^']+)'", battery)
        if not source_match:
            raise RuntimeError("pmset power source is missing")
        power_source = source_match.group(1)
        low_power_mode = current_low_power_mode(command("/usr/bin/pmset", "-g", "custom"), power_source)
        thermal_text = command("/usr/bin/pmset", "-g", "therm")
        thermal_state = "nominal" if all(marker in thermal_text for marker in (
            "No thermal warning level has been recorded",
            "No performance warning level has been recorded",
            "No CPU power status has been recorded",
        )) else "warning"

        load_match = re.search(r"\{\s*([0-9]+(?:\.[0-9]+)?)", sysctl("vm.loadavg"))
        if not load_match:
            raise RuntimeError("vm.loadavg is malformed")
        load_milli = int(round(float(load_match.group(1)) * 1000))
        ps_text = command("/bin/ps", "-axo", "comm=")
        runner_count = sum(1 for line in ps_text.splitlines() if line.strip().endswith("/osq-vm"))

        invalid: list[str] = []
        checks = (
            (architecture == "arm64", "architecture is not arm64"),
            (bool(model and chip and memory > 0), "hardware identity is incomplete"),
            (macos_supported(version), f"macOS {version} is not the expected reference host version"),
            (storage_type == "SSD" and storage_free > 0, "SSD/free-space condition is invalid"),
            (power_source == "AC Power", "host is not on AC Power"),
            (not low_power_mode, "Low Power Mode is enabled"),
            (thermal_state == "nominal", "thermal state is not nominal"),
            (runner_count == 0, "a pre-existing osq-vm process was detected"),
            (load_milli <= logical_cpus * 1000, "1-minute load average exceeds logical CPU count"),
        )
        invalid.extend(reason for passed, reason in checks if not passed)
        value = {
            "architecture": architecture,
            "model_identifier": model,
            "chip": chip,
            "physical_memory_bytes": memory,
            "logical_cpu_count": logical_cpus,
            "macos_version": version,
            "macos_build": build,
            "storage_type": storage_type,
            "storage_bus": storage_bus,
            "storage_free_bytes": storage_free,
            "power_source": power_source,
            "low_power_mode": low_power_mode,
            "thermal_state": thermal_state,
            "load_average_1m_milli": load_milli,
            "osq_runner_count": runner_count,
            "valid_for_thresholds": not invalid,
            "invalid_reasons": invalid,
        }
        json.dump(value, sys.stdout, sort_keys=True, separators=(",", ":"))
        sys.stdout.write("\n")
        return 0
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
        print(f"OSQ_E_PERFORMANCE_HOST: {exc}", file=sys.stderr)
        return 65


if __name__ == "__main__":
    raise SystemExit(main())
