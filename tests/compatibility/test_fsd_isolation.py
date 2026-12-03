#!/usr/bin/env python3
"""Hostile path/import variants for the G007 non-UI to UI isolation gate."""

from __future__ import annotations

import importlib.util
import pathlib
import subprocess
import sys
import tempfile


SPEC = importlib.util.spec_from_file_location("fsd_isolation", pathlib.Path(__file__).with_name("check_fsd_isolation.py"))
assert SPEC and SPEC.loader
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)

LAYER = MODULE.LAYER_NAME
HOSTILE = [
    LAYER,
    f"{LAYER}/foo",
    f"{LAYER}/",
    f"../{LAYER}",
    f"../{LAYER}/",
    f"../../{LAYER}/foo",
    f"@/{LAYER}",
    f"@/{LAYER}/foo",
    f"import {LAYER}",
    f"from {LAYER}.foo import value",
    f"const value = require('{LAYER}')",
    f'const value = require("{LAYER}/foo")',
    f'const value = require("{LAYER}/")',
    f"const value = import('../{LAYER}')",
    f'import value from "../../{LAYER}/foo"',
    f"cd {LAYER}",
    f"make -C ../{LAYER} build",
]
CLEAN = [
    f"{LAYER}_log=out/logs/g007-{LAYER}-test.log",
    f"make {LAYER}-test",
    f"parser.add_argument('--non-{LAYER}-{LAYER}-dependencies')",
    f"const value = 'build/{LAYER}-preview.txt'",
]

with tempfile.TemporaryDirectory(prefix="osq-fsd-hostile-") as directory:
    root = pathlib.Path(directory)
    for index, source in enumerate(HOSTILE):
        path = root / f"hostile-{index}.sh"
        path.write_text(source + "\n", encoding="utf-8")
        findings = MODULE.scan([root], set())
        if not any(f"{path}:1:" in finding for finding in findings):
            raise AssertionError(f"hostile FSD path unexpectedly passed: {source}")
        path.unlink()
    clean = root / "clean.sh"
    clean.write_text("\n".join(CLEAN) + "\n", encoding="utf-8")
    if MODULE.scan([root], set()):
        raise AssertionError("clean non-path UI labels unexpectedly failed")
    clean.unlink()

    extensionless_executable = root / "osq-init-ssh"
    extensionless_executable.write_text(f"#!/bin/sh\ncd {LAYER}\n", encoding="utf-8")
    extensionless_executable.chmod(0o755)
    findings = MODULE.scan([root], set())
    if not any(f"{extensionless_executable}:2:" in finding for finding in findings):
        raise AssertionError("hostile extensionless executable unexpectedly passed")
    extensionless_executable.unlink()

    extensionless_config = root / "control"
    extensionless_config.write_text(f"Dependency-Path: ../{LAYER}/service\n", encoding="utf-8")
    findings = MODULE.scan([root], set())
    if not any(f"{extensionless_config}:1:" in finding for finding in findings):
        raise AssertionError("hostile extensionless config unexpectedly passed")
    extensionless_config.unlink()

    disguised = root / "payload.bin"
    disguised.write_text(f"payload ../{LAYER}/secret\n", encoding="utf-8")
    findings = MODULE.scan([root], set())
    if not any(f"{disguised}:1:" in finding for finding in findings):
        raise AssertionError("text UI reference disguised by suffix unexpectedly passed")
    disguised.unlink()

    malformed_extensionless = root / "malformed-config"
    malformed_extensionless.write_bytes(b"# malformed comment: \xff\nsource ../ui/secret\n")
    malformed_extensionless.chmod(0o644)
    try:
        MODULE.scan([root], set())
    except ValueError:
        pass
    else:
        raise AssertionError("0644 malformed extensionless source unexpectedly passed")
    result = subprocess.run(
        [sys.executable, str(pathlib.Path(MODULE.__file__)), str(root)],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    if result.returncode != 65 or "OSQ_E_FSD_SCAN:" not in result.stderr:
        raise AssertionError("malformed extensionless source did not fail closed with CLI 65")
    malformed_extensionless.unlink()

    nul_extensionless = root / "nul-config"
    nul_extensionless.write_bytes(b"source ../ui/secret\0\n")
    nul_extensionless.chmod(0o644)
    try:
        MODULE.scan([root], set())
    except ValueError:
        pass
    else:
        raise AssertionError("0644 NUL extensionless source unexpectedly passed")
    result = subprocess.run(
        [sys.executable, str(pathlib.Path(MODULE.__file__)), str(root)],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    if result.returncode != 65 or "OSQ_E_FSD_SCAN:" not in result.stderr:
        raise AssertionError("NUL extensionless source did not fail closed with CLI 65")
    nul_extensionless.unlink()

    elf_header = bytearray(64)
    elf_header[:7] = b"\x7fELF\x02\x01\x01"
    elf_header[16:18] = (2).to_bytes(2, "little")
    elf_header[18:20] = (183).to_bytes(2, "little")
    elf_header[20:24] = (1).to_bytes(4, "little")
    elf = bytes(elf_header)
    macho_header = bytearray(32)
    macho_header[:4] = b"\xcf\xfa\xed\xfe"
    macho_header[4:8] = (0x0100000C).to_bytes(4, "little")
    macho_header[12:16] = (1).to_bytes(4, "little")
    macho = bytes(macho_header)
    pe_header = bytearray(130)
    pe_header[:2] = b"MZ"
    pe_header[0x3C:0x40] = (64).to_bytes(4, "little")
    pe_header[64:68] = b"PE\0\0"
    pe_header[68:70] = (0xAA64).to_bytes(2, "little")
    pe_header[70:72] = (1).to_bytes(2, "little")
    pe_header[84:86] = (2).to_bytes(2, "little")
    pe_header[88:90] = (0x020B).to_bytes(2, "little")
    for name, content in (("elf-tool", elf), ("macho-tool", macho), ("pe-tool", bytes(pe_header))):
        binary = root / name
        binary.write_bytes(content)
        binary.chmod(0o644)
        if MODULE.scan([root], set()):
            raise AssertionError(f"recognized {name} binary unexpectedly scanned as text")
        binary.unlink()

    false_mz = root / "not-a-pe"
    false_mz.write_bytes(b"MZ\0source ../ui/secret\n")
    try:
        MODULE.scan([root], set())
    except ValueError:
        pass
    else:
        raise AssertionError("imprecise MZ prefix unexpectedly skipped as PE")
    false_mz.unlink()

    for generated_name in sorted(MODULE.GENERATED_DIRECTORIES):
        generated = root / generated_name / "generated"
        generated.parent.mkdir()
        generated.write_text(f"cd {LAYER}\n", encoding="utf-8")
        generated.chmod(0o644)
        if MODULE.scan([root], set()):
            raise AssertionError(f"generated tree {generated_name} unexpectedly scanned as source")
        generated.unlink()
        generated.parent.rmdir()

    malformed = root / "malformed.sh"
    malformed.write_bytes(b"#!/bin/sh\n\xff\n")
    try:
        MODULE.scan([root], set())
    except ValueError:
        pass
    else:
        raise AssertionError("malformed source unexpectedly passed fail-closed gate")

print("OSQ: G007 FSD hostile path/import self-test PASS")
