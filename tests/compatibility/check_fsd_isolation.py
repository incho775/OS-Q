#!/usr/bin/env python3
"""Fail closed when non-UI source/config contains a path into the host UI tree.

Every non-documentation regular file is scanned, including non-executable
extensionless scripts and configuration. Generated trees and precisely
recognizable binaries are ignored. Everything else must decode as UTF-8 text
without NUL bytes.
"""

from __future__ import annotations

import argparse
import os
import pathlib
import re
import sys


GENERATED_DIRECTORIES = {
    ".build",
    ".mypy_cache",
    ".pytest_cache",
    "__pycache__",
    "node_modules",
}
DOCUMENTATION_SUFFIXES = {".md"}
MACHO_32_MAGICS = {b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xce"}
MACHO_64_MAGICS = {b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf"}
MACHO_FAT_32_MAGICS = {b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca"}
MACHO_FAT_64_MAGICS = {b"\xca\xfe\xba\xbf", b"\xbf\xba\xfe\xca"}
LAYER_NAME = "u" + "i"
QUOTED_PATH = re.compile(
    rf"(?P<quote>['\"])(?:@/|(?:\.\./)+|\./)?{LAYER_NAME}(?:/[^'\"\r\n]*)?(?P=quote)"
)
BARE_PATH = re.compile(
    rf"(?<![A-Za-z0-9_.@/-])(?:@/|(?:\.\./)+|\./)?{LAYER_NAME}(?:/[A-Za-z0-9_.@/-]*|\.[A-Za-z0-9_.@/-]+)?"
    r"(?![A-Za-z0-9_.@/-])"
)


def _is_known_binary(data: bytes) -> bool:
    if data.startswith(b"\x7fELF"):
        if len(data) < 52 or data[4] not in {1, 2} or data[5] not in {1, 2} or data[6] != 1:
            return False
        byte_order = "little" if data[5] == 1 else "big"
        elf_type = int.from_bytes(data[16:18], byte_order)
        machine = int.from_bytes(data[18:20], byte_order)
        version = int.from_bytes(data[20:24], byte_order)
        required_header = 52 if data[4] == 1 else 64
        return len(data) >= required_header and elf_type in {1, 2, 3, 4} and machine != 0 and version == 1
    magic = data[:4]
    if magic in MACHO_32_MAGICS | MACHO_64_MAGICS:
        header_bytes = 28 if magic in MACHO_32_MAGICS else 32
        if len(data) < header_bytes:
            return False
        byte_order = "little" if magic in {b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe"} else "big"
        cpu_type = int.from_bytes(data[4:8], byte_order)
        file_type = int.from_bytes(data[12:16], byte_order)
        command_count = int.from_bytes(data[16:20], byte_order)
        command_bytes = int.from_bytes(data[20:24], byte_order)
        return cpu_type != 0 and 1 <= file_type <= 12 and command_count <= 65535 and header_bytes + command_bytes <= len(data)
    if magic in MACHO_FAT_32_MAGICS | MACHO_FAT_64_MAGICS:
        if len(data) < 8:
            return False
        byte_order = "big" if magic in {b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf"} else "little"
        architecture_count = int.from_bytes(data[4:8], byte_order)
        record_bytes = 20 if magic in MACHO_FAT_32_MAGICS else 32
        header_bytes = 8 + architecture_count * record_bytes
        if not 0 < architecture_count <= 4096 or len(data) < header_bytes:
            return False
        for index in range(architecture_count):
            record = data[8 + index * record_bytes:8 + (index + 1) * record_bytes]
            cpu_type = int.from_bytes(record[0:4], byte_order)
            if record_bytes == 20:
                offset = int.from_bytes(record[8:12], byte_order)
                size = int.from_bytes(record[12:16], byte_order)
            else:
                offset = int.from_bytes(record[8:16], byte_order)
                size = int.from_bytes(record[16:24], byte_order)
            if cpu_type == 0 or offset < header_bytes or size == 0 or offset + size > len(data):
                return False
        return True
    if data.startswith(b"MZ") and len(data) >= 64:
        pe_offset = int.from_bytes(data[0x3C:0x40], "little")
        if not 64 <= pe_offset <= len(data) - 24 or data[pe_offset:pe_offset + 4] != b"PE\0\0":
            return False
        machine = int.from_bytes(data[pe_offset + 4:pe_offset + 6], "little")
        section_count = int.from_bytes(data[pe_offset + 6:pe_offset + 8], "little")
        optional_bytes = int.from_bytes(data[pe_offset + 20:pe_offset + 22], "little")
        optional_start = pe_offset + 24
        optional_magic = int.from_bytes(data[optional_start:optional_start + 2], "little") if optional_bytes >= 2 else 0
        return machine in {0x014C, 0x8664, 0xAA64} and 1 <= section_count <= 96 and optional_magic in {0x010B, 0x020B} and optional_start + optional_bytes + section_count * 40 <= len(data)
    return False


def _read_source_text(path: pathlib.Path) -> str | None:
    data = path.read_bytes()
    if _is_known_binary(data):
        return None
    if b"\0" in data:
        raise ValueError(f"source is not UTF-8 text: {path}")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError as error:
        raise ValueError(f"source is not UTF-8 text: {path}") from error


def _raise_walk_error(error: OSError) -> None:
    raise error


def scan(roots: list[pathlib.Path], excluded: set[pathlib.Path]) -> list[str]:
    findings: list[str] = []
    for root in roots:
        if not root.is_dir() or root.is_symlink():
            raise ValueError(f"unsafe or missing scan root: {root}")
        for directory, directory_names, file_names in os.walk(root, onerror=_raise_walk_error, followlinks=False):
            directory_path = pathlib.Path(directory)
            directory_names[:] = sorted(
                name
                for name in directory_names
                if name not in GENERATED_DIRECTORIES and not (directory_path / name).is_symlink()
            )
            for file_name in sorted(file_names):
                source = directory_path / file_name
                if source.is_symlink() or not source.is_file() or source.suffix.lower() in DOCUMENTATION_SUFFIXES:
                    continue
                resolved = source.resolve()
                if resolved in excluded:
                    continue
                text = _read_source_text(source)
                if text is None:
                    continue
                for line_number, line in enumerate(text.splitlines(), 1):
                    match = QUOTED_PATH.search(line) or BARE_PATH.search(line)
                    if match:
                        findings.append(f"{source}:{line_number}:{match.group(0)}")
    return findings


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("roots", nargs="+", type=pathlib.Path)
    parser.add_argument("--exclude", action="append", default=[], type=pathlib.Path)
    arguments = parser.parse_args()
    try:
        findings = scan(arguments.roots, {path.resolve() for path in arguments.exclude})
    except (OSError, ValueError) as error:
        print(f"OSQ_E_FSD_SCAN: {error}", file=sys.stderr)
        return 65
    for finding in findings:
        print("finding=" + finding)
    print(f"non_ui_ui_dependency_count={len(findings)}")
    print("result=" + ("PASS" if not findings else "FAIL"))
    return 0 if not findings else 65


if __name__ == "__main__":
    raise SystemExit(main())
