#!/usr/bin/env python3
"""Create and verify OS-Q's explicit clean-checkout source manifest."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import shutil
import stat
import sys
import tempfile
from typing import Iterable


SCHEMA_VERSION = 1
UI_LAYER = "u" + "i"
TOP_LEVEL_FILES = frozenset({".gitignore", ".ignore", "Brewfile", "DESIGN.md", "LICENSE", "Makefile", "README.md"})
TOP_LEVEL_DIRECTORIES = frozenset({"builder", "config", "docs", "packages", "scripts", "tests", UI_LAYER, "vm-runner"})
# Personal agent settings and Spec Kit working files are gitignored and not image build inputs.
IGNORED_TOP_LEVEL = frozenset({".claude", ".git", ".omc", ".omx", ".specify", "AGENTS.md", "CLAUDE.md", "graft", "out", "specs", ".DS_Store", ".pytest_cache", "__pycache__"})
IGNORED_PREFIXES = (
    (UI_LAYER, "node_modules"),
    (UI_LAYER, "dist"),
    ("vm-runner", ".build"),
)
IGNORED_DIRECTORY_NAMES = frozenset({"__pycache__", ".pytest_cache", ".claude", ".omc", ".omx"})
IGNORED_FILE_NAMES = frozenset({".DS_Store"})
IGNORED_FILE_SUFFIXES = frozenset({".pyc", ".pyo"})


class SourceTreeError(RuntimeError):
    pass


def reject_duplicate_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    value: dict[str, object] = {}
    for key, item in pairs:
        if key in value:
            raise SourceTreeError(f"duplicate JSON key: {key}")
        value[key] = item
    return value


def sha256_file(path: pathlib.Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def git_mode(file_stat: os.stat_result) -> str:
    return "100755" if file_stat.st_mode & 0o111 else "100644"


def ignored(relative: pathlib.PurePosixPath) -> bool:
    parts = relative.parts
    return (
        any(parts[: len(prefix)] == prefix for prefix in IGNORED_PREFIXES)
        or any(part in IGNORED_DIRECTORY_NAMES for part in parts)
        or relative.name in IGNORED_FILE_NAMES
        or relative.suffix in IGNORED_FILE_SUFFIXES
    )


def validate_relative_path(relative: pathlib.PurePosixPath) -> None:
    if not relative.parts or relative.is_absolute() or ".." in relative.parts:
        raise SourceTreeError(f"unsafe source path: {relative}")
    if "secrets" in relative.parts:
        raise SourceTreeError(f"secret directory is not a source input: {relative}")


def walk_directory(root: pathlib.Path, relative: pathlib.PurePosixPath) -> Iterable[dict[str, object]]:
    current = root.joinpath(*relative.parts)
    for item in sorted(os.scandir(current), key=lambda entry: os.fsencode(entry.name)):
        child = relative / item.name
        validate_relative_path(child)
        if ignored(child):
            continue
        item_stat = os.lstat(item.path)
        if stat.S_ISLNK(item_stat.st_mode):
            raise SourceTreeError(f"source symlink is forbidden: {child}")
        if stat.S_ISDIR(item_stat.st_mode):
            yield from walk_directory(root, child)
            continue
        if not stat.S_ISREG(item_stat.st_mode):
            raise SourceTreeError(f"non-regular source input is forbidden: {child}")
        path = pathlib.PurePosixPath(*child.parts)
        absolute = root.joinpath(*child.parts)
        yield {
            "path": path.as_posix(),
            "mode": git_mode(item_stat),
            "bytes": item_stat.st_size,
            "sha256": sha256_file(absolute),
        }


def collect_entries(root: pathlib.Path) -> list[dict[str, object]]:
    if not root.is_dir() or root.is_symlink():
        raise SourceTreeError(f"source root is not a regular directory: {root}")
    entries: list[dict[str, object]] = []
    for item in sorted(os.scandir(root), key=lambda entry: os.fsencode(entry.name)):
        name = item.name
        item_stat = os.lstat(item.path)
        if name in IGNORED_TOP_LEVEL:
            continue
        if name not in TOP_LEVEL_FILES and name not in TOP_LEVEL_DIRECTORIES:
            raise SourceTreeError(f"top-level path is not allowlisted: {name}")
        if stat.S_ISLNK(item_stat.st_mode):
            raise SourceTreeError(f"source symlink is forbidden: {name}")
        if name in TOP_LEVEL_FILES:
            if not stat.S_ISREG(item_stat.st_mode):
                raise SourceTreeError(f"allowlisted source file is not regular: {name}")
            entries.append(
                {
                    "path": name,
                    "mode": git_mode(item_stat),
                    "bytes": item_stat.st_size,
                    "sha256": sha256_file(root / name),
                }
            )
        else:
            if not stat.S_ISDIR(item_stat.st_mode):
                raise SourceTreeError(f"allowlisted source directory is not a directory: {name}")
            entries.extend(walk_directory(root, pathlib.PurePosixPath(name)))
    entries.sort(key=lambda entry: os.fsencode(str(entry["path"])))
    if not entries:
        raise SourceTreeError("source manifest would be empty")
    paths = [str(entry["path"]) for entry in entries]
    expected_paths = sorted(paths, key=os.fsencode)
    if len(paths) != len(set(paths)):
        raise SourceTreeError("source manifest paths are not unique")
    if paths != expected_paths:
        mismatch = next((index for index, pair in enumerate(zip(paths, expected_paths)) if pair[0] != pair[1]), 0)
        raise SourceTreeError(
            f"source manifest paths are not bytewise sorted at {mismatch}: "
            f"{paths[mismatch]!r} != {expected_paths[mismatch]!r}"
        )
    return entries


def tree_digest(entries: Iterable[dict[str, object]]) -> str:
    digest = hashlib.sha256()
    for entry in entries:
        row = "\0".join(
            (
                str(entry["path"]),
                str(entry["mode"]),
                str(entry["bytes"]),
                str(entry["sha256"]),
            )
        )
        digest.update(row.encode("utf-8") + b"\n")
    return digest.hexdigest()


def build_manifest(root: pathlib.Path) -> dict[str, object]:
    entries = collect_entries(root)
    return {
        "schema_version": SCHEMA_VERSION,
        "algorithm": "sha256(path\\0git-mode\\0bytes\\0sha256\\n)",
        "policy": {
            "top_level_files": sorted(TOP_LEVEL_FILES, key=os.fsencode),
            "top_level_directories": sorted(TOP_LEVEL_DIRECTORIES, key=os.fsencode),
            "excluded": ["**/.claude/", ".git/", "**/.omc/", "**/.omx/", ".specify/", "AGENTS.md", "CLAUDE.md", "graft/", "out/", "specs/", UI_LAYER + "/node_modules/", UI_LAYER + "/dist/", "vm-runner/.build/", "**/__pycache__/", "**/.pytest_cache/", "**/*.py[co]", "**/.DS_Store"],
            "forbidden": ["symlinks", "**/secrets/**", "unknown top-level paths", "non-regular files"],
        },
        "file_count": len(entries),
        "source_tree_sha256": tree_digest(entries),
        "entries": entries,
    }


def load_manifest(path: pathlib.Path) -> dict[str, object]:
    if not path.is_file() or path.is_symlink():
        raise SourceTreeError(f"manifest must be a regular non-symlink file: {path}")
    try:
        value = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=reject_duplicate_pairs)
    except (OSError, json.JSONDecodeError) as error:
        raise SourceTreeError(f"cannot read source manifest: {error}") from error
    if not isinstance(value, dict):
        raise SourceTreeError("source manifest root must be an object")
    return value


def validate_manifest_shape(value: dict[str, object]) -> list[dict[str, object]]:
    expected_keys = {"schema_version", "algorithm", "policy", "file_count", "source_tree_sha256", "entries"}
    if set(value) != expected_keys or value.get("schema_version") != SCHEMA_VERSION:
        raise SourceTreeError("source manifest root contract mismatch")
    entries = value.get("entries")
    if not isinstance(entries, list) or not entries:
        raise SourceTreeError("source manifest entries must be a non-empty array")
    normalized: list[dict[str, object]] = []
    for index, entry in enumerate(entries):
        if not isinstance(entry, dict) or set(entry) != {"path", "mode", "bytes", "sha256"}:
            raise SourceTreeError(f"source manifest entry {index} contract mismatch")
        path = entry.get("path")
        mode = entry.get("mode")
        byte_count = entry.get("bytes")
        sha256 = entry.get("sha256")
        if not isinstance(path, str):
            raise SourceTreeError(f"source manifest entry {index} path is invalid")
        validate_relative_path(pathlib.PurePosixPath(path))
        if mode not in {"100644", "100755"}:
            raise SourceTreeError(f"source manifest entry {index} mode is invalid")
        if not isinstance(byte_count, int) or isinstance(byte_count, bool) or byte_count < 0:
            raise SourceTreeError(f"source manifest entry {index} byte count is invalid")
        if not isinstance(sha256, str) or len(sha256) != 64 or any(character not in "0123456789abcdef" for character in sha256):
            raise SourceTreeError(f"source manifest entry {index} SHA-256 is invalid")
        normalized.append(entry)
    paths = [str(entry["path"]) for entry in normalized]
    if paths != sorted(paths, key=os.fsencode) or len(paths) != len(set(paths)):
        raise SourceTreeError("source manifest paths must be unique and bytewise sorted")
    if value.get("file_count") != len(normalized) or value.get("source_tree_sha256") != tree_digest(normalized):
        raise SourceTreeError("source manifest aggregate binding mismatch")
    return normalized


def verify(root: pathlib.Path, manifest: dict[str, object]) -> None:
    validate_manifest_shape(manifest)
    current = build_manifest(root)
    if manifest != current:
        expected = manifest.get("source_tree_sha256")
        actual = current.get("source_tree_sha256")
        raise SourceTreeError(f"source tree mismatch: expected {expected}, got {actual}")


def atomic_write(path: pathlib.Path, value: dict[str, object]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    handle, temporary_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    temporary = pathlib.Path(temporary_name)
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as stream:
            json.dump(value, stream, indent=2, sort_keys=True)
            stream.write("\n")
        os.chmod(temporary, 0o644)
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def copy_from_manifest(root: pathlib.Path, destination: pathlib.Path, manifest: dict[str, object]) -> None:
    entries = validate_manifest_shape(manifest)
    verify(root, manifest)
    if destination.exists():
        if destination.is_symlink() or not destination.is_dir() or any(destination.iterdir()):
            raise SourceTreeError(f"copy destination must be an empty regular directory: {destination}")
    else:
        destination.mkdir(parents=True, mode=0o700)
    for entry in entries:
        relative = pathlib.PurePosixPath(str(entry["path"]))
        source = root.joinpath(*relative.parts)
        target = destination.joinpath(*relative.parts)
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, target, follow_symlinks=False)
        os.chmod(target, 0o755 if entry["mode"] == "100755" else 0o644)
    verify(destination, manifest)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    snapshot = subparsers.add_parser("snapshot")
    snapshot.add_argument("--root", type=pathlib.Path, required=True)
    snapshot.add_argument("--output", type=pathlib.Path, required=True)
    verify_parser = subparsers.add_parser("verify")
    verify_parser.add_argument("--root", type=pathlib.Path, required=True)
    verify_parser.add_argument("--manifest", type=pathlib.Path, required=True)
    copy_parser = subparsers.add_parser("copy")
    copy_parser.add_argument("--root", type=pathlib.Path, required=True)
    copy_parser.add_argument("--manifest", type=pathlib.Path, required=True)
    copy_parser.add_argument("--destination", type=pathlib.Path, required=True)
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    root = args.root.resolve()
    if args.command == "snapshot":
        manifest = build_manifest(root)
        atomic_write(args.output, manifest)
        print(f"source_tree_sha256={manifest['source_tree_sha256']}")
        print(f"file_count={manifest['file_count']}")
    elif args.command == "verify":
        manifest = load_manifest(args.manifest)
        verify(root, manifest)
        print(f"source_tree_sha256={manifest['source_tree_sha256']}")
        print(f"file_count={manifest['file_count']}")
    else:
        manifest = load_manifest(args.manifest)
        copy_from_manifest(root, args.destination, manifest)
        print(f"source_tree_sha256={manifest['source_tree_sha256']}")
        print(f"file_count={manifest['file_count']}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except SourceTreeError as error:
        print(f"OSQ_E_SOURCE_TREE: {error}", file=sys.stderr)
        raise SystemExit(65)
