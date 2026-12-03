#!/usr/bin/env python3
"""Recompute and bind the complete image input set before performance boots."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from pathlib import Path


class InputBindingError(ValueError):
    pass


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def compute_input_digest(root: Path) -> str:
    root = root.resolve(strict=True)
    paths = []
    for relative in ("config", "packages", "scripts/image", "scripts/repo", "scripts/signer"):
        directory = root / relative
        if not directory.is_dir() or directory.is_symlink():
            raise InputBindingError(f"build input directory policy mismatch: {relative}")
        paths.extend(path for path in directory.rglob("*") if path.is_file() and not path.is_symlink())
    for relative in ("scripts/builder/package-lock-guest.sh", "builder/lima/osq-signer.yaml"):
        required = root / relative
        if not required.is_file() or required.is_symlink():
            raise InputBindingError(f"build input file policy mismatch: {relative}")
        paths.append(required)
    if not paths:
        raise InputBindingError("build input set is empty")
    lines = []
    for path in sorted(paths, key=lambda value: value.relative_to(root).as_posix().encode()):
        lines.append(f"{sha256(path)}  {path.relative_to(root).as_posix()}\n")
    return hashlib.sha256("".join(lines).encode()).hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", required=True, type=Path)
    parser.add_argument("--manifest", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    try:
        current = compute_input_digest(args.root)
        manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
        recorded = manifest.get("build_input_set_sha256")
        if recorded != current:
            raise InputBindingError(f"stale build input: current={current} manifest={recorded}")
        value = {
            "current_build_input_set_sha256": current,
            "manifest_build_input_set_sha256": recorded,
            "result": "PASS",
        }
        args.output.parent.mkdir(parents=True, exist_ok=True)
        temporary = args.output.with_name(args.output.name + ".tmp")
        temporary.write_text(json.dumps(value, sort_keys=True) + "\n", encoding="utf-8")
        os.replace(temporary, args.output)
        return 0
    except (InputBindingError, json.JSONDecodeError, OSError, ValueError) as exc:
        print(f"OSQ_E_PERFORMANCE_BUILD_INPUT: {exc}", file=sys.stderr)
        return 65


if __name__ == "__main__":
    raise SystemExit(main())
