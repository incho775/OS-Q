#!/usr/bin/env python3
"""Validate image inputs before replacing the fixed performance output set."""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import shutil
import sys
from pathlib import Path


class PrepareError(ValueError):
    pass


def load_binding_helper():
    path = Path(__file__).with_name("check_build_inputs.py")
    spec = importlib.util.spec_from_file_location("osq_performance_input_binding", path)
    if spec is None or spec.loader is None:
        raise PrepareError("cannot load build-input helper")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def remove_scoped(path: Path) -> None:
    if path.is_symlink() or path.is_file():
        path.unlink()
    elif path.is_dir():
        shutil.rmtree(path)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", required=True, type=Path)
    parser.add_argument("--manifest", required=True, type=Path)
    parser.add_argument("--temporary-binding", required=True, type=Path)
    args = parser.parse_args()
    try:
        root = args.root.resolve(strict=True)
        manifest = args.manifest.resolve(strict=True)
        manifest.relative_to(root)
        work = root / "out/performance/g008"
        report = root / "out/reports/metrics.json"
        helper = load_binding_helper()
        current = helper.compute_input_digest(root)
        value = json.loads(manifest.read_text(encoding="utf-8"))
        recorded = value.get("build_input_set_sha256")
        if recorded != current:
            raise PrepareError(f"stale build input: current={current} manifest={recorded}")

        binding = {
            "current_build_input_set_sha256": current,
            "manifest_build_input_set_sha256": recorded,
            "result": "PASS",
        }
        args.temporary_binding.parent.mkdir(parents=True, exist_ok=True)
        args.temporary_binding.write_text(json.dumps(binding, sort_keys=True) + "\n", encoding="utf-8")

        remove_scoped(work)
        remove_scoped(report)
        work.mkdir(parents=True, exist_ok=False)
        report.parent.mkdir(parents=True, exist_ok=True)
        destination = work / "build-input-binding.json"
        staged = work / ".build-input-binding.tmp"
        staged.write_bytes(args.temporary_binding.read_bytes())
        os.replace(staged, destination)
        return 0
    except (PrepareError, json.JSONDecodeError, OSError, ValueError) as exc:
        print(f"OSQ_E_PERFORMANCE_BUILD_INPUT: {exc}", file=sys.stderr)
        return 65


if __name__ == "__main__":
    raise SystemExit(main())
