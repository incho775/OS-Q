#!/usr/bin/env python3
"""Prove stale preflight preserves the previous work/report byte-for-byte."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import shutil
import subprocess
import tempfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
PREPARE = ROOT / "tests/performance/prepare_performance_outputs.py"
INPUTS = ROOT / "tests/performance/check_build_inputs.py"


def tree_digest(path: Path) -> str:
    digest = hashlib.sha256()
    for item in sorted(path.rglob("*"), key=lambda value: value.relative_to(path).as_posix()):
        relative = item.relative_to(path).as_posix().encode()
        digest.update(relative + b"\0")
        if item.is_file() and not item.is_symlink():
            digest.update(item.read_bytes())
    return digest.hexdigest()


def runner_count() -> int:
    value = subprocess.run(["/bin/ps", "-axo", "comm="], check=True, stdout=subprocess.PIPE, text=True)
    return sum(1 for line in value.stdout.splitlines() if line.strip().endswith("/osq-vm"))


def main() -> int:
    temporary = Path(tempfile.mkdtemp(prefix="osq-performance-prepare."))
    try:
        for directory in ("config", "packages", "scripts/image", "scripts/repo", "scripts/signer", "scripts/builder", "builder/lima", "out/artifacts/test", "out/performance/g008", "out/reports"):
            (temporary / directory).mkdir(parents=True, exist_ok=True)
        (temporary / "config/value").write_text("one\n", encoding="utf-8")
        (temporary / "packages/value").write_text("two\n", encoding="utf-8")
        (temporary / "scripts/image/value").write_text("three\n", encoding="utf-8")
        (temporary / "scripts/repo/build-guest.sh").write_text("four\n", encoding="utf-8")
        (temporary / "scripts/repo/build.sh").write_text("five\n", encoding="utf-8")
        (temporary / "scripts/signer/run.sh").write_text("six\n", encoding="utf-8")
        (temporary / "scripts/builder/package-lock-guest.sh").write_text("locked guest closure\n", encoding="utf-8")
        (temporary / "builder/lima/osq-signer.yaml").write_text("seven\n", encoding="utf-8")
        work = temporary / "out/performance/g008"
        report = temporary / "out/reports/metrics.json"
        (work / "prior.bin").write_bytes(b"prior-work\x00evidence")
        (work / "nested").mkdir()
        (work / "nested/log").write_bytes(b"prior-log\n")
        report.write_bytes(b"prior-report\x00json")
        manifest = temporary / "out/artifacts/test/artifact-manifest.json"
        manifest.write_text(json.dumps({"build_input_set_sha256": "0" * 64}) + "\n", encoding="utf-8")
        work_before, report_before = tree_digest(work), report.read_bytes()
        runners_before = runner_count()
        binding = temporary / "binding.tmp"
        stale = subprocess.run(["python3", str(PREPARE), "--root", str(temporary), "--manifest", str(manifest), "--temporary-binding", str(binding)], check=False, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        runners_after = runner_count()
        if stale.returncode != 65 or binding.exists() or tree_digest(work) != work_before or report.read_bytes() != report_before or runners_before != 0 or runners_after != 0:
            raise AssertionError("stale preflight changed prior evidence or runner state")
        if not stale.stderr.startswith("OSQ_E_PERFORMANCE_BUILD_INPUT: stale build input: current="):
            raise AssertionError("stale preflight diagnostic mismatch")

        spec = importlib.util.spec_from_file_location("input_binding", INPUTS)
        if spec is None or spec.loader is None:
            raise AssertionError("cannot load input helper")
        module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
        current = module.compute_input_digest(temporary)
        manifest.write_text(json.dumps({"build_input_set_sha256": current}) + "\n", encoding="utf-8")
        valid = subprocess.run(["python3", str(PREPARE), "--root", str(temporary), "--manifest", str(manifest), "--temporary-binding", str(binding)], check=False)
        if valid.returncode != 0 or report.exists() or sorted(path.name for path in work.iterdir()) != ["build-input-binding.json"]:
            raise AssertionError("successful preflight did not replace the scoped output set")
        print("OSQ: stale preserves prior work/report; fresh scoped replacement PASS")
        return 0
    finally:
        shutil.rmtree(temporary, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
