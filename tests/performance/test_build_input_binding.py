#!/usr/bin/env python3
"""Prove that a changed current input cannot reuse a stale manifest."""

from __future__ import annotations

import importlib.util
import json
import shutil
import subprocess
import tempfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
HELPER = ROOT / "tests/performance/check_build_inputs.py"


def runner_count() -> int:
    completed = subprocess.run(["/bin/ps", "-axo", "comm="], check=True, stdout=subprocess.PIPE, text=True)
    return sum(1 for line in completed.stdout.splitlines() if line.strip().endswith("/osq-vm"))


def main() -> int:
    temporary = Path(tempfile.mkdtemp(prefix="osq-input-binding."))
    try:
        for directory in ("config", "packages", "scripts/image", "scripts/repo", "scripts/signer", "scripts/builder", "builder/lima"):
            (temporary / directory).mkdir(parents=True, exist_ok=True)
        (temporary / "config/value").write_text("one\n", encoding="utf-8")
        (temporary / "packages/value").write_text("two\n", encoding="utf-8")
        (temporary / "scripts/image/value").write_text("three\n", encoding="utf-8")
        (temporary / "scripts/repo/build-guest.sh").write_text("four\n", encoding="utf-8")
        (temporary / "scripts/repo/build.sh").write_text("five\n", encoding="utf-8")
        (temporary / "scripts/signer/run.sh").write_text("six\n", encoding="utf-8")
        (temporary / "scripts/builder/package-lock-guest.sh").write_text("locked guest closure\n", encoding="utf-8")
        (temporary / "builder/lima/osq-signer.yaml").write_text("seven\n", encoding="utf-8")
        spec = importlib.util.spec_from_file_location("input_binding", HELPER)
        if spec is None or spec.loader is None:
            raise AssertionError("cannot load input binding helper")
        module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
        digest = module.compute_input_digest(temporary)
        manifest = temporary / "manifest.json"
        manifest.write_text(json.dumps({"build_input_set_sha256": digest}) + "\n", encoding="utf-8")
        output = temporary / "binding.json"
        valid = subprocess.run(["python3", str(HELPER), "--root", str(temporary), "--manifest", str(manifest), "--output", str(output)], check=False)
        if valid.returncode != 0 or json.loads(output.read_text(encoding="utf-8"))["result"] != "PASS":
            raise AssertionError("matching build input binding failed")
        output.unlink()
        (temporary / "scripts/builder/package-lock-guest.sh").write_text("changed\n", encoding="utf-8")
        runners_before = runner_count()
        stale = subprocess.run(["python3", str(HELPER), "--root", str(temporary), "--manifest", str(manifest), "--output", str(output)], check=False, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        runners_after = runner_count()
        if stale.returncode != 65 or output.exists() or runners_before != 0 or runners_after != 0 or not stale.stderr.startswith("OSQ_E_PERFORMANCE_BUILD_INPUT: stale build input: current="):
            raise AssertionError("stale manifest/input binding was accepted")
        print("OSQ: fresh input binding and stale-input exact65 no-runner rejection PASS")
        return 0
    finally:
        shutil.rmtree(temporary, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
