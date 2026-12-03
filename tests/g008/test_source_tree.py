#!/usr/bin/env python3
from __future__ import annotations

import importlib.util
import json
import pathlib
import tempfile


ROOT = pathlib.Path(__file__).resolve().parents[2]
UI_LAYER = "u" + "i"
MODULE_PATH = ROOT / "scripts/test/source-tree.py"
SPEC = importlib.util.spec_from_file_location("osq_source_tree", MODULE_PATH)
assert SPEC is not None and SPEC.loader is not None
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


def must_fail(label: str, operation) -> None:
    try:
        operation()
    except MODULE.SourceTreeError:
        return
    raise AssertionError(f"negative fixture unexpectedly passed: {label}")


with tempfile.TemporaryDirectory() as temporary_name:
    temporary = pathlib.Path(temporary_name)
    source = temporary / "source"
    source.mkdir()
    (source / "README.md").write_text("fixture\n", encoding="utf-8")
    script = source / "scripts/tool.sh"
    script.parent.mkdir()
    script.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    script.chmod(0o700)
    (source / UI_LAYER / "node_modules").mkdir(parents=True)
    (source / UI_LAYER / "node_modules/ignored").write_text("ignored\n", encoding="utf-8")
    (source / "vm-runner/.build").mkdir(parents=True)
    (source / "vm-runner/.build/ignored").write_text("ignored\n", encoding="utf-8")
    (source / "scripts/__pycache__").mkdir()
    (source / "scripts/__pycache__/ignored.pyc").write_bytes(b"generated")
    (source / "scripts/.DS_Store").write_bytes(b"generated")

    manifest = MODULE.build_manifest(source)
    assert manifest["file_count"] == 2
    entries = manifest["entries"]
    assert [entry["path"] for entry in entries] == ["README.md", "scripts/tool.sh"]
    assert entries[1]["mode"] == "100755"
    MODULE.verify(source, manifest)

    destination = temporary / "copy"
    MODULE.copy_from_manifest(source, destination, manifest)
    MODULE.verify(destination, manifest)
    assert (destination / "scripts/tool.sh").stat().st_mode & 0o777 == 0o755

    (source / "README.md").write_text("changed\n", encoding="utf-8")
    must_fail("content drift", lambda: MODULE.verify(source, manifest))
    (source / "README.md").write_text("fixture\n", encoding="utf-8")

    (source / "unknown.txt").write_text("unknown\n", encoding="utf-8")
    must_fail("unknown top-level path", lambda: MODULE.build_manifest(source))
    (source / "unknown.txt").unlink()

    (source / "scripts/link").symlink_to("tool.sh")
    must_fail("source symlink", lambda: MODULE.build_manifest(source))
    (source / "scripts/link").unlink()

    hostile = json.loads(json.dumps(manifest))
    hostile["entries"][0]["sha256"] = "0" * 64
    must_fail("forged aggregate", lambda: MODULE.validate_manifest_shape(hostile))

    duplicate = temporary / "duplicate.json"
    duplicate.write_text('{"schema_version":1,"schema_version":1}\n', encoding="utf-8")
    must_fail("duplicate JSON key", lambda: MODULE.load_manifest(duplicate))

print("OSQ: G008 source-tree manifest hostile tests PASS")
