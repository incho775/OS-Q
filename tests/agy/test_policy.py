"""Policy, schema, and runtime safety contract tests for osq-agy."""

from __future__ import annotations

import json
import shutil
import stat
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/contracts"))

import validate  # noqa: E402


class AgyPolicyTest(unittest.TestCase):
    def test_settings_json_closed_policy(self) -> None:
        settings_path = ROOT / "packages/osq-agy/root/etc/osq-agy/settings.json"
        self.assertEqual(stat.S_IMODE(settings_path.stat().st_mode), 0o644)
        settings = json.loads(settings_path.read_text(encoding="utf-8"))
        self.assertEqual(settings["agentMode"], "")
        self.assertFalse(settings["allowNonWorkspaceAccess"])
        self.assertEqual(settings["artifactReviewPolicy"], "asks-for-review")
        self.assertTrue(settings["disableSlashCommands"])
        self.assertTrue(settings["enableTerminalSandbox"])
        self.assertEqual(settings["modelProvider"], "")
        self.assertEqual(settings["toolPermission"], "request-review")
        self.assertEqual(settings["permissions"]["allow"], [])
        self.assertEqual(settings["permissions"]["ask"], [])
        deny = settings["permissions"]["deny"]
        self.assertFalse(any(rule.startswith("read_file(") and "*" in rule for rule in deny))
        for expected in (
            "command(sudo)",
            "command(/usr/lib/osq/osq-agy-broker)",
            "read_file(~/.gemini)",
            "read_file(~/.local/share/keyrings)",
            "read_file(/run/user)",
            "read_url(*)",
            "execute_url(*)",
            "mcp(*)",
            "unsandboxed(*)",
        ):
            self.assertIn(expected, deny)

    def test_task_result_schema_bounds(self) -> None:
        schema = validate.load_json(ROOT / "packages/osq-agy/root/usr/share/osq-agy/task-result.schema.json")
        self.assertEqual(validate.schema_errors({"schema_version": 1, "text": "ok"}, schema, schema), [])
        self.assertNotEqual(
            validate.schema_errors({"schema_version": 1, "text": "x" * 65537}, schema, schema),
            [],
        )
        self.assertNotEqual(
            validate.schema_errors(
                {
                    "schema_version": 1,
                    "text": "ok",
                    "action": {"verb": "package.install", "params": {"packages": [f"p{i}" for i in range(17)]}},
                },
                schema,
                schema,
            ),
            [],
        )
        self.assertNotEqual(
            validate.schema_errors(
                {"schema_version": 1, "text": "ok", "action": {"verb": "shell.exec", "params": {}}},
                schema,
                schema,
            ),
            [],
        )

    def test_tampered_task_result_schema_rejected(self) -> None:
        lock = validate.load_lock()
        with tempfile.TemporaryDirectory() as tmp:
            bad_schema = Path(tmp) / "task-result.schema.json"
            data = json.loads(
                (ROOT / "packages/osq-agy/root/usr/share/osq-agy/task-result.schema.json").read_text(encoding="utf-8")
            )
            data["additionalProperties"] = True
            bad_schema.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
            with self.assertRaises(validate.ContractError):
                validate.validate_agy_contracts(lock, result_schema_path=bad_schema)

    def test_runtime_source_mutations_rejected(self) -> None:
        lock = validate.load_lock()
        mutations = [
            ("Cargo.toml", "[dependencies]\n", '[dependencies]\nserde = "1.0"\n'),
            ("src/policy.rs", '"--sandbox",\n', '"--dangerously-skip-permissions",\n'),
            ("src/launch.rs", "command.spawn()", 'Command::new("/bin/sh"); command.spawn()'),
            ("src/policy.rs", "pub fn is_id", "unsafe { }\npub fn is_id"),
        ]
        for rel_path, target, replacement in mutations:
            with tempfile.TemporaryDirectory() as tmp:
                runtime_copy = Path(tmp) / "runtime"
                shutil.copytree(ROOT / "packages/osq-agy/runtime", runtime_copy)
                target_file = runtime_copy / rel_path
                text = target_file.read_text(encoding="utf-8")
                self.assertIn(target, text)
                target_file.write_text(text.replace(target, replacement, 1), encoding="utf-8")
                with self.assertRaises(validate.ContractError):
                    validate.validate_agy_contracts(lock, runtime_path=runtime_copy)


if __name__ == "__main__":
    unittest.main()
