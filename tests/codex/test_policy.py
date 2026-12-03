#!/usr/bin/env python3
"""Managed-policy and task-result schema contract checks.

The launcher's argv, environment, and output handling are tested by the Rust
unit tests in packages/osq-codex/runtime, which gate the package build.
"""

from __future__ import annotations

import importlib.util
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
CONTRACT_SPEC = importlib.util.spec_from_file_location(
    "osq_contracts", ROOT / "scripts/contracts/validate.py"
)
CONTRACTS = importlib.util.module_from_spec(CONTRACT_SPEC)
assert CONTRACT_SPEC.loader is not None
CONTRACT_SPEC.loader.exec_module(CONTRACTS)


class CodexPolicyTest(unittest.TestCase):
    def test_policy_files_and_schema_are_closed(self) -> None:
        CONTRACTS.validate_codex_contracts(CONTRACTS.load_lock())
        requirements = (
            ROOT / "packages/osq-codex/root/etc/codex/requirements.toml"
        ).read_text(encoding="utf-8")
        self.assertNotIn('"/usr/lib/osq/codex/**"', requirements)
        self.assertIn('"/usr/lib/osq/osq-codex-broker"', requirements)
        schema = CONTRACTS.load_json(
            ROOT / "packages/osq-codex/root/usr/share/osq-codex/task-result.schema.json"
        )
        self.assertTrue(CONTRACTS.schema_errors(
            {"schema_version": 1, "text": "ok", "provider": "hostile"}, schema, schema
        ))
        self.assertTrue(CONTRACTS.schema_errors({
            "schema_version": 1,
            "text": "no",
            "action": {"verb": "package.install", "params": {"packages": ["curl"], "argv": ["sh"]}},
        }, schema, schema))
        self.assertFalse(CONTRACTS.schema_errors(
            {"schema_version": 1, "text": "x" * 65536}, schema, schema
        ))
        self.assertTrue(CONTRACTS.schema_errors(
            {"schema_version": 1, "text": "x" * 65537}, schema, schema
        ))

        with tempfile.TemporaryDirectory() as directory:
            tampered = Path(directory) / "requirements.toml"
            source = ROOT / "packages/osq-codex/root/etc/codex/requirements.toml"
            tampered.write_text(source.read_text().replace("network]\nenabled = false", "network]\nenabled = true"))
            tampered.chmod(0o644)
            with self.assertRaises(CONTRACTS.ContractError):
                CONTRACTS.validate_codex_contracts(CONTRACTS.load_lock(), requirements_path=tampered)

            tampered_schema = Path(directory) / "task-result.schema.json"
            source_schema = ROOT / "packages/osq-codex/root/usr/share/osq-codex/task-result.schema.json"
            tampered_schema.write_text(source_schema.read_text().replace("65536", "65537"))
            tampered_schema.chmod(0o644)
            with self.assertRaises(CONTRACTS.ContractError):
                CONTRACTS.validate_codex_contracts(
                    CONTRACTS.load_lock(), result_schema_path=tampered_schema
                )

    def test_runtime_source_contract_rejects_drift(self) -> None:
        runtime = ROOT / "packages/osq-codex/runtime"
        mutations = (
            ("Cargo.toml", "[dependencies]\n", '[dependencies]\nlibc = "0.2"\n'),
            ("src/policy.rs", '"--ask-for-approval", "never",', '"--ask-for-approval", "never", "--search",'),
            ("src/daemon.rs", "pub const FRAME_MAX: usize = 16 * 1024;", "pub const FRAME_MAX: usize = 64 * 1024;"),
            ("src/broker.rs", '"--no-remove", ', ""),
            ("src/broker.rs", ".env_clear()", ""),
            ("src/broker.rs", "pub fn main()", "unsafe fn hidden() {}\npub fn main()"),
            ("src/launch.rs", ".env_clear()", "// .env_clear()"),
            ("src/broker.rs", "pub fn main()", "#[cfg(test)]\nfn only_in_tests() {}\npub fn main()"),
            ("src/lib.rs", "pub mod broker;", "pub mod broker;\npub mod extra;"),
            ("src/bin/osq-codex-broker.rs", "broker::main()", "daemon::main()"),
            ("Cargo.toml", "publish = false", 'publish = false\nbuild = "src/gen.rs"'),
            (".cargo/config.toml", "[build]", "[profile.release]\nstrip = false\n[build]"),
            ("src/daemon.rs", "let listener = adopted.try_clone().ok()?;", "let listener = adopted;"),
            ("src/launch.rs", "command.spawn()", 'Command::new("/bin/sh").spawn()'),
        )
        for name, old, new in mutations:
            with self.subTest(name=name, new=new), tempfile.TemporaryDirectory() as directory:
                copy = Path(directory) / "runtime"
                for source in runtime.rglob("*"):
                    if source.is_file():
                        target = copy / source.relative_to(runtime)
                        target.parent.mkdir(parents=True, exist_ok=True)
                        text = source.read_text(encoding="utf-8")
                        if source == runtime / name:
                            self.assertIn(old, text)
                            text = text.replace(old, new, 1)
                        target.write_text(text, encoding="utf-8")
                        target.chmod(0o644)
                with self.assertRaises(CONTRACTS.ContractError):
                    CONTRACTS.validate_codex_contracts(CONTRACTS.load_lock(), runtime_path=copy)


if __name__ == "__main__":
    unittest.main()
