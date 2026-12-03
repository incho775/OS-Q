#!/usr/bin/env python3
"""Focused WP0 supply-chain and frozen-contract checks."""

from __future__ import annotations

import importlib.util
import json
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("osq_contracts", ROOT / "scripts/contracts/validate.py")
CONTRACTS = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(CONTRACTS)


class CodexContractsTest(unittest.TestCase):
    def test_frozen_contracts_accept_canonical_inputs(self) -> None:
        lock = CONTRACTS.load_lock()
        CONTRACTS.validate_image_package_inputs()
        CONTRACTS.validate_codex_contracts(lock)

    def test_floating_or_tampered_inputs_fail(self) -> None:
        source = (ROOT / "config/versions.lock").read_text(encoding="utf-8")
        with tempfile.TemporaryDirectory() as directory:
            temporary = Path(directory)
            floating = temporary / "versions.lock"
            floating.write_text(source.replace("rust-v0.146.1", "latest", 1), encoding="utf-8")
            with self.assertRaises(CONTRACTS.ContractError):
                CONTRACTS.load_lock(floating)

            profile = temporary / "keyboard-profile.v1.json"
            value = json.loads((ROOT / "config/vmware/keyboard-profile.v1.json").read_text(encoding="utf-8"))
            value["required_settings"]["enableOSShortcuts"] = True
            profile.write_text(json.dumps(value) + "\n", encoding="utf-8")
            with self.assertRaises(CONTRACTS.ContractError):
                CONTRACTS.validate_codex_contracts(CONTRACTS.load_lock(), profile_path=profile)

            schema = temporary / "broker-request.schema.json"
            value = json.loads((
                ROOT / "packages/osq-codex/root/usr/share/osq-codex/broker-request.schema.json"
            ).read_text(encoding="utf-8"))
            value["properties"]["verb"]["enum"].append("shell.exec")
            schema.write_text(json.dumps(value) + "\n", encoding="utf-8")
            with self.assertRaises(CONTRACTS.ContractError):
                CONTRACTS.validate_codex_contracts(CONTRACTS.load_lock(), schema_path=schema)

            image = temporary / "image.top-level"
            image.write_text((ROOT / "config/packages/image.top-level").read_text(encoding="utf-8").replace(
                "bubblewrap=0.11.0-2+deb13u1", "bubblewrap=latest"
            ), encoding="utf-8")
            with self.assertRaises(CONTRACTS.ContractError):
                CONTRACTS.validate_image_package_inputs(image)

    def test_broker_rejects_duplicate_packages(self) -> None:
        schema = CONTRACTS.load_json(
            ROOT / "packages/osq-codex/root/usr/share/osq-codex/broker-request.schema.json"
        )
        request = {
            "schema_version": 1,
            "request_id": "00000000-0000-0000-0000-000000000000",
            "verb": "package.install",
            "params": {"packages": ["curl", "curl"]},
        }
        self.assertTrue(CONTRACTS.schema_errors(request, schema, schema))

    def test_package_closure_must_be_authenticated_and_sorted(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            package_dir = Path(directory)
            digest = "a" * 64
            (package_dir / "closure.list").write_text(
                f"zlib1g|1.0|arm64|{digest}\napt|1.0|arm64|{digest}\n",
                encoding="utf-8",
            )
            with self.assertRaises(CONTRACTS.ContractError):
                CONTRACTS.validate_package_lists(package_dir)

        generator = (ROOT / "scripts/builder/package-lock-guest.sh").read_text(encoding="utf-8")
        for marker in (
            "gpgv --keyring",
            "authenticated Release mismatch",
            "no signed-index record",
            "for name in sorted(selected)",
            "top-level package inputs must be unique and sorted",
        ):
            self.assertIn(marker, generator)
        self.assertNotIn("sort -u)", generator)


if __name__ == "__main__":
    unittest.main()
