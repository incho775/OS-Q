"""Contract validation tests for the pinned OS-Q AGY package."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/contracts"))

import validate  # noqa: E402


class AgyContractsTest(unittest.TestCase):
    def test_agy_contracts_valid(self) -> None:
        lock = validate.load_lock()
        validate.validate_agy_contracts(lock)

    def test_floating_agy_build_id_rejected(self) -> None:
        text = (ROOT / "config/versions.lock").read_text(encoding="utf-8")
        lines = [
            "AGY_BUILD_ID=latest" if line.startswith("AGY_BUILD_ID=") else line
            for line in text.splitlines()
        ]
        with tempfile.TemporaryDirectory() as tmp:
            bad_lock = Path(tmp) / "versions.lock"
            bad_lock.write_text("\n".join(lines) + "\n", encoding="utf-8")
            with self.assertRaises(validate.ContractError):
                validate.load_lock(bad_lock)

    def test_tampered_settings_rejected(self) -> None:
        lock = validate.load_lock()
        with tempfile.TemporaryDirectory() as tmp:
            bad_settings = Path(tmp) / "settings.json"
            data = json.loads((ROOT / "packages/osq-agy/root/etc/osq-agy/settings.json").read_text(encoding="utf-8"))
            data["enableTerminalSandbox"] = False
            bad_settings.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
            with self.assertRaises(validate.ContractError):
                validate.validate_agy_contracts(lock, settings_path=bad_settings)

    def test_tampered_broker_schema_rejected(self) -> None:
        lock = validate.load_lock()
        with tempfile.TemporaryDirectory() as tmp:
            bad_schema = Path(tmp) / "broker-request.schema.json"
            data = json.loads(
                (ROOT / "packages/osq-agy/root/usr/share/osq-agy/broker-request.schema.json").read_text(encoding="utf-8")
            )
            data["additionalProperties"] = True
            bad_schema.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
            with self.assertRaises(validate.ContractError):
                validate.validate_agy_contracts(lock, schema_path=bad_schema)

    def test_non_arm64_control_rejected(self) -> None:
        lock = validate.load_lock()
        with tempfile.TemporaryDirectory() as tmp:
            bad_control = Path(tmp) / "control"
            control_text = (ROOT / "packages/osq-agy/control").read_text(encoding="utf-8")
            bad_control.write_text(control_text.replace("Architecture: arm64", "Architecture: amd64"), encoding="utf-8")
            with self.assertRaises(validate.ContractError):
                validate.validate_agy_contracts(lock, control_path=bad_control)

    def test_broker_schema_checks_canonical_and_duplicate_requests(self) -> None:
        schema = validate.load_json(ROOT / "packages/osq-agy/root/usr/share/osq-agy/broker-request.schema.json")
        request_id = "00000000-0000-0000-0000-000000000000"
        valid = {
            "schema_version": 1,
            "request_id": request_id,
            "verb": "package.install",
            "params": {"packages": ["curl"]},
        }
        self.assertEqual(validate.schema_errors(valid, schema, schema), [])
        duplicate = {
            "schema_version": 1,
            "request_id": request_id,
            "verb": "package.install",
            "params": {"packages": ["curl", "curl"]},
        }
        self.assertNotEqual(validate.schema_errors(duplicate, schema, schema), [])


if __name__ == "__main__":
    unittest.main()
