#!/usr/bin/env python3
"""Packaging checks for the OS-Q Codex privileged broker.

The broker's parser, policy, argv, and audit behaviour are tested by the Rust
unit tests in packages/osq-codex/runtime, which gate the package build.
"""

from __future__ import annotations

import shutil
import stat
import subprocess
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
SUDOERS = ROOT / "packages/osq-codex/root/etc/sudoers.d/osq-codex"
ALLOWLIST = ROOT / "packages/osq-codex/root/usr/share/osq-codex/allowed-services"


class BrokerTest(unittest.TestCase):
    def test_exact_packaged_policy_and_modes(self):
        self.assertEqual(SUDOERS.read_text(), (
            'admin ALL=(root) NOPASSWD:NOSETENV: /usr/lib/osq/osq-codex-broker ""\n'
        ))
        self.assertEqual(ALLOWLIST.read_text(), "fstrim.service\n")
        self.assertEqual(stat.S_IMODE(SUDOERS.stat().st_mode), 0o440)
        self.assertEqual(stat.S_IMODE(ALLOWLIST.stat().st_mode), 0o644)
        visudo = shutil.which("visudo")
        if visudo:
            subprocess.run((visudo, "-cf", str(SUDOERS)), check=True, capture_output=True)


if __name__ == "__main__":
    unittest.main()
