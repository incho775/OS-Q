"""Broker policy and source contract tests for osq-agy."""

from __future__ import annotations

import shutil
import stat
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


class AgyBrokerTest(unittest.TestCase):
    def test_sudoers_rule_and_syntax(self) -> None:
        sudoers = ROOT / "packages/osq-agy/root/etc/sudoers.d/osq-agy"
        self.assertTrue(sudoers.is_file() and not sudoers.is_symlink())
        self.assertEqual(stat.S_IMODE(sudoers.stat().st_mode), 0o440)
        self.assertEqual(
            sudoers.read_text(encoding="utf-8"),
            'admin ALL=(root) NOPASSWD:NOSETENV: /usr/lib/osq/osq-agy-broker ""\n',
        )
        visudo = shutil.which("visudo") or ("/usr/sbin/visudo" if Path("/usr/sbin/visudo").exists() else None)
        if visudo:
            result = subprocess.run([visudo, "-cf", str(sudoers)], capture_output=True, text=True, check=False)
            self.assertEqual(result.returncode, 0, msg=result.stderr)

    def test_service_allowlist_literal_and_mode(self) -> None:
        allowlist = ROOT / "packages/osq-agy/root/usr/share/osq-agy/allowed-services"
        self.assertTrue(allowlist.is_file() and not allowlist.is_symlink())
        self.assertEqual(stat.S_IMODE(allowlist.stat().st_mode), 0o644)
        self.assertEqual(allowlist.read_text(encoding="utf-8"), "fstrim.service\n")

    def test_broker_source_invariants(self) -> None:
        broker_src = (ROOT / "packages/osq-agy/runtime/src/broker.rs").read_text(encoding="utf-8")
        for marker in (
            "pub const MAX_REQUEST: usize = 16 * 1024;",
            'pub const ALLOWLIST: &str = "/usr/share/osq-agy/allowed-services";',
            '"/usr/bin/apt-get"',
            '"--no-remove"',
            'const SYSTEMCTL: &str = "/usr/bin/systemctl";',
            '"/usr/bin/logger"',
            ".env_clear()",
            ".custom_flags(crate::sys::O_NOFOLLOW)",
        ):
            self.assertIn(marker, broker_src)


if __name__ == "__main__":
    unittest.main()
