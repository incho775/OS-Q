#!/usr/bin/env python3
"""Packaging checks for the socket-activated OS-Q Codex daemon.

The daemon's behaviour is tested by the Rust unit tests in
packages/osq-codex/runtime, which gate the package build in the builder.
"""

from __future__ import annotations

import stat
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
PACKAGE_ROOT = ROOT / "packages/osq-codex/root"


class DaemonTest(unittest.TestCase):
    def test_packaged_units_and_modes_are_exact(self):
        socket_unit = PACKAGE_ROOT / "usr/lib/systemd/user/osq-codexd.socket"
        service_unit = PACKAGE_ROOT / "usr/lib/systemd/user/osq-codexd.service"
        preset = PACKAGE_ROOT / "usr/lib/systemd/user-preset/90-osq-codex.preset"
        self.assertEqual(socket_unit.read_text(), (
            "[Unit]\nDescription=OS-Q Codex per-user activation socket\n\n"
            "[Socket]\nListenStream=%t/osq-codexd.sock\nSocketMode=0600\nRemoveOnStop=yes\n\n"
            "[Install]\nWantedBy=sockets.target\n"
        ))
        self.assertEqual(preset.read_text(), "enable osq-codexd.socket\ndisable osq-codexd.service\n")
        self.assertIn("ExecStart=/usr/lib/osq/osq-codexd\n", service_unit.read_text())
        self.assertNotIn("WantedBy=", service_unit.read_text())
        self.assertNotIn("NoNewPrivileges=yes", service_unit.read_text())
        for path in (socket_unit, service_unit, preset):
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o644)
        # The binary is compiled in the builder; no copy may be committed here.
        self.assertFalse((PACKAGE_ROOT / "usr/lib/osq").exists())


if __name__ == "__main__":
    unittest.main()
