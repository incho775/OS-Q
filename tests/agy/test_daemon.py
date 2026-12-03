"""Daemon packaging and systemd user-unit contract tests for osq-agy."""

from __future__ import annotations

import stat
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


class AgyDaemonTest(unittest.TestCase):
    def test_systemd_user_units_and_preset(self) -> None:
        socket = ROOT / "packages/osq-agy/root/usr/lib/systemd/user/osq-agyd.socket"
        service = ROOT / "packages/osq-agy/root/usr/lib/systemd/user/osq-agyd.service"
        preset = ROOT / "packages/osq-agy/root/usr/lib/systemd/user-preset/90-osq-agy.preset"
        for path in (socket, service, preset):
            self.assertTrue(path.is_file() and not path.is_symlink())
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o644)
        self.assertEqual(
            socket.read_text(encoding="utf-8"),
            "[Unit]\n"
            "Description=OS-Q AGY per-user activation socket\n\n"
            "[Socket]\n"
            "ListenStream=%t/osq-agyd.sock\n"
            "SocketMode=0600\n"
            "RemoveOnStop=yes\n\n"
            "[Install]\n"
            "WantedBy=sockets.target\n",
        )
        self.assertEqual(
            service.read_text(encoding="utf-8"),
            "[Unit]\n"
            "Description=OS-Q AGY per-user daemon\n"
            "Requires=osq-agyd.socket\n"
            "After=osq-agyd.socket\n\n"
            "[Service]\n"
            "Type=exec\n"
            "ExecStart=/usr/lib/osq/osq-agyd\n"
            "PrivateTmp=yes\n"
            "LockPersonality=yes\n"
            "KillMode=mixed\n"
            "TimeoutStopSec=2s\n",
        )
        self.assertEqual(
            preset.read_text(encoding="utf-8"),
            "enable osq-agyd.socket\ndisable osq-agyd.service\n",
        )

    def test_no_compiled_binaries_committed_under_root(self) -> None:
        self.assertFalse((ROOT / "packages/osq-agy/root/usr/lib/osq").exists())

    def test_daemon_source_invariants(self) -> None:
        daemon_src = (ROOT / "packages/osq-agy/runtime/src/daemon.rs").read_text(encoding="utf-8")
        for marker in (
            "pub const FRAME_MAX: usize = 16 * 1024;",
            'pub const BROKER_ARGV: [&str; 3] = ["/usr/bin/sudo", "-n", "/usr/lib/osq/osq-agy-broker"];',
            'pub const AUTH: &str = "/usr/lib/osq/agy/agy";',
            "sys::peer_uid(stream.as_raw_fd()).ok() != Some(sys::uid())",
            "state.mode = NORMAL;",
            "unsafe { UnixListener::from_raw_fd(3) }",
        ):
            self.assertIn(marker, daemon_src)


if __name__ == "__main__":
    unittest.main()
