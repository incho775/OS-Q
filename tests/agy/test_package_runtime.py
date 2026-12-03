"""Package staging and wrapper tests for osq-agy."""

from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import stat
import tarfile
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PREPARE_SPEC = importlib.util.spec_from_file_location("prepare_agy", ROOT / "scripts/repo/prepare-agy.py")
assert PREPARE_SPEC and PREPARE_SPEC.loader
prepare_agy = importlib.util.module_from_spec(PREPARE_SPEC)
PREPARE_SPEC.loader.exec_module(prepare_agy)


def make_archive(path: Path, entries: list[tuple[str, bytes, bool]]) -> tuple[str, str]:
    with tarfile.open(path, "w:gz") as archive:
        for name, content, is_symlink in entries:
            info = tarfile.TarInfo(name)
            if is_symlink:
                info.type = tarfile.SYMTYPE
                info.linkname = "/bin/sh"
                archive.addfile(info)
            else:
                info.size = len(content)
                info.mode = 0o755
                archive.addfile(info, io.BytesIO(content))
    data = path.read_bytes()
    return hashlib.sha256(data).hexdigest(), hashlib.sha512(data).hexdigest()


class AgyPackageRuntimeTest(unittest.TestCase):
    def test_prepare_agy_extracts_single_binary_and_provenance(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            archive = root / "agy.tar.gz"
            sha256, sha512 = make_archive(archive, [("antigravity", b"#!/bin/sh\necho 1.5.14\n", False)])
            dest = root / "stage"
            provenance = {
                "schema_version": 1,
                "version": "1.5.14",
                "build_id": "1.5.14-5302690847260672",
                "target": "linux_arm64_musl",
                "architecture": "arm64",
                "upstream_url": "https://storage.googleapis.com/antigravity-public/antigravity-cli/1.5.14-5302690847260672/linux-arm-musl/cli_linux_arm64_musl.tar.gz",
                "upstream_sha256": sha256,
                "upstream_sha512": sha512,
            }
            prepare_agy.prepare(archive, sha256, sha512, "antigravity", dest, provenance)
            binary = dest / "usr/lib/osq/agy/agy"
            self.assertTrue(binary.is_file() and not binary.is_symlink())
            self.assertEqual(stat.S_IMODE(binary.stat().st_mode), 0o755)
            self.assertEqual(binary.read_bytes(), b"#!/bin/sh\necho 1.5.14\n")
            provenance_file = dest / "usr/share/doc/osq-agy/upstream-provenance.json"
            self.assertEqual(stat.S_IMODE(provenance_file.stat().st_mode), 0o644)
            self.assertEqual(json.loads(provenance_file.read_text(encoding="utf-8")), provenance)

    def test_prepare_agy_rejects_digest_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            archive = root / "agy.tar.gz"
            sha256, sha512 = make_archive(archive, [("antigravity", b"payload", False)])
            with self.assertRaises(ValueError):
                prepare_agy.prepare(archive, "0" * 64, sha512, "antigravity", root / "d1", {})
            with self.assertRaises(ValueError):
                prepare_agy.prepare(archive, sha256, "0" * 128, "antigravity", root / "d2", {})

    def test_prepare_agy_rejects_malformed_archives(self) -> None:
        cases = [
            [("antigravity", b"", True)],
            [("../antigravity", b"bad", False)],
            [("antigravity", b"ok", False), ("extra", b"bad", False)],
            [("other", b"bad", False)],
        ]
        with tempfile.TemporaryDirectory() as tmp:
            for index, entries in enumerate(cases):
                archive = Path(tmp) / f"bad-{index}.tar.gz"
                sha256, sha512 = make_archive(archive, entries)
                with self.assertRaises(ValueError):
                    prepare_agy.prepare(archive, sha256, sha512, "antigravity", Path(tmp) / f"dest-{index}", {})

    def test_wrappers_and_desktop_entry(self) -> None:
        agy_bin = ROOT / "packages/osq-agy/root/usr/bin/agy"
        login_bin = ROOT / "packages/osq-agy/root/usr/bin/agy-login"
        desktop = ROOT / "packages/osq-agy/root/usr/share/applications/osq-agy.desktop"
        for path in (agy_bin, login_bin):
            self.assertTrue(path.is_file() and not path.is_symlink())
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o755)
        self.assertEqual(agy_bin.read_text(encoding="utf-8"), '#!/bin/sh\nexec /usr/lib/osq/agy/agy "$@"\n')
        self.assertEqual(login_bin.read_text(encoding="utf-8"), "#!/bin/sh\nexec /usr/lib/osq/agy/agy acp --login\n")
        self.assertTrue(desktop.is_file() and not desktop.is_symlink())
        self.assertEqual(stat.S_IMODE(desktop.stat().st_mode), 0o644)
        self.assertEqual(
            desktop.read_text(encoding="utf-8"),
            "[Desktop Entry]\n"
            "Type=Application\n"
            "Name=Antigravity (Gemini)\n"
            "Comment=Sign in with Google OAuth and use Gemini via Antigravity CLI\n"
            "Exec=/usr/bin/agy\n"
            "Icon=utilities-terminal\n"
            "Terminal=true\n"
            "Categories=Development;Utility;\n",
        )


if __name__ == "__main__":
    unittest.main()
