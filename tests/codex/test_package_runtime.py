#!/usr/bin/env python3
"""Hostile archive and staged Codex runtime checks."""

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
SPEC = importlib.util.spec_from_file_location("prepare_codex", ROOT / "scripts/repo/prepare-codex.py")
PREPARE = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(PREPARE)
MEMBER = "codex-aarch64-unknown-linux-musl"


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def archive(path: Path, members: list[tuple[str, bytes, str]]) -> None:
    with tarfile.open(path, "w:gz") as output:
        for name, payload, kind in members:
            item = tarfile.TarInfo(name)
            if kind == "symlink":
                item.type = tarfile.SYMTYPE
                item.linkname = "/bin/sh"
                output.addfile(item)
            else:
                item.size = len(payload)
                item.mode = 0o755
                output.addfile(item, io.BytesIO(payload))


class PackageRuntimeTest(unittest.TestCase):
    def test_safe_archive_and_hostile_variants(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            license_path, notice_path, sigstore_path = root / "LICENSE", root / "NOTICE", root / "asset.sigstore"
            license_path.write_text("license\n", encoding="utf-8")
            notice_path.write_text("notice\n", encoding="utf-8")
            sigstore_path.write_text("sigstore\n", encoding="utf-8")
            for path in (license_path, notice_path, sigstore_path):
                path.chmod(0o600)
            good = root / "good.tar.gz"
            archive(good, [(MEMBER, b"codex-cli 0.146.1\n", "file")])
            destination = root / "stage"
            PREPARE.prepare(
                good, sha(good), sigstore_path, sha(sigstore_path), MEMBER,
                license_path, sha(license_path), notice_path, sha(notice_path),
                destination, {
                    "schema_version": 1,
                    "version": "0.146.1",
                    "release_tag": "rust-v0.146.1",
                    "target": "aarch64-unknown-linux-musl",
                    "architecture": "arm64",
                    "upstream_url": "https://example.invalid/codex.tar.gz",
                    "upstream_sha256": sha(good),
                    "sigstore_url": "https://example.invalid/codex.sigstore",
                    "sigstore_sha256": sha(sigstore_path),
                    "sigstore_verification": "SHA-256 verified; cryptographic signature verification not performed",
                    "license_sha256": sha(license_path),
                    "notice_sha256": sha(notice_path),
                },
            )
            binary = destination / "usr/lib/osq/codex/codex"
            self.assertEqual(binary.read_bytes(), b"codex-cli 0.146.1\n")
            self.assertEqual(stat.S_IMODE(binary.stat().st_mode), 0o755)
            self.assertEqual((destination / (
                "usr/share/doc/osq-codex/codex-aarch64-unknown-linux-musl.sigstore"
            )).read_text(), "sigstore\n")
            docs = destination / "usr/share/doc/osq-codex"
            self.assertEqual(stat.S_IMODE(docs.stat().st_mode), 0o755)
            for name in ("LICENSE", "NOTICE", "codex-aarch64-unknown-linux-musl.sigstore",
                         "upstream-provenance.json"):
                self.assertEqual(stat.S_IMODE((docs / name).stat().st_mode), 0o644)
            self.assertEqual(json.loads((
                destination / "usr/share/doc/osq-codex/upstream-provenance.json"
            ).read_text()), {
                "schema_version": 1,
                "version": "0.146.1",
                "release_tag": "rust-v0.146.1",
                "target": "aarch64-unknown-linux-musl",
                "architecture": "arm64",
                "upstream_url": "https://example.invalid/codex.tar.gz",
                "upstream_sha256": sha(good),
                "sigstore_url": "https://example.invalid/codex.sigstore",
                "sigstore_sha256": sha(sigstore_path),
                "sigstore_verification": "SHA-256 verified; cryptographic signature verification not performed",
                "license_sha256": sha(license_path),
                "notice_sha256": sha(notice_path),
            })
            with self.assertRaises(ValueError):
                PREPARE.prepare(
                    good, sha(good), sigstore_path, "0" * 64, MEMBER,
                    license_path, sha(license_path), notice_path, sha(notice_path),
                    root / "bad-sigstore", {},
                )

            hostile = {
                "traversal": [("../" + MEMBER, b"x", "file")],
                "symlink": [(MEMBER, b"", "symlink")],
                "extra": [(MEMBER, b"x", "file"), ("extra", b"x", "file")],
            }
            for label, members in hostile.items():
                with self.subTest(label=label):
                    path = root / f"{label}.tar.gz"
                    archive(path, members)
                    with self.assertRaises(ValueError):
                        PREPARE.prepare(
                            path, sha(path), sigstore_path, sha(sigstore_path), MEMBER,
                            license_path, sha(license_path),
                            notice_path, sha(notice_path), root / label, {},
                        )
            with self.assertRaises(ValueError):
                PREPARE.prepare(
                    good, "0" * 64, sigstore_path, sha(sigstore_path), MEMBER,
                    license_path, sha(license_path),
                    notice_path, sha(notice_path), root / "tampered", {},
                )

    def test_wrapper_is_fixed_keyring_launch(self) -> None:
        wrapper = ROOT / "packages/osq-codex/root/usr/bin/codex"
        self.assertEqual(wrapper.read_text(encoding="utf-8"), (
            "#!/bin/sh\n"
            "exec /usr/lib/osq/codex/codex --config 'cli_auth_credentials_store=\"keyring\"' \"$@\"\n"
        ))


if __name__ == "__main__":
    unittest.main()
