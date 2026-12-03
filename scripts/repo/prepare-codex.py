#!/usr/bin/env python3
"""Verify and safely stage the one-file Codex release archive."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import tarfile
from pathlib import Path


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def prepare(
    archive: Path,
    archive_sha256: str,
    sigstore_path: Path,
    sigstore_sha256: str,
    member_name: str,
    license_path: Path,
    license_sha256: str,
    notice_path: Path,
    notice_sha256: str,
    destination: Path,
    provenance: dict[str, str],
) -> None:
    inputs = (
        (archive, archive_sha256), (sigstore_path, sigstore_sha256),
        (license_path, license_sha256), (notice_path, notice_sha256),
    )
    if any(not path.is_file() or path.is_symlink() or digest(path) != expected for path, expected in inputs):
        raise ValueError("Codex input digest mismatch")
    with tarfile.open(archive, "r:gz") as source:
        members = source.getmembers()
        if len(members) != 1 or members[0].name != member_name or not members[0].isfile():
            raise ValueError("Codex archive must contain only the expected regular executable")
        payload = source.extractfile(members[0])
        if payload is None:
            raise ValueError("Codex archive executable is unreadable")
        binary = destination / "usr/lib/osq/codex/codex"
        binary.parent.mkdir(parents=True, exist_ok=True)
        with binary.open("wb") as output:
            shutil.copyfileobj(payload, output)
        os.chmod(binary, 0o755)
    docs = destination / "usr/share/doc/osq-codex"
    docs.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(license_path, docs / "LICENSE")
    shutil.copyfile(notice_path, docs / "NOTICE")
    shutil.copyfile(sigstore_path, docs / f"{member_name}.sigstore")
    provenance_path = docs / "upstream-provenance.json"
    provenance_path.write_text(
        json.dumps(provenance, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    for path in (docs / "LICENSE", docs / "NOTICE", docs / f"{member_name}.sigstore", provenance_path):
        os.chmod(path, 0o644)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("archive", type=Path)
    parser.add_argument("archive_sha256")
    parser.add_argument("sigstore", type=Path)
    parser.add_argument("sigstore_sha256")
    parser.add_argument("member_name")
    parser.add_argument("license", type=Path)
    parser.add_argument("license_sha256")
    parser.add_argument("notice", type=Path)
    parser.add_argument("notice_sha256")
    parser.add_argument("destination", type=Path)
    parser.add_argument("asset_url")
    parser.add_argument("version")
    parser.add_argument("release_tag")
    parser.add_argument("target")
    args = parser.parse_args()
    prepare(
        args.archive, args.archive_sha256, args.sigstore, args.sigstore_sha256, args.member_name,
        args.license, args.license_sha256, args.notice, args.notice_sha256, args.destination,
        {
            "schema_version": 1,
            "version": args.version,
            "release_tag": args.release_tag,
            "target": args.target,
            "architecture": "arm64",
            "upstream_url": args.asset_url,
            "upstream_sha256": args.archive_sha256,
            "sigstore_url": args.asset_url.removesuffix(".tar.gz") + ".sigstore",
            "sigstore_sha256": args.sigstore_sha256,
            "sigstore_verification": "SHA-256 verified; cryptographic signature verification not performed",
            "license_sha256": args.license_sha256,
            "notice_sha256": args.notice_sha256,
        },
    )


if __name__ == "__main__":
    try:
        main()
    except (OSError, tarfile.TarError, ValueError) as error:
        raise SystemExit(f"OSQ_E_CODEX_ARCHIVE: {error}")
