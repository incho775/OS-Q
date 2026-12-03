#!/usr/bin/env python3
"""Verify and safely stage the one-file Antigravity CLI release archive."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import tarfile
from pathlib import Path


def digests(path: Path) -> tuple[str, str]:
    data = path.read_bytes()
    return hashlib.sha256(data).hexdigest(), hashlib.sha512(data).hexdigest()


def prepare(
    archive: Path,
    archive_sha256: str,
    archive_sha512: str,
    member_name: str,
    destination: Path,
    provenance: dict[str, str | int],
) -> None:
    if not archive.is_file() or archive.is_symlink():
        raise ValueError("AGY archive must be a regular non-symlink file")
    actual_sha256, actual_sha512 = digests(archive)
    if actual_sha256 != archive_sha256 or actual_sha512 != archive_sha512:
        raise ValueError("AGY input digest mismatch")
    with tarfile.open(archive, "r:gz") as source:
        members = source.getmembers()
        if len(members) != 1 or members[0].name != member_name or not members[0].isfile():
            raise ValueError("AGY archive must contain only the expected regular executable")
        payload = source.extractfile(members[0])
        if payload is None:
            raise ValueError("AGY archive executable is unreadable")
        binary = destination / "usr/lib/osq/agy/agy"
        binary.parent.mkdir(parents=True, exist_ok=True)
        with binary.open("wb") as output:
            shutil.copyfileobj(payload, output)
        os.chmod(binary, 0o755)
    docs = destination / "usr/share/doc/osq-agy"
    docs.mkdir(parents=True, exist_ok=True)
    provenance_path = docs / "upstream-provenance.json"
    provenance_path.write_text(
        json.dumps(provenance, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    os.chmod(provenance_path, 0o644)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("archive", type=Path)
    parser.add_argument("archive_sha256")
    parser.add_argument("archive_sha512")
    parser.add_argument("member_name")
    parser.add_argument("destination", type=Path)
    parser.add_argument("asset_url")
    parser.add_argument("version")
    parser.add_argument("build_id")
    parser.add_argument("target")
    args = parser.parse_args()
    prepare(
        args.archive,
        args.archive_sha256,
        args.archive_sha512,
        args.member_name,
        args.destination,
        {
            "schema_version": 1,
            "version": args.version,
            "build_id": args.build_id,
            "target": args.target,
            "architecture": "arm64",
            "upstream_url": args.asset_url,
            "upstream_sha256": args.archive_sha256,
            "upstream_sha512": args.archive_sha512,
        },
    )


if __name__ == "__main__":
    try:
        main()
    except (OSError, tarfile.TarError, ValueError) as error:
        raise SystemExit(f"OSQ_E_AGY_ARCHIVE: {error}")
