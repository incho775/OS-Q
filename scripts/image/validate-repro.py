#!/usr/bin/env python3
"""Fail-closed WP3 cross-key normalization validator."""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import lzma
import pathlib
import re
import sys

ROOTFS_ALLOWLIST = {
    "usr/share/keyrings/osq-dev-archive-keyring.gpg",
    "usr/share/doc/osq-repo-keyring/key-fingerprint",
    "var/lib/dpkg/info/osq-repo-keyring.md5sums",
}
REPOSITORY_FIXED_ALLOWLIST = {"dists/osq/InRelease", "dists/osq/Release.gpg"}
PACKAGES_MUTABLE_FIELDS = {"Size", "MD5sum", "SHA1", "SHA256", "SHA512"}
PACKAGES_IDENTITY_FIELDS = {"Package", "Version", "Architecture", "Filename"}
RELEASE_SECTIONS = {"MD5Sum", "SHA1", "SHA256", "SHA512"}
RELEASE_PATHS = {
    "dists/osq/main/binary-arm64/Packages",
    "dists/osq/main/binary-arm64/Packages.gz",
    "dists/osq/main/binary-arm64/Packages.xz",
}
RFC6901_ALLOWLIST = {
    "/inputs/left/signing_key_fingerprint",
    "/inputs/right/signing_key_fingerprint",
    "/inputs/signing_epoch",
    "/normalization/rootfs_paths",
    "/normalization/repository_paths",
    "/normalization/repository_index_fields",
    "/result/normalized_unsigned_payload_match",
}


class ReproError(RuntimeError):
    pass


def file_hash(path: pathlib.Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def tree_hashes(root: pathlib.Path) -> dict[str, str]:
    return {str(path.relative_to(root)): file_hash(path) for path in root.rglob("*") if path.is_file()}


def parse_paragraphs(data: bytes) -> list[dict[str, str]]:
    paragraphs = []
    for paragraph in data.decode("utf-8").split("\n\n"):
        fields = {}
        for line in paragraph.splitlines():
            if line.startswith((" ", "\t")) or ": " not in line:
                raise ReproError("Packages contains continuation or malformed field")
            key, value = line.split(": ", 1)
            if key in fields:
                raise ReproError(f"Packages duplicate field {key}")
            fields[key] = value
        if fields:
            paragraphs.append(fields)
    return paragraphs


def normalized_packages(left: bytes, right: bytes, keyring_path: str) -> bytes:
    left_rows, right_rows = parse_paragraphs(left), parse_paragraphs(right)
    if len(left_rows) != len(right_rows):
        raise ReproError("Packages stanza count changed")
    normalized = []
    matched = 0
    for lrow, rrow in zip(left_rows, right_rows):
        if set(lrow) != set(rrow):
            raise ReproError("extra or missing Packages field")
        is_keyring = lrow.get("Package") == "osq-repo-keyring"
        if not is_keyring:
            if lrow != rrow:
                raise ReproError(f"non-keyring Packages stanza changed: {lrow.get('Package')}")
            normalized.append(lrow); continue
        matched += 1
        if set(PACKAGES_IDENTITY_FIELDS | PACKAGES_MUTABLE_FIELDS) - set(lrow):
            raise ReproError("keyring Packages stanza is missing immutable identity or SHA512")
        for field in PACKAGES_IDENTITY_FIELDS:
            if lrow[field] != rrow[field]:
                raise ReproError(f"immutable Packages field changed: {field}")
        if lrow["Filename"] != keyring_path or rrow["Filename"] != keyring_path:
            raise ReproError("keyring Filename is not the literal materialized path")
        for field in set(lrow) - PACKAGES_MUTABLE_FIELDS:
            if lrow[field] != rrow[field]:
                raise ReproError(f"non-allowlisted Packages field changed: {field}")
        normalized.append({**lrow, **{field: "<normalized>" for field in PACKAGES_MUTABLE_FIELDS}})
    if matched != 1:
        raise ReproError("expected exactly one osq-repo-keyring Packages stanza")
    return json.dumps(normalized, sort_keys=True, separators=(",", ":")).encode()


def parse_release(data: bytes) -> tuple[dict[str, str], dict[str, dict[str, tuple[str, str]]]]:
    fields: dict[str, str] = {}
    sections: dict[str, dict[str, tuple[str, str]]] = {}
    current = None
    for line in data.decode("utf-8").splitlines():
        if line.endswith(":") and not line.startswith(" "):
            current = line[:-1]
            if current in RELEASE_SECTIONS:
                sections[current] = {}
            continue
        if current in RELEASE_SECTIONS and line.startswith(" "):
            digest, size, path = line.split()
            if path in sections[current]:
                raise ReproError(f"duplicate Release row {current}:{path}")
            sections[current][path] = (digest, size)
            continue
        current = None
        if ": " in line:
            key, value = line.split(": ", 1); fields[key] = value
    if set(sections) != RELEASE_SECTIONS:
        raise ReproError("Release must contain exactly MD5Sum, SHA1, SHA256, and SHA512 sections")
    return fields, sections


def validate_release(left: bytes, right: bytes) -> None:
    lf, ls = parse_release(left); rf, rs = parse_release(right)
    if lf != rf:
        raise ReproError("immutable Release header changed")
    for section in RELEASE_SECTIONS:
        if set(ls[section]) != set(rs[section]):
            raise ReproError(f"extra or missing Release row in {section}")
        for path in ls[section]:
            if path not in RELEASE_PATHS and ls[section][path] != rs[section][path]:
                raise ReproError(f"non-allowlisted Release row changed: {section}:{path}")


def validate_pair(left: pathlib.Path, right: pathlib.Path, keyring_path: str) -> None:
    if not keyring_path or re.search(r"[*?\[\]{}]", keyring_path) or keyring_path.startswith("/"):
        raise ReproError("keyring path must be a literal repository-relative path")
    left_root, right_root = left / "rootfs", right / "rootfs"
    lh, rh = tree_hashes(left_root), tree_hashes(right_root)
    if set(lh) != set(rh):
        raise ReproError("rootfs file set changed")
    for path in lh:
        if path not in ROOTFS_ALLOWLIST and lh[path] != rh[path]:
            raise ReproError(f"non-allowlisted rootfs byte changed: {path}")

    lrepo, rrepo = left / "repository", right / "repository"
    lfiles, rfiles = tree_hashes(lrepo), tree_hashes(rrepo)
    if set(lfiles) != set(rfiles):
        raise ReproError("repository file set changed")
    package_path = "dists/osq/main/binary-arm64/Packages"
    normalized = normalized_packages((lrepo / package_path).read_bytes(), (rrepo / package_path).read_bytes(), keyring_path)
    for suffix, decoder in (("Packages.gz", gzip.decompress), ("Packages.xz", lzma.decompress)):
        if normalized_packages(decoder((lrepo / "dists/osq/main/binary-arm64" / suffix).read_bytes()),
                               decoder((rrepo / "dists/osq/main/binary-arm64" / suffix).read_bytes()), keyring_path) != normalized:
            raise ReproError(f"compressed {suffix} does not match Packages normalization")
    validate_release((lrepo / "dists/osq/Release").read_bytes(), (rrepo / "dists/osq/Release").read_bytes())
    allowed = REPOSITORY_FIXED_ALLOWLIST | {keyring_path, package_path,
        "dists/osq/main/binary-arm64/Packages.gz", "dists/osq/main/binary-arm64/Packages.xz", "dists/osq/Release"}
    for path in lfiles:
        if path not in allowed and lfiles[path] != rfiles[path]:
            raise ReproError(f"non-allowlisted repository byte changed: {path}")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("left", type=pathlib.Path)
    parser.add_argument("right", type=pathlib.Path)
    parser.add_argument("--keyring-path-file", type=pathlib.Path, required=True)
    args = parser.parse_args()
    try:
        keyring_path = args.keyring_path_file.read_text(encoding="utf-8").strip()
        validate_pair(args.left, args.right, keyring_path)
    except (OSError, UnicodeError, ValueError, ReproError) as exc:
        print(f"OSQ_E_REPRO_DELTA: {exc}", file=sys.stderr)
        return 65
    print("OSQ: strict cross-key normalization PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
