#!/usr/bin/env python3
"""Render a locked, local-image-only Lima signer configuration."""

from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import re
import sys


class RenderError(RuntimeError):
    pass


def digest(path: pathlib.Path, algorithm: str = "sha256") -> str:
    value = hashlib.new(algorithm)
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            value.update(chunk)
    return value.hexdigest()


def load_lock(path: pathlib.Path) -> dict[str, str]:
    values: dict[str, str] = {}
    for raw in path.read_text(encoding="utf-8").splitlines():
        if not raw or raw.startswith("#"):
            continue
        if "=" not in raw:
            raise RenderError("lock grammar")
        key, value = raw.split("=", 1)
        if key in values or not re.fullmatch(r"[A-Z][A-Z0-9_]*", key) or not value:
            raise RenderError("lock grammar")
        values[key] = value
    return values


def render(template: pathlib.Path, receipt_path: pathlib.Path, lock_path: pathlib.Path,
           output: pathlib.Path) -> tuple[str, str, str]:
    lock = load_lock(lock_path)
    receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
    image = pathlib.Path(receipt.get("cache_path", ""))
    if not image.is_file() or image.is_symlink():
        raise RenderError("verified cached image required")
    sha512 = digest(image, "sha512")
    sha256 = digest(image)
    valid = receipt.get("builder_image_ref") == lock.get("BUILDER_IMAGE_REF")
    valid &= receipt.get("source_url") == lock.get("BUILDER_IMAGE_URL")
    valid &= receipt.get("checksum_manifest_url") == lock.get("BUILDER_IMAGE_CHECKSUM_MANIFEST_URL")
    valid &= receipt.get("published_sha512") == lock.get("BUILDER_IMAGE_PUBLISHED_SHA512") == sha512
    valid &= receipt.get("derived_sha256") == sha256
    valid &= receipt.get("sha512_provenance") == "debian_published"
    valid &= receipt.get("derived_sha256_provenance") == "derived_after_published_sha512_verification"
    if not valid:
        raise RenderError("receipt or cached image does not match lock")
    value = template.read_text(encoding="utf-8")
    value = value.replace("@BUILDER_IMAGE_PATH@", str(image)).replace("@BUILDER_IMAGE_SHA256@", sha256)
    if re.search(r"@[A-Z0-9_]+@", value):
        raise RenderError("unresolved signer configuration token")
    output.parent.mkdir(parents=True, exist_ok=True)
    temporary = output.with_name(output.name + ".tmp")
    temporary.write_text(value, encoding="utf-8")
    temporary.chmod(0o600)
    temporary.replace(output)
    return sha256, sha512, digest(output)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--template", type=pathlib.Path, required=True)
    parser.add_argument("--receipt", type=pathlib.Path, required=True)
    parser.add_argument("--lock", type=pathlib.Path, required=True)
    parser.add_argument("--output", type=pathlib.Path, required=True)
    args = parser.parse_args()
    try:
        image_sha256, image_sha512, config_sha256 = render(
            args.template, args.receipt, args.lock, args.output
        )
    except (OSError, ValueError, KeyError, json.JSONDecodeError, RenderError) as error:
        print(f"OSQ_E_SIGNER_CONFIG: {error}", file=sys.stderr)
        return 65
    print(f"{image_sha256}|{image_sha512}|{config_sha256}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
