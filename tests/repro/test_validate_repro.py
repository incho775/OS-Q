#!/usr/bin/env python3
"""Hostile fixture coverage for the literal WP3 normalization allowlist."""

from __future__ import annotations

import argparse
import pathlib
import shutil
import subprocess
import tempfile


def replace_once(path: pathlib.Path, old: str, new: str) -> None:
    value = path.read_text(encoding="utf-8")
    if old not in value:
        raise RuntimeError(f"fixture token not found: {old}")
    path.write_text(value.replace(old, new, 1), encoding="utf-8")


def mutate_keyring(path: pathlib.Path, old: str, new: str) -> None:
    paragraphs = path.read_text(encoding="utf-8").split("\n\n")
    matches = [index for index, paragraph in enumerate(paragraphs)
               if paragraph.startswith("Package: osq-repo-keyring\n")]
    if len(matches) != 1 or old not in paragraphs[matches[0]]:
        raise RuntimeError(f"keyring fixture token not found: {old}")
    paragraphs[matches[0]] = paragraphs[matches[0]].replace(old, new, 1)
    path.write_text("\n\n".join(paragraphs), encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--repo-root", type=pathlib.Path, required=True)
    parser.add_argument("--log-dir", type=pathlib.Path, required=True)
    args = parser.parse_args()
    root = args.repo_root.resolve()
    args.log_dir.mkdir(parents=True, exist_ok=True)
    validator = root / "scripts/image/validate-repro.py"
    keyring_file = root / "out/contracts/osq-repo-keyring-path.txt"
    cases = {
        "placeholder": lambda pair: pair.joinpath("keyring-path.txt").write_text("pool/**/osq-repo-keyring_*.deb\n"),
        "missing-sha512": lambda pair: mutate_keyring(pair / "right/repository/dists/osq/main/binary-arm64/Packages", "SHA512: ", "RemovedSHA512: "),
        "extra-packages-field": lambda pair: mutate_keyring(pair / "right/repository/dists/osq/main/binary-arm64/Packages", "Package: osq-repo-keyring\n", "Package: osq-repo-keyring\nUnexpected: rejected\n"),
        "extra-release-row": lambda pair: replace_once(pair / "right/repository/dists/osq/Release", "SHA256:\n", "SHA256:\n deadbeef 1 dists/osq/extra\n"),
        "changed-identity": lambda pair: replace_once(pair / "right/repository/dists/osq/main/binary-arm64/Packages", "Package: osq-repo-keyring", "Package: osq-repo-keyring-changed"),
        "changed-path-cell": lambda pair: mutate_keyring(pair / "right/repository/dists/osq/main/binary-arm64/Packages", "Filename: pool/main/o/osq-repo-keyring/", "Filename: pool/main/x/osq-repo-keyring/"),
        "non-allowlisted-delta": lambda pair: pair.joinpath("right/rootfs/etc/hostname").write_text("changed\n"),
    }
    with tempfile.TemporaryDirectory(prefix="osq-repro-hostile.") as temporary:
        base = pathlib.Path(temporary)
        for name, mutation in cases.items():
            pair = base / name
            for side in ("left", "right"):
                shutil.copytree(root / "out/repository", pair / side / "repository")
                rootfs = pair / side / "rootfs"
                for path in ("etc/hostname", "usr/share/keyrings/osq-dev-archive-keyring.gpg",
                             "usr/share/doc/osq-repo-keyring/key-fingerprint",
                             "var/lib/dpkg/info/osq-repo-keyring.md5sums"):
                    target = rootfs / path; target.parent.mkdir(parents=True, exist_ok=True); target.write_text("fixture\n")
            shutil.copy2(keyring_file, pair / "keyring-path.txt")
            mutation(pair)
            path_file = pair / "keyring-path.txt" if name == "placeholder" else keyring_file
            result = subprocess.run([str(validator), str(pair / "left"), str(pair / "right"),
                                     "--keyring-path-file", str(path_file)], text=True,
                                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=False)
            (args.log_dir / f"IM-005-hostile-{name}.log").write_text(result.stdout, encoding="utf-8")
            if result.returncode == 0 or "OSQ_E_REPRO_DELTA" not in result.stdout:
                raise SystemExit(f"hostile fixture unexpectedly passed: {name}")
    print("OSQ: IM-005 hostile normalization fixtures PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
