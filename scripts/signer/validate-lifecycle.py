#!/usr/bin/env python3
"""Validate the public signer teardown receipt."""

from __future__ import annotations

import json
import pathlib
import re
import sys


REQUIRED = {
    "schema_version", "operation", "nonce", "instance_name", "config_sha256",
    "image_sha256", "image_sha512", "subset_sha256", "tmpfs_check", "swap_check", "core_check",
    "private_builder_transfer_count", "delete_check", "list_absence_check",
    "instance_dir_absence_check", "diffdisk_absence_check",
    "hostagent_pid_absence_check", "primary_status", "cleanup_status", "status",
}


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: validate-lifecycle.py RECEIPT", file=sys.stderr)
        return 64
    try:
        value = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
        if set(value) != REQUIRED or value["schema_version"] != 1:
            raise ValueError("receipt field contract")
        if value["operation"] not in {"keygen", "migrate", "sign"}:
            raise ValueError("operation")
        prefix = "r" if value["operation"] == "sign" else "k"
        if not re.fullmatch(r"[0-9a-f]{20}", value["nonce"]):
            raise ValueError("nonce")
        if value["instance_name"] != f"osqs-{prefix}-{value['nonce']}":
            raise ValueError("instance identity")
        for key in ("config_sha256", "image_sha256", "subset_sha256"):
            if not re.fullmatch(r"[0-9a-f]{64}", value[key]):
                raise ValueError(key)
        if not re.fullmatch(r"[0-9a-f]{128}", value["image_sha512"]):
            raise ValueError("image_sha512")
        for key in ("tmpfs_check", "swap_check", "core_check", "delete_check",
                    "list_absence_check", "instance_dir_absence_check",
                    "diffdisk_absence_check", "hostagent_pid_absence_check"):
            if value[key] != "PASS":
                raise ValueError(key)
        if value["private_builder_transfer_count"] != 0:
            raise ValueError("private builder transfer count")
        if value["primary_status"] != 0 or value["cleanup_status"] != 0 or value["status"] != "PASS":
            raise ValueError("terminal status")
    except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError) as error:
        print(f"OSQ_E_SIGNER_RECEIPT: {error}", file=sys.stderr)
        return 65
    print("OSQ: signer lifecycle receipt valid")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
