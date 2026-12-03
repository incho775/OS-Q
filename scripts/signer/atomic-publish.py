#!/usr/bin/env python3
"""Publish one filesystem entry with Darwin's atomic no-replace rename."""

from __future__ import annotations

import ctypes
import os
import sys


RENAME_EXCL = 0x00000004


def rename_exclusive(source: str, destination: str) -> None:
    if sys.platform != "darwin":
        raise OSError("renamex_np(RENAME_EXCL) requires Darwin")
    libc = ctypes.CDLL(None, use_errno=True)
    renamex_np = libc.renamex_np
    renamex_np.argtypes = (ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint)
    renamex_np.restype = ctypes.c_int
    result = renamex_np(os.fsencode(source), os.fsencode(destination), RENAME_EXCL)
    if result != 0:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error), destination)


def main() -> int:
    if len(sys.argv) != 3:
        print("OSQ_E_SIGNER_PUBLISH: source and destination required", file=sys.stderr)
        return 64
    try:
        rename_exclusive(sys.argv[1], sys.argv[2])
    except OSError as error:
        print(f"OSQ_E_SIGNER_PUBLISH: {error}", file=sys.stderr)
        return 65
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
