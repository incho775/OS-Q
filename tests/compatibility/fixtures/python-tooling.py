#!/usr/bin/env python3
"""CP-004 stdlib filesystem/JSON/subprocess/TLS fixture."""

from __future__ import annotations

import json
import pathlib
import ssl
import subprocess
import sys
import tempfile
import urllib.request


if len(sys.argv) != 4:
    raise SystemExit("usage: python-tooling.py CA URL WORKDIR")

ca_path, url, workdir = sys.argv[1:]
with tempfile.TemporaryDirectory(prefix="python-", dir=workdir) as directory:
    root = pathlib.Path(directory)
    payload = {"application": "OS-Q", "values": [1, 2, 3], "enabled": True}
    target = root / "payload.json"
    target.write_text(json.dumps(payload, sort_keys=True) + "\n", encoding="utf-8")
    if json.loads(target.read_text(encoding="utf-8")) != payload:
        raise SystemExit("filesystem/JSON roundtrip mismatch")

    child = subprocess.run(
        [
            sys.executable,
            "-c",
            "import sys; print('child-out'); print('child-err', file=sys.stderr); sys.exit(7)",
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    if (child.returncode, child.stdout, child.stderr) != (7, "child-out\n", "child-err\n"):
        raise SystemExit("subprocess capture/exit mismatch")

    context = ssl.create_default_context(cafile=ca_path)
    with urllib.request.urlopen(url, context=context, timeout=10) as response:
        body = json.loads(response.read().decode("utf-8"))
        if response.status != 200 or body != {"service": "osq-compat", "status": "ok"}:
            raise SystemExit("TLS response mismatch")

print(json.dumps({
    "filesystem": "PASS",
    "json": "PASS",
    "subprocess_exit": child.returncode,
    "tls": "PASS",
}, sort_keys=True, separators=(",", ":")))
