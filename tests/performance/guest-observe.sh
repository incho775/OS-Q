#!/bin/sh
set -eu

exec python3 - <<'PY'
import glob
import json
import subprocess
import time


def used_memory_bytes():
    values = {}
    with open("/proc/meminfo", encoding="ascii") as handle:
        for line in handle:
            name, remainder = line.split(":", 1)
            fields = remainder.split()
            if fields:
                values[name] = int(fields[0]) * 1024
    return values["MemTotal"] - values["MemAvailable"]


started = time.monotonic()
time.sleep(60)
failed = subprocess.run(
    ["systemctl", "--failed", "--no-legend", "--plain"],
    check=False,
    stdout=subprocess.PIPE,
    stderr=subprocess.PIPE,
    text=True,
)
if failed.returncode != 0 or failed.stderr:
    raise SystemExit("systemctl --failed observation failed")
samples = []
for index in range(1, 6):
    samples.append({
        "index": index,
        "offset_ms": int((time.monotonic() - started) * 1000),
        "used_memory_bytes": used_memory_bytes(),
    })
    if index != 5:
        time.sleep(5)
balloon_devices = sorted(glob.glob("/sys/bus/virtio/drivers/virtio_balloon/virtio*"))
json.dump({
    "schema_version": 1,
    "wait_seconds": 60,
    "sample_interval_seconds": 5,
    "samples": samples,
    "balloon_device_count": len(balloon_devices),
    "failed_units": [line for line in failed.stdout.splitlines() if line.strip()],
}, __import__("sys").stdout, sort_keys=True, separators=(",", ":"))
print()
PY
