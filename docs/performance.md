# Performance and stability evidence

`scripts/test/performance.sh` is the milestone-1 PF-001 through PF-005 harness. Before any VM starts, it recomputes the complete `config`, `packages`, `scripts/image`, `scripts/repo`, and `scripts/signer` trees plus `builder/lima/osq-signer.yaml`, and requires an exact artifact-manifest match. Thus any repository-signing implementation, signer lifecycle/configuration, or signer package-lock change makes prior image and performance evidence stale. It then performs exactly five sequential SSH-enabled boots. Every boot uses the runner-created unique full raw-disk copy and a separate empty mode-`0600` known-hosts file, so a reused NAT address cannot inherit a prior run's host key. VM resume, disk reuse, and a global host cache purge are forbidden. Runs 1–3 supply the cold-boot median and worst login-prompt timing. `OSQ_READY` remains a separate guest-owned timestamp and is not used for the 15-second threshold.

Run 1 waits 60 seconds after readiness and samples `MemTotal - MemAvailable` five times at five-second intervals. The same observation proves one bound virtio-balloon device and an empty `systemctl --failed --no-legend --plain` result. All five runs must finish as `guestDidStop`, never force-stop, leave no init share, disposable disk, or runner process, and preserve the finalized base at its manifest SHA-256 and mode `0444`. Because disposable copies are deleted at shutdown, PF-005 filesystem integrity is deliberately indirect: five clean guest shutdowns and zero residue are combined with the unchanged finalized base and its existing SHA-bound read-only `fsck.log`, `IM-002.log`, and `SHA256SUMS` evidence. This does not claim a direct post-run fsck of a deleted disposable disk.

The harness records only whitelisted host fields: architecture, model identifier, chip, physical RAM, logical CPU count, macOS version/build, SSD bus/free space, power source, Low Power Mode, thermal warning state, one-minute load, and pre-existing runner count. Threshold evidence is refused unless the host is ARM64 macOS 26 or later (or exactly `OSQ_EXPECTED_MACOS` when set) on AC power with Low Power Mode off, nominal thermal state, no prior `osq-vm`, and one-minute load no greater than logical CPU count. No serial number, UUID, UDID, username, or raw hardware-profiler output is retained.

The fixed aggregate is `out/reports/metrics.json`. It validates against `config/schemas/metrics.v1.schema.json` with `document_kind: "performance"`. Each run binds its unique runner-owned `run_id` to SHA-256 records for serial, run report, atomic runner metrics, stderr, poweroff status, lifecycle, and its isolated known-hosts file. `tests/performance/validate_metrics.py` reparses those files and independently recomputes the current build-input digest, every referenced hash, lifecycle residue state, cleanup aggregate, and derived median/maximum. It rejects duplicate JSON keys, duplicated run IDs, reused known-hosts evidence, timing or resource synthesis, unmeasured idle-memory placeholders, forced shutdown, stale inputs or evidence, and missing runtime resources.

Fast validation does not start a VM:

```sh
swift run --package-path vm-runner osq-vm-tests
python3 tests/performance/test_validate_metrics.py
bash tests/performance/test_wait_for_ready.sh
bash -n scripts/test/performance.sh tests/performance/guest-observe.sh tests/performance/wait-for-ready.sh
```

The full five-VM test is intentionally a separate integration step:

```sh
./scripts/test/performance.sh
```

On success it prints `OSQ: PF-001 PF-002 PF-003 PF-004 PF-005 PASS`. Runtime is normally two to four minutes; the serial readiness and shutdown waits are bounded.
