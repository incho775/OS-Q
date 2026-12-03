# Troubleshooting

Run `make diagnose-contracts` for WP0 and `make diagnose-host` for the read-only
G002 capability report. Diagnostics use stable `OSQ_E_*` identifiers.

`OSQ_E_PIN_MISSING` names a missing binding;
`OSQ_E_HOST_ARCH`/`OSQ_E_HOST_VERSION` identify reference-host mismatches;
`OSQ_E_APPLE_TOOLCHAIN` means the selected SDK cannot compile the
Virtualization framework probe; and `OSQ_E_LIMA_*` identifies a missing,
unreceipted, or wrong-version project-local Lima installation.

`OSQ_E_PACKAGE_AUTH` means the snapshot signature/hash chain, regenerated
dependency closure, or a downloaded package does not match the immutable lock.
Regenerate a reviewed lock with `make builder-package-lock`; this command uses
only the project builder and the timestamped snapshot.

Bootstrap changes only `out/tools/lima`, `out/builder`, and the exact Lima
instance `osq-m1-builder`. Remove it explicitly with
`OSQ_CONFIRM_DELETE=1 make builder-delete`. Use `OSQ_DRY_RUN=1` first to inspect
the command. Rosetta is optional in a later story and is never installed here.

`OSQ_E_SIGNER_CLEANUP` means a per-operation `osqs-*` signer did not satisfy
its receipt or complete absence checks, so key or repository output was not
published. Inspect the mode-`0600` owner record under
`out/signer/locks/signer.lock/`, then run
`bash scripts/signer/recover.sh`. Recovery revalidates the exact owner, config,
cached image, signer package subset, Lima directory, VM type, architecture, and
PID before deleting only that signer. Never use a wildcard and never delete
`osq-m1-builder` to recover a signer.
