# Testing and release evidence

OS-Q uses one canonical ordered pipeline and keeps each stage independently
runnable. The final stop condition is a semantically valid
`out/reports/test-summary.json` whose mandatory tests, AC1-AC21, and all stages
are `PASS`.

## Prerequisites

- ARM64 Mac running macOS 26 or later (`OSQ_EXPECTED_MACOS` pins an exact version).
- Pinned host inputs accepted by `make preflight`.
- Project builder provisioned by `make bootstrap`.
- Pinned console dependencies installed by `make ui-install` before the full
  pipeline (the console remains host-only).
- Reviewed development repository fingerprint and keyring SHA-256 adopted by
  the workflow in [signing.md](signing.md).
- Current signed repository and finalized image from `make repo-build` and
  `make build`.

QEMU is diagnostic only and is not used by the canonical Apple Virtualization
gate or accepted as release evidence. Rosetta fixtures are optional and run
only when Rosetta is already available; OS-Q has no Rosetta installation code
path. Host Homebrew GnuPG is not required.

## Ordered pipeline

| Layer | Target | Claim |
| --- | --- | --- |
| L0 | `make test-static`, `make ui-test` | contracts, signer lifecycle hostile checks, unit checks, and FSD boundaries |
| L1 | `make test-builder` | pinned, isolated builder behavior |
| L2 | `make test-repo`, `make test-image` | signed APT lifecycle and reproducible finalized image |
| L3 | `make test-vm`, `make test-ssh` | runner contracts, real login/network, immutable-base cleanup |
| L4 | `make test-compat` | ARM64 Linux application and optional x86_64 compatibility |
| L5 | `make test-negative` | NG-001..NG-012 actual faults plus explicitly labeled policy-static evidence |
| L6 | `make test-performance` | five sequential boots, size, memory, services, and filesystem integrity |
| L7 | `make test-rehearsal` | allowlisted clean-clone bootstrap/build/login/APT/shutdown rehearsal |

Run everything with:

```sh
make test
```

The runner snapshots the allowlisted source tree before L0 and verifies the
same path/mode/size/content digest after every stage. The first nonzero stage
is `FAIL`; all later stages and their tests are `BLOCKED` by that stage. The
original snapshot remains bound in a failure summary while its current
verification is recorded as `MATCHED` or `DRIFTED`. Image and runner bindings
are `NOT_PRODUCED` until their owning stage passes, so old build products
cannot be mistaken for outputs of the current pipeline. The
negative stage reuses fresh integrated logs only when invoked by this ordered
pipeline; `make test-negative` by itself reruns its prerequisite gates.

## Evidence contract

The canonical summary contains exactly one record for every test ID, the exact
AC1-AC21 mapping, an ordered eleven-stage ledger, the source manifest, and
bindings for the artifact manifest, immutable base disk, and release runner.
Evidence paths must be repository-local regular non-symlink files with matching
byte counts and SHA-256 values.

Passing summaries additionally bind these independent records:

- Ephemeral signer lifecycle receipts proving explicit tmpfs/swap/core policy,
  zero private-builder transfers, and complete VM/disk/PID teardown before
  output promotion.
- G007 serial log, run report, and Rosetta no-install policy scan.
- `out/reports/metrics.json` and all raw per-run performance evidence.
- `out/reports/g008-rehearsal-evidence.json`, its clone transcript, signing
  adoption receipts, lifecycle reports, serial log, and copied public
  InRelease, adopted keyring package, and executable release runner.

Revalidate without rerunning VMs:

```sh
make test-summary
```

This validation is intentionally current-state-sensitive. A PASS summary
requires the source to remain `MATCHED`; a failure summary may preserve an
actual current `DRIFTED` state, but a restored or forged drift claim is
rejected. Artifact, runner, host identity, or supporting-file drift also
invalidates the corresponding evidence.

## Clean-clone rehearsal

The current workspace may have a HEAD that does not track the project source.
The rehearsal therefore creates an explicit allowlisted source manifest,
copies only those files into a temporary seed repository, makes a deterministic
commit, and uses `git clone --no-local`. It never copies the current private
signing key. The clone generates a fresh key, records explicit fingerprint and
keyring adoption receipts, permits exactly the reviewed two-line lock update,
then builds and exercises login, APT v1-to-v2, and clean guest shutdown.
Before the clone is removed, the rehearsal copies its public InRelease,
keyring package, and signed release runner into the evidence set. Validation
extracts that public keyring and verifies the InRelease with `gpgv` inside the
project builder; no private key is transferred. It also stages only the
manifest-bound runner source at `/tmp/osq-g008-runner-source`, then rebuilds and
ad-hoc signs it with the evidence-recorded deterministic recipe. That recipe
fixes the source epoch, disables Swift debug data and Mach-O `LC_UUID`, and uses
timestamp-free signing. Fixing the source path matters because Swift otherwise
embeds path-dependent data, while omitting `LC_UUID` prevents a fresh linker UUID
from changing the signature. The copied Mach-O ARM64 runner must match this
current-source rebuild byte-for-byte.

The fixed source is protected by the atomic, mode-`0700` lock directory
`/tmp/osq-g008-runner-source.lock`. Its private owner receipt is acquired before
staging and remains held through the deterministic build, prebuilt-runner guest
lifecycle, and evidence copy. Validation holds the same exclusive ownership
across stage, rebuild, comparison, and cleanup. A busy, stale, symlinked, or
malformed lock fails closed before the source root is touched; one process never
removes another process's source or lock.

## Recovery

- `OSQ_E_PERFORMANCE_BUILD_INPUT` means the artifact manifest is stale for the
  current source. Run `make build`, then rerun the affected gate.
- Repository fingerprint or keyring lock failures require the explicit review
  and adoption steps in [signing.md](signing.md); do not edit the lock by hand.
- `OSQ_E_SIGNER_CLEANUP` retains the exact owner record and blocks publication.
  Inspect it and use `bash scripts/signer/recover.sh`; recovery validates and
  removes only that owned `osqs-*` instance. Never recover it by deleting the
  persistent builder or by using a wildcard.
- `fixed runner lock is busy, stale, or unsafe` is not auto-recovered. First
  verify that no rehearsal, validator, or Swift build process owns the fixed
  path. If the creating rehearsal preserved its private receipt, release only
  that exact ownership with
  `python3 tests/g008/validate_rehearsal.py --release-runner-lock --lock-receipt RECEIPT`.
  If the receipt is missing or rejected, inspect the two exact paths and run
  `python3 tests/g008/validate_rehearsal.py --recover-runner-lock --confirm REMOVE-STALE-OSQ-G008-RUNNER`.
  Recovery rejects a live recorded owner. It removes a stale source only when
  its exact owner marker matches the dead lock owner; malformed or symlinked
  lock entries are removable only while the source is absent, and unlinking a
  lock symlink never follows or removes its target. Never use a broad `/tmp`
  cleanup.
- A summary hash/source/host mismatch requires a fresh `make test`; do not
  rewrite evidence to match.
- A VM residue failure should be investigated before retrying. The gates name
  the leaked init share, disposable disk, or runner process category.
- `make clean` removes all generated `out/` data, including development
  signing material. Use it only when regenerating those outputs is intended.

Generated runner build products live under `vm-runner/.build/` and are ignored.
The FSD console stays under its own host-only tree; non-UI sources are scanned
with the hostile self-test and the exact zero-finding gate.
