# Linux application compatibility

Milestone 1 targets Debian 13/glibc ARM64. Native AArch64 Linux applications
use the normal glibc ELF interpreter and the packages frozen in the reviewed
image lock. A missing package never falls back to an upstream mirror: runtime
APT sources contain only the signed, read-only OS-Q repository mounted at
`file:/run/osq/repo`.

Run the compatibility gate after producing the signed repository and release
image:

```sh
make repo-build
make build
make test-compat
```

`make test-compat` starts one disposable OS-Q VM through the native Apple
Virtualization runner, injects an ephemeral SSH public key, waits for the
guest-owned strict readiness records, and runs these checks inside that VM:

| ID | Real guest operation |
| --- | --- |
| CP-001 | Install signed v1, upgrade to signed v2, execute both, purge, and audit dpkg |
| CP-002 | Inspect and execute representative AArch64 glibc ELF programs |
| CP-003 | Run Bash arrays, process substitution, coreutils, and exit propagation |
| CP-004 | Run Python filesystem, JSON, subprocess, and trusted TLS operations |
| CP-005 | Run curl against runtime localhost HTTPS, including bad-CA and hostname negatives |
| CP-006 | Build and run pkg-config/GCC/binutils shared-library and zlib programs |
| CP-007 | Install, inspect, execute, and purge the exact signed ARM64 package |
| CP-008 | Resolve and execute a package with multiple signed-repository dependencies |
| CP-009 | If Rosetta is already installed, execute authenticated static and dynamic x86_64 fixtures |
| NG-008 | Prove native checks finish without silently installing Rosetta |

CP-001 through CP-008 and NG-008 are mandatory. CP-009 is the only optional
check. A host availability skip uses exit 78 with `HOST_NOT_SUPPORTED`,
`HOST_NOT_INSTALLED`, or `HOST_AVAILABILITY_UNKNOWN`; an actual boot whose
guest activation is incomplete uses exit 77 with
`GUEST_ACTIVATION_INCOMPLETE`. Rosetta share-creation errors and fixture
failures are failures, not skips. The runner probes host availability but never
invokes an installation API. If Rosetta is unavailable, the probe exits before
creating a VM and the same test run boots one native VM for all mandatory
checks. NG-008 spans that initial probe through final VM and residue cleanup.

Before boot, the gate recomputes the exact build input set used by
`scripts/image/build.sh` and requires the manifest digest to match. The
manifest base path, byte count, and SHA-256 must also match the current regular
base file. This rejects a stale image after any image input changes.

The base image remains mode `0444` and must have the same SHA-256 before and
after the run. Disposable disks, init shares, guest fixture files, HTTPS
processes, runner processes, and ephemeral SSH/TLS private keys must leave zero
residue. Repository signing happens earlier in an independently deleted
`osqs-*` signer and is not performed in the compatibility VM. The result is
written to
`out/reports/g007-compatibility-evidence.json` and validated against the closed
v1 contract plus semantic checks. Every native, Rosetta, NG-008, build-binding,
installation-API, UI, FSD, secret-scan, and cleanup supporting log is bound into the
evidence with its current SHA-256. Validation re-hashes those files and
re-parses the structured test markers, so changing a result or observation
without rebuilding the evidence fails closed. Raw logs remain under
`out/logs/`.

For interactive progress inspection, `make run` boots the current image and
prints its serial console. Pass additional runner options through
`OSQ_RUN_ARGS`; for example, `make run OSQ_RUN_ARGS=--rosetta` requests the
already-installed host Rosetta share without authorizing installation.

The optional FSD developer console is host-only and is not part of the guest
image. The compatibility gate runs `make ui-test` and rejects dependencies from
backend, image, repository, VM, package, or test code into the UI tree.
