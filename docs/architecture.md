# Architecture

The frozen G001 boundary defines versioned artifact/report schemas, immutable
lock inputs, read-only base-disk semantics, and dedicated `osq-repo` and
`osq-init` VirtioFS contracts.

G006 provisions SSH only on an automatically disposable guest copy. A one-shot
service mounts the ephemeral `osq-init` share directly, validates and installs
the developer public key, generates per-copy host keys, disables itself, and
emits a nonce/fingerprint acknowledgement. A separate readiness service emits
the guest-owned IPv4 and readiness records only after sshd is listening. The
base image contains neither authorized keys nor SSH host private keys.

G002 keeps macOS deliberately small: Apple SDK/Swift capability plus a
digest-verified project-local Lima binary. The native ARM64 Debian 13 builder
owns mmdebstrap, APT/dpkg, public-key inspection and verification, and
privileged ext4 operations. Host Homebrew GnuPG is not a runtime dependency.
A report can be generated on an incapable host, but bootstrap is fail-closed
until every artifact and package input is immutable. QEMU is diagnostic only;
the canonical runtime is Apple Virtualization.

The builder package boundary is an empty-status, no-recommends APT solve over
only the authenticated timestamped snapshot indexes. Provisioning recomputes
the closure and requires it to match `builder.list` exactly before downloading
and independently verifying every `.deb`.

G003 gives the persistent `osq-m1-builder` only the public repository key. It
uses Debian-native `dpkg-deb`, `dpkg-scanpackages`, and `apt-ftparchive` to
produce OS-Q-owned `osq-repo-keyring`, `osq-base`, and `osq-dev-tools` packages,
upgrade and multi-dependency fixtures, deterministic indexes, and an unsigned
`Release`. The builder never receives or imports the repository private key.

Key generation, legacy-key migration, and repository signing each use a new
random `osqs-k-*` or `osqs-r-*` Lima VM. The signer is rendered from the
verified cached Debian image with no mounts, no proxy propagation, no SSH
agent/key loading, and an ignore rule that denies automatic non-SSH TCP and UDP
forwarding. Its authenticated, exact `signer.list` closure is a byte-identical
subset of `builder.list`. Private material enters only through standard input
and exists only below `/run/osq-signer-<nonce>` on tmpfs, with swap empty and
core dumps disabled. The signer creates deterministic `InRelease` and
`Release.gpg` files for current, v1, and v2 repositories and is deleted before
the host promotes any output. The persistent builder then verifies all six
signatures with public keyring material.

Every signer operation emits a secret-free lifecycle receipt binding its
operation, random instance identity, rendered config, verified image, package
subset, explicit tmpfs/swap/core checks, zero private-builder transfers, and
instance/disk/PID absence. Failed cleanup retains an exact owner record for
bounded, ownership-checked recovery instead of deleting by pattern. Repository
metadata covers each index with MD5, SHA-1, SHA-256, and SHA-512, while
machine-readable provenance records the identity, digest, local source URI,
source package, license reference, and verification result for every published
package.

The runner boots the Debian kernel directly with `VZLinuxBootLoader`. The
manifest command line is `root=/dev/vda console=hvc0 fsck.mode=skip` (the root
is an immutable base or a fresh copy, so there is nothing to repair). The
runner appends `systemd.unit=multi-user.target` unless `--gui` attaches the
virtio GPU, USB keyboard, and pointer, and a `systemd.mount-extra=` entry for
`/home` when `--state` attaches a second disk. No static `home.mount` exists:
logind adds `RequiresMountsFor=` the home directory to every login session, so
a static unit would stall all logins on a missing `/dev/vdb`. The guest's `osq-state.service` formats that blank disk once,
seeds it from the image's `/home`, and the generated mount requires that
service; a sidecar lock
prevents two runners from attaching the same state disk.

The optional developer console lives under `ui/` and is intentionally outside
the Milestone 1 root filesystem. Its frontend follows a strict one-way
Feature-Sliced Design dependency graph:

```text
app -> pages -> widgets -> features -> entities -> shared
```

Cross-layer imports use each slice's `index.ts` public API. Same-layer
cross-slice imports and upward imports are rejected by `ui/scripts/check-fsd.mjs`.
This preserves the compact headless image while allowing the UI and VM runner
to converge later through a versioned status/control adapter. `DESIGN.md` is
the source of truth for that surface and explicitly marks current telemetry and
controls as preview-only.
