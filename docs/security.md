# Security

The base disk is immutable. Repository transport is read-only and signature
verified. Persisted development private keys live only under ignored
`out/secrets/`; an ephemeral signer copy exists only in guest `/run` tmpfs.
Runtime SSH provisioning uses a separate ephemeral read-only `osq-init` share.
That share is mounted only by the one-shot guest initializer and must contain
exactly one public-key record plus a runner nonce, both mode `0400`. The key is
installed only on the writable disposable disk; SSH host keys are generated
there as well. Keyless boots skip SSH cleanly and retain console operation.
The locked `developer` account has no broad sudo-group membership. Its
passwordless root command surface is closed to the exact argv tuples
`/usr/bin/systemd-run --quiet --collect --no-block --unit=osq-poweroff --on-active=1s --timer-property=AccuracySec=100ms /usr/bin/systemctl --no-block poweroff`,
`/usr/lib/osq/osq-compat-root cp-001`,
`/usr/lib/osq/osq-compat-root cp-007`, and
`/usr/lib/osq/osq-compat-root cp-008`. Arbitrary helper arguments, shells, and
`rosetta-activate` are not sudo-authorized; Rosetta activation is callable only
by the root-owned conditional systemd one-shot service.

The guest's `sudo` is `sudo-rs`. `/etc/sudoers` grants nothing beyond `root`
and the fragments in `/etc/sudoers.d`; in those fragments an `=` inside a
command argument is written `\=`, which `sudo-rs` requires.

The Codex (`osq-codexd`, `osq-codex-launch`, `osq-codex-broker`) and
Antigravity (`osq-agyd`, `osq-agy-launch`, `osq-agy-broker`) daemons,
launchers, and privileged brokers are dependency-free Rust binaries. Each
broker is reachable only by `admin` through `sudo -n` with no arguments and no
caller-set environment; it maps one closed JSON request to one fixed absolute
argv and records every decision.

The repository key is explicitly non-production. Its fingerprint and signing
epoch are immutable build inputs. Key initialization refuses unsafe directory
or private-file modes. The private key is a mode-`0600` regular file under the
ignored, mode-`0700` `out/secrets/` directory; it is never copied into a
package, image input, tracked source path, receipt, command argument, or
environment variable.

The persistent `osq-m1-builder` receives only the public key and builds
unsigned current, v1, and v2 repositories. Signing streams the private file on
standard input into a fresh random `osqs-r-*` signer. Key generation and
migration similarly use fresh `osqs-k-*` signers. Their Lima configuration has
no mounts, proxy propagation, loaded SSH keys, or forwarded SSH agent, and it
denies automatic non-SSH TCP and UDP forwarding. `HOME`, `TMPDIR`,
`GNUPGHOME`, imported private material, and signing work all remain under the
guest's `/run` tmpfs; an explicit marker proves tmpfs, zero swap, and disabled
core dumps before a lifecycle can pass. No Homebrew GnuPG installation is
required on the host.

Each signer provisions only the exact authenticated `signer.list` closure,
whose rows must be byte-identical members of `builder.list`. It must be fully
deleted, absent from Lima's list, absent on disk, and free of a live host-agent
PID before key or signed-repository output is promoted. A validated lifecycle
receipt records those checks and a zero private-builder transfer count. On any
cleanup or receipt failure, publication is denied and the mode-`0600` exact
owner record is retained for `scripts/signer/recover.sh`; recovery validates
the instance name, config, image, package subset, directory, VM type,
architecture, and PID binding and never performs wildcard deletion.

Guest trust is scoped to `/usr/share/keyrings/osq-dev-archive-keyring.gpg`.
The only source URI is `file:/run/osq/repo`; the `osq-repo` VirtioFS mount uses
`ro,nosuid,nodev,noexec`. A missing or invalid signature, changed package byte,
wrong architecture, absent dependency, unpinned version, or unexpected key
identity fails closed without enabling another origin.

Builder provisioning verifies the locked `InRelease` digest, authenticates it
with `gpgv` and `/usr/share/keyrings/debian-archive-keyring.gpg`, verifies the
extracted `Release` and the locked ARM64, AMD64, and architecture-independent
`Packages.xz` digests, and permits package downloads only from the locked
snapshot URL. Each package identity and SHA-256 is checked against those
authenticated indexes. AMD64 fixtures are extracted with `dpkg-deb` into an
ARM64 OS-Q package and are never passed to the guest's native dpkg install path.
