# OS-Q

> **Personal project, not validated for general use.** OS-Q is built for its
> author's own use. It has been run only on the author's Apple Silicon Mac and
> checked only by the gates in this repository. It has not been validated on
> other hardware or macOS versions, for other users' workloads, or for
> production, and it has had no independent security review. The repository
> signing key is a development key. Interfaces, image contents, and locks
> change without notice, and no support is offered. Use it at your own risk.

OS-Q is a compact Debian 13/glibc ARM64 developer system for Apple Silicon
Macs. It favors ordinary Debian packages and ABI compatibility over a custom
userspace, so native ARM64 Linux applications use the normal signed APT,
glibc, compiler, shell, Python, TLS, and shared-library interfaces. DMG and
Windows EXE compatibility are outside the guest contract.

Its purpose is to run AI coding agents behind an OS-level boundary. The image
ships the pinned Codex and Google Antigravity CLIs, each confined by a fixed
policy, with root actions limited to a closed broker. See
[docs/system-design.md](docs/system-design.md) for how the parts fit together.

The development host is an ARM64 Mac running macOS 26 or later; host checks
follow the running version (`OSQ_EXPECTED_MACOS` pins an exact one). OS-Q
boots through Apple Virtualization. QEMU may be used for diagnostics only; it
is not part of the canonical build, boot, or release-evidence path.

## Build and run

All downloaded inputs, Debian snapshots, package closures, schemas, and image
inputs are pinned. Start with the read-only checks, then create only the
project-owned builder:

```sh
make contracts
make diagnose-host
make preflight
make bootstrap
```

Initialize the development signing key once with `make repo-key-init`. Review
the displayed fingerprint before adopting it; the explicit two-step rotation
workflow is documented in [docs/signing.md](docs/signing.md). Then build the
signed repository and image:

```sh
make repo-build
make build
make run
```

The persistent `osq-m1-builder` receives only the public repository key and
builds unsigned repositories. Each key or signing operation gets a new
mount-free `osqs-*` Lima VM; private material is streamed only into that VM's
`/run` tmpfs and the VM must be deleted before outputs are published. Host
Homebrew GnuPG is not a runtime dependency.

`make run` opens the native serial console. Each stateful or SSH-enabled run
uses a disposable full copy; the finalized base image remains mode `0444`.
Headless runs boot `multi-user.target`.

`make desktop` opens the XFCE desktop in a window. The `admin` account logs in
automatically and keeps a locked password. `/home` lives on the named state
disk `out/vm/state/default.raw` (16 GiB sparse, formatted by the guest on first
boot), so it survives runs while the root disk stays a disposable copy. Any run
can opt in with `make run OSQ_RUN_ARGS='--state <name>'`, and
`make desktop OSQ_PROJECT=<path>` also shares a host directory read-only at
`/run/osq/project`.

## Agents

| Agent | Interactive use | Sign-in |
| --- | --- | --- |
| Codex | `codex` in a terminal | `codex login`; credentials go to the user keyring |
| Google Antigravity (Gemini) | `agy`, or the **Antigravity (Gemini)** desktop entry | Google OAuth through `agy-login` |

Both sign-ins are stored under `/home`, so they persist on the state disk.
Each agent also has a socket-activated per-user daemon, a launcher that runs
the CLI with fixed policy arguments and a rebuilt environment, and a root broker that `admin` reaches through one
`sudo` rule. The broker accepts only package install/upgrade from the signed
OS-Q source, start/stop/restart of allowlisted services, and reboot/poweroff.
These runtimes are dependency-free Rust crates under `packages/osq-*/runtime`,
compiled and unit-tested inside the builder. The guest's `sudo` is `sudo-rs`.
See [docs/security.md](docs/security.md).

The signed repository also mirrors an approved Debian subset
(`config/packages/mirror.top-level`; the exact closure is pinned in
`mirror.list` and regenerated with `make mirror-package-lock`), so those
packages resolve from the guest's single signed OS-Q APT source.
`make test-ssh` is the reproducible login/network/cleanup exercise, and
`make test-compat` runs the signed APT and Linux application compatibility
matrix in one disposable VM.

## Verification

`make test` is the final ordered, fail-closed pipeline. It covers static/FSD
and signer lifecycle checks, builder, repository, image, VM, SSH,
compatibility, negative, performance, and isolated clean-clone rehearsal
stages. The canonical result is
`out/reports/test-summary.json`; every referenced regular file is SHA-256
bound, and downstream stages are recorded as `BLOCKED` after the first
failure. Early failures use explicit `NOT_PRODUCED` output bindings instead of
trusting stale image or runner files, and source drift is retained in the
failure ledger. Use `make test-summary` to revalidate an existing summary.

The full pipeline performs real builds and VM boots. Faster independent gates
remain available as `make test-static`, `make ui-test`, `make test-vm`, and the
other `make test-*` targets. See [docs/testing.md](docs/testing.md) for test
layers, prerequisites, evidence, and recovery.

Three gates run outside the ordered pipeline: `make test-basics` (persistent
`/home`, clean boot log, desktop login), `make test-codex` (Codex boundary in a
disposable guest), and `make test-codex-boundary` (Codex sandbox probe in the
builder).

## Optional web desktop and developer console

The web desktop opens the Architecture window set. Use the folder in the top
panel to browse project documents, the layout icon to switch or create
workspaces, and **Developer console** to inspect the VM preview. The terminal
accepts a small set of local preview commands. Desktop state lasts for the
current page session.

The FSD interface is a host-only preview. It is neither copied into
the compact guest nor a dependency of builder, image, package, runner, config,
script, or test code. Its allowed direction is `app -> pages -> widgets ->
features -> entities -> shared`; slice consumers use public APIs.

```sh
make ui-install
make ui-dev
make ui-test
```

`make ui-test` enforces the FSD graph. The final negative gate also scans all
non-UI source roots and requires `non_ui_ui_dependency_count=0`.

## Documentation

| Document | Covers |
| --- | --- |
| [docs/system-design.md](docs/system-design.md) | Whole-system overview: build, guest, runner, agents, gates |
| [docs/architecture.md](docs/architecture.md) | Boundary decisions, gate by gate |
| [docs/security.md](docs/security.md), [docs/signing.md](docs/signing.md) | Trust model, keys, signer lifecycle |
| [docs/testing.md](docs/testing.md), [docs/performance.md](docs/performance.md), [docs/compatibility.md](docs/compatibility.md) | Gates and evidence |
| [docs/troubleshooting.md](docs/troubleshooting.md) | `OSQ_E_*` diagnostics and recovery |
| [DESIGN.md](DESIGN.md), [docs/design-concepts/](docs/design-concepts/README.md) | Desktop and web UI design |
| [packages/README.md](packages/README.md) | OS-Q package contents |

## License

OS-Q's own source code and documentation are licensed under the GNU General
Public License, version 3 or (at your option) any later version
(`GPL-3.0-or-later`); see [LICENSE](LICENSE). A file that states another
license keeps it: the `osq-repo-keyring` packaging metadata is MIT.
Third-party software that the build downloads or bundles keeps its own
license, including the Debian packages, the Codex CLI (Apache-2.0), the Google
Antigravity CLI (Google's terms of service), and the UI's npm dependencies.

## Contributing

OS-Q is not accepting outside contributions at this time. Pull requests,
patches, and feature requests will not be reviewed or merged.
