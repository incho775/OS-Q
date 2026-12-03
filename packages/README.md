# Package boundary

Package construction and repository signing belong to G003. G001 freezes only
their names, versions, checksums, paths, and trust/transport contracts.
OS-Q-owned package inputs live here. Controls and payloads are staged with a
fixed `SOURCE_DATE_EPOCH` and built by `dpkg-deb` inside `osq-m1-builder`.

- `osq-repo-keyring` carries only the reviewed development public key.
- `osq-base` configures the read-only `osq-repo` mount and signed local source.
  The image installs `sudo-rs` instead of `sudo`; because that package ships
  only its binaries, `osq-base` supplies `/etc/sudoers`, the `sudo` PAM service,
  and the `/usr/bin/sudo` link.
- `osq-dev-tools` supplies the small `osq-dev-info` diagnostic.
- `osq-compat-fixtures` embeds only authenticated, extracted AMD64 fixture files
  (never an installed foreign-architecture package) plus their exact lock,
  provenance, and Debian copyright records.
- `osq-codex` is the single ARM64 package contract for the pinned Codex CLI,
  GTK assistant, user daemon, managed policy, and typed broker. The daemon,
  launcher, and broker are one dependency-free Rust crate in
  `osq-codex/runtime`, compiled in `osq-m1-builder` with the locked Debian
  `rustc`/`cargo`. Its unit tests run before every package build, and no
  compiled output is committed: `cargo` writes to `out/`, never under
  `packages/`.
- `osq-agy` is the ARM64 package contract for the pinned Google Antigravity
  CLI (`agy`), interactive `agy`/`agy-login` Google OAuth wrappers, desktop
  entry, user daemon (`osq-agyd`), sandbox launcher (`osq-agy-launch`), and
  typed broker (`osq-agy-broker`), compiled as one dependency-free Rust crate in
  `osq-agy/runtime` inside `osq-m1-builder` with the same out-of-tree `out/`
  target directory discipline.
- upgrade and dependency fixtures provide deterministic lifecycle and solver
  evidence; the missing-dependency fixture is intentionally uninstallable.
