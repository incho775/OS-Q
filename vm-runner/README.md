# Native macOS VM runner

`make run` builds, ad-hoc signs with the virtualization entitlement, validates
the frozen artifact-manifest v1 and every artifact digest, then boots its ARM64
kernel and initramfs through Apple's Virtualization framework. Defaults are two
vCPUs, 768 MiB, an immutable base disk, NAT, entropy, ballooning, the read-only
`osq-repo` VirtioFS share, and an interactive `hvc0` serial console.
The runner supplies Debian's canonical `/usr/lib/systemd/systemd` direct-boot
init path when the frozen manifest does not already specify an `init=` token.

For bounded automation:

```sh
make run OSQ_RUN_ARGS='--noninteractive --stop-after-login --timeout-seconds 90 --serial-log out/logs/g005-boot.log --run-report out/reports/g005-run.json'
```

Stateful boots require both `--disk-mode disposable-full-copy` and a safe,
unique `--disk-name`; the full copy is removed on every normal/error exit.
`--project-share PATH` adds the read-only `osq-project` VirtioFS tag.

`--ssh-public-key PATH` validates one options-free OpenSSH public-key record,
automatically selects a uniquely named disposable full copy, and attaches an
ephemeral read-only `osq-init` share. The runner observes the nonce/fingerprint
acknowledgement without delaying console use. Adding `--require-ssh` requires
both that matching acknowledgement and the guest-owned readiness record within
30 seconds of VM start. The init share and disposable copy are removed on every
normal, validation, VM-error, timeout, and handled-signal path. A bare
`--require-ssh` fails during CLI preflight with `OSQ_E_SSH_KEY_REQUIRED`, before
manifest or VM resources are opened.

`--rosetta` is an explicit request to expose the host's already-installed Linux
Rosetta runtime. The runner checks host availability before creating its
automatic disposable full-copy disk; it never downloads, installs, or prompts
for Rosetta. Unsupported, not-installed, and unknown availability states fail
preflight with `OSQ_E_ROSETTA_NOT_SUPPORTED`, `OSQ_E_ROSETTA_NOT_INSTALLED`, or
`OSQ_E_ROSETTA_AVAILABILITY_UNKNOWN` and exit 78. An installed runtime is
attached as the dedicated `osq-rosetta` VirtioFS share and adds exactly
`osq.rosetta=1` to the kernel command line so the guest can activate the
separate mount/binfmt integration. Rosetta alone or combined with SSH uses one
unique disposable disk; an explicit read-only disk mode or caller-provided disk
name is rejected. Native ARM64 operation remains the default.
