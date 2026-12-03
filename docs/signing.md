# Development repository signing adoption

OS-Q uses a development-only repository signing key. The private key remains at
the mode-`0600`, ignored path
`out/secrets/osq-repo-signing-private.asc`; adoption reads only the generated
public fingerprint and repository checksum files. Never add the private key or
its contents to the lock, a receipt, source control, or a review. OS-Q does not
require Homebrew GnuPG: GnuPG runs only in locked Debian guests.

`make repo-key-init` creates or migrates the key through a fresh random
`osqs-k-[0-9a-f]{20}` signer. The signer has no mounts and keeps
its `HOME`, `TMPDIR`, `GNUPGHOME`, and key material under `/run` tmpfs with
swap empty and core dumps disabled. A newly generated private key is copied to
`out/secrets/` only after that signer has been deleted and its absence checks
pass.

`make repo-build` separates construction from signing:

1. The persistent `osq-m1-builder` receives the public key only and creates
   unsigned current, v1, and v2 repositories.
2. A distinct fresh `osqs-r-[0-9a-f]{20}` signer receives the
   host private file through standard input, verifies its fingerprint, and
   signs all three repositories at the locked epoch.
3. The signer is deleted and its Lima-list, instance-directory, differencing-
   disk, and host-agent-PID absence checks must pass.
4. The persistent builder verifies both `InRelease` and `Release.gpg` for all
   three repositories using only the packaged public keyring. Repository
   readiness is published last, after all six checks pass.

The signer has its own exact authenticated dependency lock at
`config/packages/signer.list`; every row must also appear byte-for-byte in
`builder.list`. Its Lima configuration denies mounts, proxy and SSH-agent/key
propagation, and automatic non-SSH TCP/UDP forwarding.

For a fresh checkout, use this reviewed two-step sequence:

1. Run `make repo-key-init` once.
2. Review the single public fingerprint in
   `out/secrets/osq-repo-key-fingerprint.txt` through a separate trusted view.
3. Adopt exactly that reviewed fingerprint:

   ```sh
   bash scripts/repo/adopt-lock.sh fingerprint --confirm REVIEWED_40_DIGIT_FINGERPRINT
   ```

4. Build once in explicit refresh mode:

   ```sh
   OSQ_REPO_LOCK_REFRESH=1 make repo-build
   ```

5. Review `out/signing-fingerprint.txt` and confirm it is the adopted
   fingerprint. Separately review `out/keyring-sha256.txt`, then adopt exactly
   that checksum:

   ```sh
   bash scripts/repo/adopt-lock.sh keyring-sha256 --confirm REVIEWED_64_DIGIT_SHA256
   ```

6. Return to the normal fail-closed pipeline:

   ```sh
   make contracts
   make repo-build
   make test-repo
   make build
   ```

Each invocation accepts one fixed action and one explicit `--confirm` value.
It rejects path overrides, unsafe file types or modes, malformed or duplicate
lock records, mismatched review values, and refresh output from another signing
fingerprint. Only the selected lock record is atomically replaced. A public,
value-bearing receipt binds the before and after lock SHA-256 values under
`out/reports/repo-lock-adoption-<action>-<after-lock-sha256>.json`.

## Lifecycle evidence and recovery

Successful signer operations write
`out/reports/signer-<operation>-<nonce>.json`. The receipt contains no private
key bytes; it binds the operation and instance, rendered configuration,
verified base image, signer package subset, tmpfs/swap/core checks, zero
private-builder transfers, and full teardown checks.

A failed teardown or receipt validation blocks output publication and retains
`out/signer/locks/signer.lock/owner.json` plus only that operation's owned
state. Inspect the failure, then run:

```sh
bash scripts/signer/recover.sh
```

Recovery accepts only the exact mode-`0600` owner record, revalidates the
config, cached image, current signer lock, and actual Lima identity, and removes
only that exact signer. Do not delete `osqs-*` by wildcard and do not delete the
persistent `osq-m1-builder` as signer recovery.
