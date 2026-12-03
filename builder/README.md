# Builder boundary

G002 defines one persistent project-owned builder instance, `osq-m1-builder`,
using the VZ driver and a native ARM64 Debian 13 image. Provisioning is
permitted only after the image URI, media format, digest, Lima asset binding,
and exact builder package lock are complete. Persistent-builder deletion
requires both the exact instance name and `OSQ_CONFIRM_DELETE=1`;
`OSQ_DRY_RUN=1` prints the operation without changing state.

The persistent builder receives only the public repository key. It creates the
packages and unsigned repository metadata, performs public `gpgv` verification
after signing, and owns ext4 loop/mount/fsck operations. Private-key generation,
migration, and signing run in a separate per-operation `osqs-*` signer with no
mounts; private material exists only in that signer's `/run` tmpfs. Neither host
e2fsprogs nor host Homebrew GnuPG is treated as equivalent evidence.
