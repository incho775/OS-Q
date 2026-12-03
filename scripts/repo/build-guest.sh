#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

workspace=$1
refresh=${2:-0}
lock=$workspace/config/versions.lock
source_date_epoch=
value() { awk -F= -v key="$1" '$1==key {print substr($0, index($0, "=") + 1)}' "$lock"; }
digest() { sha256sum "$1" | awk '{print $1}'; }
source_date_epoch=$(value OSQ_REPO_SIGNING_EPOCH)
expected_fingerprint=$(value OSQ_REPO_KEY_FINGERPRINT)
[[ "$source_date_epoch" =~ ^[0-9]+$ && "$expected_fingerprint" =~ ^[0-9A-F]{40}$ ]] || {
  printf 'OSQ_E_PIN_INPUT: signing identity and epoch must be explicit\n' >&2; exit 65;
}
for version_key in OSQ_REPO_KEYRING_VERSION OSQ_BASE_VERSION OSQ_DEV_TOOLS_VERSION OSQ_COMPAT_FIXTURES_VERSION OSQ_CODEX_VERSION OSQ_AGY_VERSION OSQ_FIXTURE_V1_VERSION OSQ_FIXTURE_V2_VERSION CODEX_VERSION AGY_VERSION AMD64_BUSYBOX_STATIC_VERSION AMD64_HELLO_VERSION AMD64_LIBC6_VERSION; do
  pinned=$(value "$version_key")
  [[ "$pinned" =~ ^[0-9][A-Za-z0-9.+:~_-]*$ && ! "$pinned" =~ (latest|stable|current) ]] || {
    printf 'OSQ_E_PIN_INPUT: %s must be an exact non-floating version, got %s\n' "$version_key" "$pinned" >&2; exit 65;
  }
done
export SOURCE_DATE_EPOCH=$source_date_epoch
export TZ=UTC LC_ALL=C
public_key=$workspace/public/osq-repo-signing-public.gpg
[[ -f "$public_key" && ! -L "$public_key" ]] || {
  printf 'OSQ_E_KEY_IDENTITY: public signing key is missing\n' >&2; exit 65;
}
fingerprint=$(gpg --batch --with-colons --show-keys "$public_key" |
  awk -F: '$1=="fpr" {print $10; exit}')
[[ "$fingerprint" == "$expected_fingerprint" ]] || {
  printf 'OSQ_E_KEY_IDENTITY: public key %s does not match lock %s\n' "$fingerprint" "$expected_fingerprint" >&2; exit 65;
}
mkdir -p "$workspace/generated" "$workspace/out/packages"

normalize_tree() {
  find "$1" -print0 | xargs -0 touch -h -d "@$source_date_epoch"
}

prepare_codex() {
  local tag target asset_url sigstore_url license_url notice_url downloads destination
  tag=$(value CODEX_RELEASE_TAG)
  target=$(value CODEX_TARGET)
  asset_url=$(value CODEX_ASSET_URL)
  sigstore_url=$(value CODEX_SIGSTORE_URL)
  license_url=$(value CODEX_LICENSE_URL)
  notice_url=$(value CODEX_NOTICE_URL)
  downloads=$workspace/generated/codex-downloads
  destination=$workspace/generated/codex-root
  [[ "$tag" == "rust-v$(value CODEX_VERSION)" && "$target" == aarch64-unknown-linux-musl && \
      "$asset_url" == "https://github.com/openai/codex/releases/download/$tag/codex-$target.tar.gz" && \
      "$sigstore_url" == "https://github.com/openai/codex/releases/download/$tag/codex-$target.sigstore" && \
      "$license_url" == "https://raw.githubusercontent.com/openai/codex/$tag/LICENSE" && \
      "$notice_url" == "https://raw.githubusercontent.com/openai/codex/$tag/NOTICE" ]] || {
    printf 'OSQ_E_CODEX_ARCHIVE: upstream URLs or target mismatch\n' >&2; exit 65;
  }
  rm -rf "$downloads" "$destination"
  mkdir -p "$downloads" "$destination"
  curl --fail --silent --show-error --location --retry 4 --retry-all-errors \
    --proto '=https' --tlsv1.2 --ipv4 -o "$downloads/codex.tar.gz" "$asset_url"
  curl --fail --silent --show-error --location --retry 4 --retry-all-errors \
    --proto '=https' --tlsv1.2 --ipv4 -o "$downloads/codex.sigstore" "$sigstore_url"
  curl --fail --silent --show-error --location --retry 4 --retry-all-errors \
    --proto '=https' --tlsv1.2 --ipv4 -o "$downloads/LICENSE" "$license_url"
  curl --fail --silent --show-error --location --retry 4 --retry-all-errors \
    --proto '=https' --tlsv1.2 --ipv4 -o "$downloads/NOTICE" "$notice_url"
  python3 "$workspace/scripts/repo/prepare-codex.py" \
    "$downloads/codex.tar.gz" "$(value CODEX_ASSET_SHA256)" \
    "$downloads/codex.sigstore" "$(value CODEX_SIGSTORE_SHA256)" "codex-$target" \
    "$downloads/LICENSE" "$(value CODEX_LICENSE_SHA256)" \
    "$downloads/NOTICE" "$(value CODEX_NOTICE_SHA256)" "$destination" \
    "$asset_url" "$(value CODEX_VERSION)" "$tag" "$target"
}

prepare_agy() {
  local version build_id target asset_url downloads destination
  version=$(value AGY_VERSION)
  build_id=$(value AGY_BUILD_ID)
  target=$(value AGY_TARGET)
  asset_url=$(value AGY_ASSET_URL)
  downloads=$workspace/generated/agy-downloads
  destination=$workspace/generated/agy-root
  [[ "$build_id" == "$version-"* && "$target" == linux_arm64_musl && \
      "$asset_url" == "https://storage.googleapis.com/antigravity-public/antigravity-cli/$build_id/linux-arm-musl/cli_linux_arm64_musl.tar.gz" ]] || {
    printf 'OSQ_E_AGY_ARCHIVE: upstream URLs or target mismatch\n' >&2; exit 65;
  }
  rm -rf "$downloads" "$destination"
  mkdir -p "$downloads" "$destination"
  curl --fail --silent --show-error --location --retry 4 --retry-all-errors \
    --proto '=https' --tlsv1.2 --ipv4 -o "$downloads/agy.tar.gz" "$asset_url"
  python3 "$workspace/scripts/repo/prepare-agy.py" \
    "$downloads/agy.tar.gz" "$(value AGY_ASSET_SHA256)" "$(value AGY_ASSET_SHA512)" \
    "antigravity" "$destination" "$asset_url" "$version" "$build_id" "$target"
}

prepare_amd64_fixtures() {
  local snapshot suite fixture_root work
  snapshot=$(value DEBIAN_SNAPSHOT_URI)
  suite=$(value DEBIAN_SUITE)
  fixture_root=$workspace/generated/amd64-fixtures
  work=$workspace/amd64-auth
  rm -rf "$fixture_root" "$work"
  mkdir -p "$fixture_root" "$work/extracted"
  curl --fail --silent --show-error --location --retry 4 --retry-all-errors \
    --proto '=https' --tlsv1.2 --ipv4 -o "$work/InRelease" "${snapshot}dists/${suite}/InRelease"
  [[ $(digest "$work/InRelease") == "$(value DEBIAN_INRELEASE_SHA256)" ]] || {
    printf 'OSQ_E_AMD64_FIXTURE: InRelease digest mismatch\n' >&2; exit 65;
  }
  gpgv --keyring /usr/share/keyrings/debian-archive-keyring.gpg \
    --output "$work/Release" "$work/InRelease" >/dev/null 2>&1 || {
    printf 'OSQ_E_AMD64_FIXTURE: Debian InRelease signature invalid\n' >&2; exit 65;
  }
  [[ $(digest "$work/Release") == "$(value DEBIAN_RELEASE_SHA256)" ]] || {
    printf 'OSQ_E_AMD64_FIXTURE: authenticated Release digest mismatch\n' >&2; exit 65;
  }
  curl --fail --silent --show-error --location --retry 4 --retry-all-errors \
    --proto '=https' --tlsv1.2 --ipv4 -o "$work/Packages-amd64.xz" \
    "${snapshot}dists/${suite}/main/binary-amd64/Packages.xz"
  [[ $(digest "$work/Packages-amd64.xz") == "$(value DEBIAN_PACKAGES_AMD64_SHA256)" ]] || {
    printf 'OSQ_E_AMD64_FIXTURE: amd64 Packages digest mismatch\n' >&2; exit 65;
  }
  python3 - "$work/Release" "$(value DEBIAN_PACKAGES_AMD64_SHA256)" <<'PY'
import sys
release, expected = sys.argv[1:]
rows, active = {}, False
for raw in open(release, encoding="utf-8"):
    if raw.rstrip("\n") == "SHA256:":
        active = True
        continue
    if active and not raw.startswith(" "):
        break
    if active:
        digest, size, path = raw.split()
        rows[path] = digest
if rows.get("main/binary-amd64/Packages.xz") != expected:
    raise SystemExit("OSQ_E_AMD64_FIXTURE: Release does not bind amd64 Packages.xz")
PY
  xz -dc "$work/Packages-amd64.xz" > "$work/Packages-amd64"
  : > "$work/fixture-inputs.tsv"

  fetch_fixture() {
    local package=$1 version=$2 expected_deb=$3 extract_name=$4 record filename indexed_sha source_package deb
    record=$(python3 - "$work/Packages-amd64" "$package" "$version" <<'PY'
import sys
index, package, version = sys.argv[1:]
matches = []
for paragraph in open(index, encoding="utf-8").read().split("\n\n"):
    fields = {}
    for line in paragraph.splitlines():
        if ": " in line and not line.startswith((" ", "\t")):
            key, value = line.split(": ", 1)
            fields[key] = value
    if fields.get("Package") == package and fields.get("Version") == version and fields.get("Architecture") == "amd64":
        matches.append(fields)
if len(matches) != 1:
    raise SystemExit(f"OSQ_E_AMD64_FIXTURE: expected one authenticated row for {package}={version}, got {len(matches)}")
fields = matches[0]
print("|".join((fields["Filename"], fields["SHA256"], fields.get("Source", package).split(" ", 1)[0])))
PY
)
    IFS='|' read -r filename indexed_sha source_package <<EOF
$record
EOF
    [[ "$indexed_sha" == "$expected_deb" ]] || {
      printf 'OSQ_E_AMD64_FIXTURE: lock/index digest mismatch for %s\n' "$package" >&2; exit 65;
    }
    deb=$work/${package}_${version//:/%3a}_amd64.deb
    curl --fail --silent --show-error --location --retry 4 --retry-all-errors \
      --proto '=https' --tlsv1.2 --ipv4 -o "$deb" "$snapshot$filename"
    [[ $(digest "$deb") == "$expected_deb" ]] || {
      printf 'OSQ_E_AMD64_FIXTURE: downloaded digest mismatch for %s\n' "$package" >&2; exit 65;
    }
    [[ $(dpkg-deb -f "$deb" Package) == "$package" && \
        $(dpkg-deb -f "$deb" Version) == "$version" && \
        $(dpkg-deb -f "$deb" Architecture) == amd64 ]] || {
      printf 'OSQ_E_AMD64_FIXTURE: downloaded identity mismatch for %s\n' "$package" >&2; exit 65;
    }
    mkdir "$work/extracted/$extract_name"
    dpkg-deb --extract "$deb" "$work/extracted/$extract_name"
    printf '%s\t%s\tamd64\t%s\t%s\t%s\n' \
      "$package" "$version" "$expected_deb" "$filename" "$source_package" >> "$work/fixture-inputs.tsv"
  }

  fetch_fixture busybox-static "$(value AMD64_BUSYBOX_STATIC_VERSION)" \
    "$(value AMD64_BUSYBOX_STATIC_DEB_SHA256)" busybox
  fetch_fixture hello "$(value AMD64_HELLO_VERSION)" \
    "$(value AMD64_HELLO_DEB_SHA256)" hello
  fetch_fixture libc6 "$(value AMD64_LIBC6_VERSION)" \
    "$(value AMD64_LIBC6_DEB_SHA256)" libc6

  [[ $(digest "$work/extracted/busybox/usr/bin/busybox") == "$(value AMD64_BUSYBOX_STATIC_PAYLOAD_SHA256)" ]] || {
    printf 'OSQ_E_AMD64_FIXTURE: BusyBox payload mismatch\n' >&2; exit 65;
  }
  [[ $(digest "$work/extracted/hello/usr/bin/hello") == "$(value AMD64_HELLO_PAYLOAD_SHA256)" ]] || {
    printf 'OSQ_E_AMD64_FIXTURE: hello payload mismatch\n' >&2; exit 65;
  }
  [[ $(digest "$work/extracted/libc6/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2") == "$(value AMD64_LIBC6_LOADER_SHA256)" ]] || {
    printf 'OSQ_E_AMD64_FIXTURE: loader payload mismatch\n' >&2; exit 65;
  }
  [[ $(digest "$work/extracted/libc6/usr/lib/x86_64-linux-gnu/libc.so.6") == "$(value AMD64_LIBC6_PAYLOAD_SHA256)" ]] || {
    printf 'OSQ_E_AMD64_FIXTURE: libc payload mismatch\n' >&2; exit 65;
  }

  install -D -m 0755 "$work/extracted/busybox/usr/bin/busybox" "$fixture_root/static/busybox"
  install -D -m 0755 "$work/extracted/hello/usr/bin/hello" "$fixture_root/dynamic/bin/hello"
  install -D -m 0755 "$work/extracted/libc6/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2" \
    "$fixture_root/dynamic/lib/ld-linux-x86-64.so.2"
  install -D -m 0755 "$work/extracted/libc6/usr/lib/x86_64-linux-gnu/libc.so.6" \
    "$fixture_root/dynamic/lib/libc.so.6"
  for package in busybox hello libc6; do
    install -D -m 0644 "$work/extracted/$package/usr/share/doc/${package/busybox/busybox-static}/copyright" \
      "$fixture_root/upstream-copyright/$package.copyright"
  done
  python3 - "$lock" "$work/fixture-inputs.tsv" "$fixture_root" <<'PY'
import hashlib, json, pathlib, sys
lock_path, records_path, root = map(pathlib.Path, sys.argv[1:])
values = {}
for line in lock_path.read_text(encoding="utf-8").splitlines():
    if line and not line.startswith("#"):
        key, value = line.split("=", 1)
        values[key] = value
payloads = {
    "static/busybox": values["AMD64_BUSYBOX_STATIC_PAYLOAD_SHA256"],
    "dynamic/bin/hello": values["AMD64_HELLO_PAYLOAD_SHA256"],
    "dynamic/lib/ld-linux-x86-64.so.2": values["AMD64_LIBC6_LOADER_SHA256"],
    "dynamic/lib/libc.so.6": values["AMD64_LIBC6_PAYLOAD_SHA256"],
}
for relative, expected in payloads.items():
    actual = hashlib.sha256((root / relative).read_bytes()).hexdigest()
    if actual != expected:
        raise SystemExit(f"OSQ_E_AMD64_FIXTURE: payload lock mismatch for {relative}")
rows = []
for line in records_path.read_text(encoding="utf-8").splitlines():
    name, version, architecture, digest, filename, source = line.split("\t")
    rows.append({
        "name": name, "version": version, "architecture": architecture,
        "deb_sha256": digest,
        "upstream_uri": values["DEBIAN_SNAPSHOT_URI"] + filename,
        "source_package": source,
        "verification_result": "Debian InRelease signature, Release row, Packages identity/SHA-256, deb identity/SHA-256, and selected payload SHA-256 verified",
    })
(root / "fixture-lock.txt").write_text(
    "\n".join(f"{row['name']}|{row['version']}|{row['architecture']}|{row['deb_sha256']}" for row in rows) +
    "\n" + "\n".join(f"{path}|{digest}" for path, digest in sorted(payloads.items())) + "\n",
    encoding="utf-8",
)
(root / "provenance.json").write_text(json.dumps({
    "snapshot": values["DEBIAN_SNAPSHOT_URI"],
    "inrelease_sha256": values["DEBIAN_INRELEASE_SHA256"],
    "release_sha256": values["DEBIAN_RELEASE_SHA256"],
    "packages_amd64_sha256": values["DEBIAN_PACKAGES_AMD64_SHA256"],
    "packages": rows, "payloads": payloads,
}, indent=2, sort_keys=True) + "\n", encoding="utf-8")
PY
  normalize_tree "$fixture_root"
}

# The Codex daemon, launcher, broker, and evidence fixture are one dependency-free
# Rust crate. Its unit tests gate the package: no .deb is built from code that
# fails them. Nothing is fetched; the only toolchain is the builder's locked rustc.
build_codex_runtime() {
  local source=$workspace/packages/osq-codex/runtime output cargo_home=$workspace/generated/cargo-home
  local target=$workspace/generated/codex-runtime-target parent
  # Nothing from the builder user's environment or stray cargo configuration may steer the build.
  local -a cargo=(env -i PATH=/usr/bin:/bin HOME="$cargo_home" CARGO_HOME="$cargo_home" CARGO_TARGET_DIR="$target"
    RUSTFLAGS="--remap-path-prefix=$workspace=/osq" TZ=UTC LC_ALL=C /usr/bin/cargo)
  for parent in / /tmp /var /var/tmp "$workspace" "$workspace/packages" "$workspace/packages/osq-codex"; do
    [[ ! -e "$parent/.cargo" ]] || { printf 'OSQ_E_CODEX_RUNTIME: stray cargo configuration in %s\n' "$parent" >&2; exit 65; }
  done
  rm -rf "$cargo_home" "$target"
  mkdir -p "$cargo_home"
  [[ $(grep -c '^\[\[package\]\]$' "$source/Cargo.lock") == 1 ]] || {
    printf 'OSQ_E_CODEX_RUNTIME: the runtime crate must have no dependencies\n' >&2; exit 65;
  }
  if ! output=$(cd "$source" && "${cargo[@]}" test --release --offline --locked 2>&1); then
    printf '%s\n' "$output" | tail -n 60 >&2
    printf 'OSQ_E_CODEX_RUNTIME: runtime unit tests failed\n' >&2; exit 65
  fi
  if ! output=$(cd "$source" && "${cargo[@]}" build --release --offline --locked --bins 2>&1); then
    printf '%s\n' "$output" | tail -n 60 >&2
    printf 'OSQ_E_CODEX_RUNTIME: runtime build failed\n' >&2; exit 65
  fi
  # Recorded in the package so evidence can tie the installed binaries to this source tree.
  (cd "$source" && find Cargo.toml Cargo.lock .cargo src -type f | LC_ALL=C sort | xargs sha256sum | sha256sum |
    awk '{print $1}') > "$workspace/generated/codex-runtime-source.sha256"
}

# The AGY daemon, launcher, and broker are one dependency-free Rust crate.
build_agy_runtime() {
  local source=$workspace/packages/osq-agy/runtime output cargo_home=$workspace/generated/cargo-home
  local target=$workspace/generated/agy-runtime-target parent
  local -a cargo=(env -i PATH=/usr/bin:/bin HOME="$cargo_home" CARGO_HOME="$cargo_home" CARGO_TARGET_DIR="$target"
    RUSTFLAGS="--remap-path-prefix=$workspace=/osq" TZ=UTC LC_ALL=C /usr/bin/cargo)
  for parent in / /tmp /var /var/tmp "$workspace" "$workspace/packages" "$workspace/packages/osq-agy"; do
    [[ ! -e "$parent/.cargo" ]] || { printf 'OSQ_E_AGY_RUNTIME: stray cargo configuration in %s\n' "$parent" >&2; exit 65; }
  done
  rm -rf "$cargo_home" "$target"
  mkdir -p "$cargo_home"
  [[ $(grep -c '^\[\[package\]\]$' "$source/Cargo.lock") == 1 ]] || {
    printf 'OSQ_E_AGY_RUNTIME: the runtime crate must have no dependencies\n' >&2; exit 65;
  }
  if ! output=$(cd "$source" && "${cargo[@]}" test --release --offline --locked 2>&1); then
    printf '%s\n' "$output" | tail -n 60 >&2
    printf 'OSQ_E_AGY_RUNTIME: runtime unit tests failed\n' >&2; exit 65
  fi
  if ! output=$(cd "$source" && "${cargo[@]}" build --release --offline --locked --bins 2>&1); then
    printf '%s\n' "$output" | tail -n 60 >&2
    printf 'OSQ_E_AGY_RUNTIME: runtime build failed\n' >&2; exit 65
  fi
  (cd "$source" && find Cargo.toml Cargo.lock .cargo src -type f | LC_ALL=C sort | xargs sha256sum | sha256sum |
    awk '{print $1}') > "$workspace/generated/agy-runtime-source.sha256"
}

build_package() {
  local name=$1 version=$2 architecture=$3 variant=${4:-}
  local source=$workspace/packages/$name stage=$workspace/stage/${name}-${version}-${architecture}
  rm -rf "$stage"
  mkdir -p "$stage/DEBIAN"
  if [[ -d "$source/root" ]]; then cp -a "$source/root/." "$stage/"; fi
  sed -e "s/@VERSION@/$version/g" -e "s/@BASE_VERSION@/$(value OSQ_BASE_VERSION)/g" \
    "$source/control" > "$stage/DEBIAN/control"
  for script in preinst postinst prerm postrm; do
    if [[ -f "$source/$script" ]]; then install -m 0755 "$source/$script" "$stage/DEBIAN/$script"; fi
  done
  case "$name" in
    osq-base)
      install -d -m 0755 "$stage/var/lib/systemd/linger"
      # Mask systemd's AF_VSOCK/AF_UNIX sshd listeners; they are not part of the OS-Q SSH contract.
      install -d -m 0755 "$stage/etc/systemd/system-generators"
      ln -s /dev/null "$stage/etc/systemd/system-generators/systemd-ssh-generator"
      # sudo-rs installs only sudo-rs; give it the conventional name the guest calls.
      install -d -m 0755 "$stage/usr/bin"
      ln -s ../lib/cargo/bin/sudo "$stage/usr/bin/sudo"
      sed -e "s/@FIXTURE_V1_VERSION@/$(value OSQ_FIXTURE_V1_VERSION)/g" \
        -e "s/@FIXTURE_V2_VERSION@/$(value OSQ_FIXTURE_V2_VERSION)/g" \
        "$stage/usr/lib/osq/osq-compat-root" > "$stage/usr/lib/osq/osq-compat-root.locked"
      mv "$stage/usr/lib/osq/osq-compat-root.locked" "$stage/usr/lib/osq/osq-compat-root"
      ;;
    osq-compat-fixtures)
      install -D -m 0755 "$workspace/generated/amd64-fixtures/static/busybox" \
        "$stage/usr/lib/osq/compat/x86_64/static/busybox"
      install -D -m 0755 "$workspace/generated/amd64-fixtures/dynamic/bin/hello" \
        "$stage/usr/lib/osq/compat/x86_64/dynamic/bin/hello"
      install -D -m 0755 "$workspace/generated/amd64-fixtures/dynamic/lib/ld-linux-x86-64.so.2" \
        "$stage/usr/lib/osq/compat/x86_64/dynamic/lib/ld-linux-x86-64.so.2"
      install -D -m 0755 "$workspace/generated/amd64-fixtures/dynamic/lib/libc.so.6" \
        "$stage/usr/lib/osq/compat/x86_64/dynamic/lib/libc.so.6"
      install -D -m 0644 "$workspace/generated/amd64-fixtures/fixture-lock.txt" \
        "$stage/usr/share/doc/osq-compat-fixtures/fixture-lock.txt"
      install -D -m 0644 "$workspace/generated/amd64-fixtures/provenance.json" \
        "$stage/usr/share/doc/osq-compat-fixtures/provenance.json"
      for copyright in "$workspace/generated/amd64-fixtures/upstream-copyright/"*.copyright; do
        install -D -m 0644 "$copyright" \
          "$stage/usr/share/doc/osq-compat-fixtures/upstream/$(basename "$copyright")"
      done
      ;;
    osq-codex)
      cp -a "$workspace/generated/codex-root/." "$stage/"
      install -D -m 0644 "$workspace/generated/codex-runtime-source.sha256" \
        "$stage/usr/share/doc/osq-codex/runtime-source.sha256"
      for binary in osq-codexd osq-codex-launch osq-codex-broker osq-codex-approval-fixture; do
        install -D -m 0755 "$workspace/generated/codex-runtime-target/release/$binary" "$stage/usr/lib/osq/$binary"
      done
      ;;
    osq-agy)
      cp -a "$workspace/generated/agy-root/." "$stage/"
      install -D -m 0644 "$workspace/generated/agy-runtime-source.sha256" \
        "$stage/usr/share/doc/osq-agy/runtime-source.sha256"
      for binary in osq-agyd osq-agy-launch osq-agy-broker; do
        install -D -m 0755 "$workspace/generated/agy-runtime-target/release/$binary" "$stage/usr/lib/osq/$binary"
      done
      ;;
    osq-repo-keyring)
      install -D -m 0644 "$public_key" "$stage/usr/share/keyrings/osq-dev-archive-keyring.gpg"
      install -d -m 0755 "$stage/usr/share/doc/osq-repo-keyring"
      printf '%s\n' "$fingerprint" > "$stage/usr/share/doc/osq-repo-keyring/key-fingerprint"
      ;;
    osq-upgrade-fixture)
      install -d -m 0755 "$stage/usr/bin"
      printf '#!/bin/sh\nprintf "%%s\\n" "%s"\n' "$variant" > "$stage/usr/bin/osq-upgrade-fixture"
      chmod 0755 "$stage/usr/bin/osq-upgrade-fixture"
      ;;
    osq-dependency-a|osq-dependency-b|osq-multi-dep)
      install -d -m 0755 "$stage/usr/bin" "$stage/usr/share/doc/$name"
      printf '#!/bin/sh\nprintf "%%s\\n" "%s 1.0.0-1"\n' "$name" > "$stage/usr/bin/$name"
      chmod 0755 "$stage/usr/bin/$name"
      printf 'OS-Q local deterministic fixture; GPL-3.0-or-later.\n' > "$stage/usr/share/doc/$name/copyright"
      ;;
    osq-missing-dep-fixture)
      install -d -m 0755 "$stage/usr/share/doc/$name"
      printf 'OS-Q local deterministic negative fixture; GPL-3.0-or-later.\n' > "$stage/usr/share/doc/$name/copyright"
      ;;
  esac
  if [[ -d "$stage/usr/bin" ]]; then find "$stage/usr/bin" -type f -exec chmod 0755 {} +; fi
  if [[ -d "$stage/usr/lib/osq" ]]; then find "$stage/usr/lib/osq" -type f -exec chmod 0755 {} +; fi
  if [[ -d "$stage/etc/sudoers.d" ]]; then find "$stage/etc/sudoers.d" -type f -exec chmod 0440 {} +; fi
  if [[ -f "$stage/etc/sudoers" ]]; then chmod 0440 "$stage/etc/sudoers"; fi
  find "$stage" -type d -exec chmod 0755 {} +
  normalize_tree "$stage"
  local first=${name:0:1}
  local pool=$workspace/out/packages/pool/main/$first/$name
  mkdir -p "$pool"
  dpkg-deb --root-owner-group --build --uniform-compression --compression=xz --compression-level=9 \
    "$stage" "$pool/${name}_${version}_${architecture}.deb" >/dev/null
}

# Approved Debian packages: every mirror.list row is fetched from the locked
# snapshot, located through the digest-locked Packages indexes, and admitted
# only if the .deb SHA-256 and identity match the committed closure.
prepare_mirror() {
  local snapshot suite work arch name version architecture expected filename deb
  snapshot=$(value DEBIAN_SNAPSHOT_URI)
  suite=$(value DEBIAN_SUITE)
  work=$workspace/mirror-auth
  rm -rf "$work"
  mkdir -p "$work"
  for arch in arm64 all; do
    curl --fail --silent --show-error --location --retry 4 --retry-all-errors \
      --proto '=https' --tlsv1.2 --ipv4 -o "$work/Packages-$arch.xz" \
      "${snapshot}dists/${suite}/main/binary-${arch}/Packages.xz"
    [[ $(digest "$work/Packages-$arch.xz") == "$(value "DEBIAN_PACKAGES_${arch^^}_SHA256")" ]] || {
      printf 'OSQ_E_MIRROR: %s Packages digest mismatch\n' "$arch" >&2; exit 65;
    }
    xz -dc "$work/Packages-$arch.xz" > "$work/Packages-$arch"
  done
  : > "$workspace/generated/mirror-uris.tsv"
  while IFS='|' read -r name version architecture expected; do
    [[ -n "$name" && ${name:0:1} != '#' ]] || continue
    filename=$(awk -v want="$name" -v version="$version" 'BEGIN { RS=""; FS="\n" }
      { p=""; v=""; f=""
        for (i=1; i<=NF; i++) {
          if ($i ~ /^Package: /) p=substr($i, 10)
          if ($i ~ /^Version: /) v=substr($i, 10)
          if ($i ~ /^Filename: /) f=substr($i, 11)
        }
        if (p == want && v == version) { print f; exit } }' "$work/Packages-$architecture")
    [[ -n "$filename" ]] || { printf 'OSQ_E_MIRROR: no index row for %s=%s\n' "$name" "$version" >&2; exit 65; }
    deb=$workspace/out/mirror/pool/main/${name:0:1}/$name/$(basename "$filename")
    mkdir -p "$(dirname "$deb")"
    curl --fail --silent --show-error --location --retry 4 --retry-all-errors \
      --proto '=https' --tlsv1.2 --ipv4 -o "$deb" "$snapshot$filename"
    [[ $(digest "$deb") == "$expected" && $(dpkg-deb -f "$deb" Package) == "$name" && \
        $(dpkg-deb -f "$deb" Version) == "$version" && $(dpkg-deb -f "$deb" Architecture) == "$architecture" ]] || {
      printf 'OSQ_E_MIRROR: digest or identity mismatch for %s\n' "$name" >&2; exit 65;
    }
    printf '%s\t%s\t%s\n' "$name" "$version" "$snapshot$filename" >> "$workspace/generated/mirror-uris.tsv"
  done < "$workspace/config/packages/mirror.list"
}

keyring_version=$(value OSQ_REPO_KEYRING_VERSION)
base_version=$(value OSQ_BASE_VERSION)
dev_version=$(value OSQ_DEV_TOOLS_VERSION)
compat_version=$(value OSQ_COMPAT_FIXTURES_VERSION)
codex_version=$(value OSQ_CODEX_VERSION)
agy_version=$(value OSQ_AGY_VERSION)
v1=$(value OSQ_FIXTURE_V1_VERSION)
v2=$(value OSQ_FIXTURE_V2_VERSION)
prepare_codex
build_codex_runtime
prepare_agy
build_agy_runtime
prepare_amd64_fixtures
prepare_mirror
build_package osq-repo-keyring "$keyring_version" all
build_package osq-base "$base_version" all
build_package osq-dev-tools "$dev_version" all
build_package osq-compat-fixtures "$compat_version" arm64
build_package osq-codex "$codex_version" arm64
build_package osq-agy "$agy_version" arm64
build_package osq-dependency-a 1.0.0-1 all
build_package osq-dependency-b 1.0.0-1 all
build_package osq-multi-dep 1.0.0-1 arm64
build_package osq-missing-dep-fixture 1.0.0-1 arm64
build_package osq-upgrade-fixture "$v1" arm64 v1
mv "$workspace/out/packages/pool/main/o/osq-upgrade-fixture/osq-upgrade-fixture_${v1}_arm64.deb" \
  "$workspace/generated/osq-upgrade-fixture_${v1}_arm64.deb"
build_package osq-upgrade-fixture "$v2" arm64 v2
mv "$workspace/out/packages/pool/main/o/osq-upgrade-fixture/osq-upgrade-fixture_${v2}_arm64.deb" \
  "$workspace/generated/osq-upgrade-fixture_${v2}_arm64.deb"
rmdir "$workspace/out/packages/pool/main/o/osq-upgrade-fixture"

write_provenance() {
  local repo=$1 destination=$2
  python3 - "$repo" "$destination" "$lock" "$workspace/generated/mirror-uris.tsv" <<'PY'
import hashlib, json, pathlib, subprocess, sys
repo, destination, lock, mirror_uris = map(pathlib.Path, sys.argv[1:])
values = dict(line.split("=", 1) for line in lock.read_text().splitlines() if line and not line.startswith("#"))
mirrored = {}
for line in mirror_uris.read_text().splitlines():
    name, version, uri = line.split("\t")
    mirrored[(name, version)] = uri
records = []
for deb in sorted(repo.glob("pool/**/*.deb")):
    def field(name):
        return subprocess.check_output(["dpkg-deb", "-f", str(deb), name], text=True).strip()
    name, version, arch = field("Package"), field("Version"), field("Architecture")
    record = {
        "name": name, "version": version, "architecture": arch,
        "sha256": hashlib.sha256(deb.read_bytes()).hexdigest(),
        "upstream_uri": f"local://packages/{name}", "source_package": name,
        "license_reference": f"/usr/share/doc/{name}/copyright",
        "verification_result": "OS-Q local source built deterministically",
    }
    if (name, version) in mirrored:
        record.update({
            "upstream_uri": mirrored[(name, version)],
            "source_package": field("Source").split(" ", 1)[0] or name,
            "verification_result": "Locked Debian snapshot Packages index row; .deb SHA-256 and identity match mirror.list",
        })
    elif name == "osq-codex":
        record.update({
            "upstream_uri": values["CODEX_ASSET_URL"],
            "upstream_sha256": values["CODEX_ASSET_SHA256"],
            "source_package": f"openai/codex@{values['CODEX_RELEASE_TAG']}",
            "verification_result": "Pinned upstream SHA-256 verified before safe single-file extraction",
        })
    elif name == "osq-agy":
        record.update({
            "upstream_uri": values["AGY_ASSET_URL"],
            "upstream_sha256": values["AGY_ASSET_SHA256"],
            "source_package": f"google/antigravity-cli@{values['AGY_BUILD_ID']}",
            "verification_result": "Pinned upstream SHA-256 and SHA-512 verified before safe single-file extraction",
        })
    records.append(record)
destination.write_text(json.dumps(records, indent=2, sort_keys=True) + "\n", encoding="utf-8")
PY
}

make_repository() {
  local destination=$1
  shift
  rm -rf "$destination"
  mkdir -p "$destination/dists/osq/main/binary-arm64"
  cp -a "$workspace/out/packages/pool" "$destination/"
  # Only the live repository carries the Debian mirror; v1/v2 are upgrade fixtures.
  if [[ "$destination" == "$workspace/out/repository" ]]; then cp -a "$workspace/out/mirror/pool/." "$destination/pool/"; fi
  for fixture in "$@"; do
    install -D -m 0644 "$fixture" "$destination/pool/main/o/osq-upgrade-fixture/$(basename "$fixture")"
  done
  (cd "$destination" && dpkg-scanpackages --arch arm64 --multiversion pool /dev/null) \
    > "$destination/dists/osq/main/binary-arm64/Packages"
  python3 - "$destination" "$destination/dists/osq/main/binary-arm64/Packages" <<'PY'
import hashlib, pathlib, sys
repository, packages = map(pathlib.Path, sys.argv[1:])
paragraphs = []
for paragraph in packages.read_text(encoding="utf-8").strip().split("\n\n"):
    lines = paragraph.splitlines()
    filenames = [line.split(": ", 1)[1] for line in lines if line.startswith("Filename: ")]
    if len(filenames) != 1 or any(line.startswith("SHA512: ") for line in lines):
        raise SystemExit("OSQ_E_REPOSITORY_INDEX: expected one Filename and no pre-existing SHA512")
    digest = hashlib.sha512((repository / filenames[0]).read_bytes()).hexdigest()
    index = next(i for i, line in enumerate(lines) if line.startswith("SHA256: "))
    lines.insert(index + 1, "SHA512: " + digest)
    paragraphs.append("\n".join(lines))
packages.write_text("\n\n".join(paragraphs) + "\n", encoding="utf-8")
PY
  gzip -n -9 -c "$destination/dists/osq/main/binary-arm64/Packages" \
    > "$destination/dists/osq/main/binary-arm64/Packages.gz"
  xz --threads=1 --check=crc32 -9e -c "$destination/dists/osq/main/binary-arm64/Packages" \
    > "$destination/dists/osq/main/binary-arm64/Packages.xz"
  normalize_tree "$destination"
  apt-ftparchive \
    -o APT::FTPArchive::Release::Origin=OS-Q \
    -o APT::FTPArchive::Release::Label='OS-Q Development' \
    -o APT::FTPArchive::Release::Suite=osq \
    -o APT::FTPArchive::Release::Codename=osq \
    -o APT::FTPArchive::Release::Architectures=arm64 \
    -o APT::FTPArchive::Release::Components=main \
    -o APT::FTPArchive::Release::Date='Fri, 17 Jul 2026 00:00:00 UTC' \
    release "$destination/dists/osq" > "$destination/dists/osq/Release"
  normalize_tree "$destination"
  write_provenance "$destination" "$destination/provenance.json"
}

make_repository "$workspace/out/repository-v1" "$workspace/generated/osq-upgrade-fixture_${v1}_arm64.deb"
make_repository "$workspace/out/repository-v2" "$workspace/generated/osq-upgrade-fixture_${v2}_arm64.deb"
make_repository "$workspace/out/repository" \
  "$workspace/generated/osq-upgrade-fixture_${v1}_arm64.deb" \
  "$workspace/generated/osq-upgrade-fixture_${v2}_arm64.deb"
keyring_path="pool/main/o/osq-repo-keyring/osq-repo-keyring_${keyring_version}_all.deb"
actual_keyring=$workspace/out/repository/$keyring_path
actual_sha=$(sha256sum "$actual_keyring" | awk '{print $1}')
if [[ "$refresh" != 1 && "$actual_sha" != "$(value OSQ_REPO_KEYRING_SHA256)" ]]; then
  printf 'OSQ_E_KEYRING_LOCK: built SHA-256 %s does not match immutable lock\n' "$actual_sha" >&2; exit 65
fi
printf '%s\n' "$keyring_path" > "$workspace/out/osq-repo-keyring-path.txt"
printf '%s\n' "$fingerprint" > "$workspace/out/signing-fingerprint.txt"
printf '%s\n' "$actual_sha" > "$workspace/out/keyring-sha256.txt"
printf '%s\n' "$source_date_epoch" > "$workspace/out/signing-epoch.txt"
