#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'
export LC_ALL=C

mode=$1
snapshot=$2
suite=$3
expected_inrelease=$4
expected_release=$5
expected_arm64=$6
expected_all=$7
top_level=$8
package_lock=${9:-}
builder_lock=${10:-}
keyring=/usr/share/keyrings/debian-archive-keyring.gpg
work=$(mktemp -d /tmp/osq-builder-packages.XXXXXX)
trap 'rm -rf "$work"' EXIT

fail() { printf 'OSQ_E_PACKAGE_AUTH: %s\n' "$*" >&2; exit 65; }
fetch() {
  curl --fail --silent --show-error --location --retry 4 --retry-all-errors \
    --proto '=https' --tlsv1.2 --ipv4 -o "$1" "$2"
}
digest() { sha256sum "$1" | awk '{print $1}'; }
# An index may list several versions of one package; pass the version to pick the locked one.
package_field() {
  local index=$1 package=$2 field=$3 version=${4:-}
  awk -v want="$package" -v wanted="$field" -v version="$version" '
    BEGIN { RS=""; FS="\n" }
    {
      package=""; found=""
      for (i=1; i<=NF; i++) {
        if ($i ~ /^Package: /) package=substr($i, 10)
        if ($i ~ /^Version: /) found=substr($i, 10)
      }
      if (package == want && (version == "" || found == version)) {
        for (i=1; i<=NF; i++) if (index($i, wanted ": ") == 1) {
          print substr($i, length(wanted) + 3); exit
        }
      }
    }
  ' "$index"
}

[[ "$snapshot" == https://snapshot.debian.org/archive/debian/*/ ]] || fail 'snapshot URL is not immutable'
[[ -r "$keyring" ]] || fail 'Debian archive keyring is missing'
fetch "$work/InRelease" "${snapshot}dists/${suite}/InRelease"
[[ $(digest "$work/InRelease") == "$expected_inrelease" ]] || fail 'InRelease digest mismatch'

# The stock cloud image has the archive keyring and sqv but not gpgv. Bootstrap
# gpgv only from the independently locked Packages.xz, then require gpgv for
# the release authentication boundary before APT or any other index is trusted.
fetch "$work/Packages-arm64.xz" "${snapshot}dists/${suite}/main/binary-arm64/Packages.xz"
[[ $(digest "$work/Packages-arm64.xz") == "$expected_arm64" ]] || fail 'arm64 Packages.xz digest mismatch'
xz -dc "$work/Packages-arm64.xz" > "$work/Packages-arm64"
if ! command -v gpgv >/dev/null; then
  mkdir "$work/gpgv-bootstrap"
  for package in libgpg-error0 libgcrypt20 gpgv; do
    filename=$(package_field "$work/Packages-arm64" "$package" Filename)
    expected=$(package_field "$work/Packages-arm64" "$package" SHA256)
    [[ -n "$filename" && "$expected" =~ ^[0-9a-f]{64}$ ]] || fail "missing signed-index record for $package"
    fetch "$work/gpgv-bootstrap/$package.deb" "$snapshot$filename"
    [[ $(digest "$work/gpgv-bootstrap/$package.deb") == "$expected" ]] || fail "$package bootstrap digest mismatch"
  done
  dpkg --unpack "$work/gpgv-bootstrap/libgpg-error0.deb" \
    "$work/gpgv-bootstrap/libgcrypt20.deb" "$work/gpgv-bootstrap/gpgv.deb"
  dpkg --configure libgpg-error0 libgcrypt20 gpgv
fi

gpgv --keyring "$keyring" --output "$work/Release" "$work/InRelease" >&2
[[ $(digest "$work/Release") == "$expected_release" ]] || fail 'authenticated Release digest mismatch'
python3 - "$work/Release" "$expected_arm64" "$expected_all" <<'PY'
import sys

release, expected_arm64, expected_all = sys.argv[1:]
entries = {}
in_sha256 = False
with open(release, encoding="utf-8") as source:
    for raw in source:
        if raw.rstrip("\n") == "SHA256:":
            in_sha256 = True
            continue
        if in_sha256 and not raw.startswith(" "):
            break
        if in_sha256:
            digest, size, path = raw.split()
            entries[path] = (digest, int(size))
expected = {
    "main/binary-arm64/Packages.xz": expected_arm64,
    "main/binary-all/Packages.xz": expected_all,
}
for path, digest in expected.items():
    if entries.get(path, (None,))[0] != digest:
        raise SystemExit(f"OSQ_E_PACKAGE_AUTH: authenticated Release mismatch for {path}")
PY

fetch "$work/Packages-all.xz" "${snapshot}dists/${suite}/main/binary-all/Packages.xz"
[[ $(digest "$work/Packages-all.xz") == "$expected_all" ]] || fail 'all Packages.xz digest mismatch'
xz -dc "$work/Packages-all.xz" > "$work/Packages-all"

mkdir -p "$work/lists/partial" "$work/cache/archives/partial"
: > "$work/status"
cat > "$work/sources.list" <<EOF
deb [arch=arm64 signed-by=$keyring check-valid-until=no] $snapshot $suite main
EOF
snapshot_id=${snapshot#*/archive/debian/}
snapshot_id=${snapshot_id%/}
[[ "$snapshot_id" =~ ^[0-9]{8}T[0-9]{6}Z$ ]] || fail 'invalid snapshot identifier'
list_prefix="$work/lists/snapshot.debian.org_archive_debian_${snapshot_id}_dists_${suite}"
cp "$work/InRelease" "${list_prefix}_InRelease"
cp "$work/Packages-arm64" "${list_prefix}_main_binary-arm64_Packages"
cp "$work/Packages-all" "${list_prefix}_main_binary-all_Packages"
apt_options=(
  -o "Dir::Etc::sourcelist=$work/sources.list"
  -o 'Dir::Etc::sourceparts=-'
  -o "Dir::State::lists=$work/lists"
  -o "Dir::State::status=$work/status"
  -o "Dir::Cache=$work/cache"
  -o 'APT::Architecture=arm64'
  -o 'APT::Architectures=arm64'
  -o 'Acquire::Check-Valid-Until=false'
  -o 'Acquire::Languages=none'
)
mapfile -t requested < <(sed -e '/^[[:space:]]*#/d' -e '/^[[:space:]]*$/d' "$top_level")
(( ${#requested[@]} > 0 )) || fail 'empty top-level package set'
previous=
for package in "${requested[@]}"; do
  [[ "$package" =~ ^[a-z0-9][a-z0-9+.-]*([=][0-9][A-Za-z0-9.+:~_-]*)?$ ]] || \
    fail "invalid top-level package input: $package"
  [[ ! "$package" =~ (^|[/:_.-])(stable|latest|current)([/:_.-]|$) ]] || \
    fail "floating top-level package input: $package"
  [[ -z "$previous" || "$previous" < "$package" ]] || \
    fail 'top-level package inputs must be unique and sorted'
  previous=$package
done
apt-get "${apt_options[@]}" --no-install-recommends -s install "${requested[@]}" > "$work/solver.out"
python3 - "$work/Packages-arm64" "$work/Packages-all" "$work/solver.out" > "$work/generated.lock" <<'PY'
import re
import sys

indexes = {}
for path in sys.argv[1:3]:
    for paragraph in open(path, encoding="utf-8").read().split("\n\n"):
        fields = {}
        for line in paragraph.splitlines():
            if ": " in line and not line.startswith((" ", "\t")):
                key, value = line.split(": ", 1)
                fields[key] = value
        required = ("Package", "Version", "Architecture", "SHA256", "Filename")
        if all(key in fields for key in required):
            indexes[(fields["Package"], fields["Version"])] = fields

selected = {}
pattern = re.compile(r"^Inst (\S+) \((\S+) ")
for line in open(sys.argv[3], encoding="utf-8"):
    match = pattern.match(line)
    if match:
        selected[match.group(1)] = match.group(2)
if not selected:
    raise SystemExit("OSQ_E_PACKAGE_AUTH: solver produced an empty closure")
for name in sorted(selected):
    version = selected[name]
    fields = indexes.get((name, version))
    if fields is None:
        raise SystemExit(f"OSQ_E_PACKAGE_AUTH: no signed-index record for {name}={version}")
    print("|".join((name, version, fields["Architecture"], fields["SHA256"])))
PY

if [[ "$mode" == generate ]]; then
  cat "$work/generated.lock"
  exit 0
fi
[[ ( "$mode" == provision || "$mode" == provision-subset ) && -n "$package_lock" ]] || \
  fail 'invalid package-lock operation'
cmp -s "$work/generated.lock" "$package_lock" || {
  diff -u "$work/generated.lock" "$package_lock" >&2 || true
  fail 'package lock is not the complete signed-index solver closure'
}
if [[ "$mode" == provision-subset ]]; then
  [[ -n "$builder_lock" && -f "$builder_lock" ]] || fail 'builder.list is required for subset provisioning'
  [[ $(LC_ALL=C sort -u "$package_lock" | wc -l) -eq $(wc -l < "$package_lock") ]] || \
    fail 'signer.list contains duplicate rows'
  while IFS= read -r row; do
    grep -Fxq "$row" "$builder_lock" || fail 'signer.list row is not byte-identical in builder.list'
  done < "$package_lock"
fi

already=true
while IFS='|' read -r name version architecture sha256; do
  [[ $(dpkg-query -W -f='${db:Status-Status}' "$name" 2>/dev/null || true) == installed ]] || already=false
  [[ $(dpkg-query -W -f='${Version}' "$name" 2>/dev/null || true) == "$version" ]] || already=false
  installed_arch=$(dpkg-query -W -f='${Architecture}' "$name" 2>/dev/null || true)
  [[ "$installed_arch" == "$architecture" ]] || already=false
done < "$package_lock"
if [[ "$already" == true ]]; then
  dpkg --audit
  printf 'OSQ: authenticated package closure already provisioned; no package changes\n' >&2
  exit 0
fi

mkdir "$work/debs"
while IFS='|' read -r name version architecture expected; do
  filename=$(package_field "$work/Packages-arm64" "$name" Filename "$version")
  [[ -n "$filename" ]] || filename=$(package_field "$work/Packages-all" "$name" Filename "$version")
  [[ -n "$filename" ]] || fail "missing Filename for $name"
  fetch "$work/debs/$name.deb" "$snapshot$filename"
  [[ $(digest "$work/debs/$name.deb") == "$expected" ]] || fail "$name .deb digest mismatch"
  [[ $(dpkg-deb -f "$work/debs/$name.deb" Package) == "$name" ]] || fail "$name .deb identity mismatch"
  [[ $(dpkg-deb -f "$work/debs/$name.deb" Version) == "$version" ]] || fail "$name .deb version mismatch"
  [[ $(dpkg-deb -f "$work/debs/$name.deb" Architecture) == "$architecture" ]] || fail "$name .deb architecture mismatch"
done < "$package_lock"
export DEBIAN_FRONTEND=noninteractive
dpkg --unpack "$work"/debs/*.deb
dpkg --configure -a
dpkg --audit
printf 'OSQ: authenticated package closure provisioned from verified .debs\n' >&2
