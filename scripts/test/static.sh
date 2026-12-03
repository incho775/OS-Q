#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)
cd "$repo_root"
fail() { printf 'OSQ_E_STATIC_ASSERT: %s\n' "$*" >&2; exit 1; }

temporary_output=$(mktemp -d "${TMPDIR:-/tmp}/osq-clean-test.XXXXXX")
trap 'rm -rf "$temporary_output"' EXIT
touch "$temporary_output/probe"
OSQ_OUTPUT_DIR="$temporary_output" ./scripts/contracts/clean-output.sh
[[ -z $(find "$temporary_output" -mindepth 1 -print -quit) ]] || fail 'clean output residue'
rm -f out/contracts/osq-repo-keyring-path.txt
./scripts/contracts/validate.py --diagnose >/dev/null
[[ ! -e out/contracts/osq-repo-keyring-path.txt ]] || fail 'diagnose mutated derived contract'
./scripts/contracts/materialize-keyring-path.sh >/dev/null
./scripts/contracts/validate.py >/dev/null

while IFS= read -r script; do
  bash -n "$script"
done < <(find scripts -type f -name '*.sh' -print | LC_ALL=C sort)

[[ $(grep -Fc 'bash "$verify" --repository "$work/signed/$name"' scripts/repo/build.sh) -eq 1 ]] || \
  fail 'repository public-signing verifier must use one explicit Bash invocation'
if grep -F '  "$verify" --repository ' scripts/repo/build.sh >/dev/null; then
  fail 'repository public-signing verifier regressed to execute-bit-dependent invocation'
fi

for host_test in scripts/test/repo.sh scripts/test/image.sh; do
  /bin/bash -n "$host_test"
  grep -F "assertion self-test sentinel" "$host_test" >/dev/null || fail "$host_test assertion self-test"
  if grep -nE '^[[:space:]]*\[\[.*\]\][[:space:]]*$' "$host_test" >/dev/null; then
    fail "$host_test contains a bare [[ assertion without explicit failure"
  fi
done

for target in bootstrap build run test clean contracts diagnose-contracts test-static \
  test-builder test-repo test-image test-vm test-ssh test-compat test-negative test-performance; do
  make -n "$target" >/dev/null
done

python3 - "$repo_root" <<'PY'
import copy
import importlib.util
import json
import pathlib
import tempfile
import sys

root = pathlib.Path(sys.argv[1])
module_path = root / "scripts/contracts/validate.py"
spec = importlib.util.spec_from_file_location("osq_contracts", module_path)
module = importlib.util.module_from_spec(spec)
assert spec.loader is not None
spec.loader.exec_module(module)

def must_fail(label, operation):
    try:
        operation()
    except module.ContractError:
        return
    raise AssertionError(f"negative fixture unexpectedly passed: {label}")

source_lock = (root / "config/versions.lock").read_text(encoding="utf-8")
with tempfile.TemporaryDirectory() as temporary:
    temporary = pathlib.Path(temporary)
    duplicate_schema = temporary / "duplicate.schema.json"
    duplicate_schema.write_text('{"type":"object","type":"object"}\n', encoding="utf-8")
    must_fail("duplicate schema JSON key", lambda: module.load_json(duplicate_schema))

    duplicate_fixture = temporary / "duplicate.fixture.json"
    duplicate_fixture.write_text('{"schema_version":1,"schema_version":1}\n', encoding="utf-8")
    must_fail("duplicate fixture JSON key", lambda: module.load_json(duplicate_fixture))

    duplicate = temporary / "duplicate.lock"
    duplicate.write_text(source_lock + "PRODUCT_VERSION=9\n", encoding="utf-8")
    must_fail("duplicate lock key", lambda: module.load_lock(duplicate))

    floating = temporary / "floating.lock"
    floating.write_text(source_lock.replace(
        "https://snapshot.debian.org/archive/debian/20260717T000000Z/",
        "https://deb.debian.org/debian/stable/",
    ), encoding="utf-8")
    must_fail("moving snapshot URI", lambda: module.load_lock(floating))

    packages = temporary / "packages"
    packages.mkdir()
    (packages / "bad.list").write_text(
        "bash|5.2.37-2+b5|amd64|" + "a" * 64 + "\n", encoding="utf-8"
    )
    must_fail("wrong package architecture", lambda: module.validate_package_lists(packages))

    signer_subset = temporary / "signer-subset"
    signer_subset.mkdir()
    (signer_subset / "builder.list").write_text(
        "curl|1.0|arm64|" + "a" * 64 + "\n", encoding="utf-8"
    )
    (signer_subset / "mirror.list").write_text(
        "git|1.0|arm64|" + "c" * 64 + "\n", encoding="utf-8"
    )
    (signer_subset / "signer.list").write_text(
        "curl|1.0|arm64|" + "b" * 64 + "\n", encoding="utf-8"
    )
    must_fail("signer row not byte-identical in builder closure",
              lambda: module.validate_package_lists(signer_subset))
    (signer_subset / "signer.list").write_text(
        "curl|1.0|arm64|" + "a" * 64 + "\n", encoding="utf-8"
    )
    (signer_subset / "unexpected.list").write_text(
        "curl|1.0|arm64|" + "a" * 64 + "\n", encoding="utf-8"
    )
    must_fail("unexpected consumed package-lock file",
              lambda: module.validate_package_lists(signer_subset))

    signer_top_level = temporary / "signer.top-level"
    signer_top_level.write_text("curl\ngnupg\ngpgv\n", encoding="utf-8")
    must_fail("incomplete signer top-level input set", lambda: module.validate_signer_package_inputs(
        signer_top_level, root / "config/packages/signer.list"
    ))

    signer_closure = temporary / "signer.list"
    signer_closure.write_text(
        "curl|1.0|arm64|" + "a" * 64 + "\n"
        "gnupg|1.0|all|" + "b" * 64 + "\n"
        "gpgv|1.0|arm64|" + "c" * 64 + "\n",
        encoding="utf-8",
    )
    must_fail("signer closure missing top-level package", lambda: module.validate_signer_package_inputs(
        root / "config/packages/signer.top-level", signer_closure
    ))

    signer_lima = temporary / "osq-signer.yaml"
    signer_lima.write_text(
        'portForwards:\n'
        '  - guestIP: "0.0.0.0"\n'
        '    guestPortRange: [1, 65535]\n'
        '    proto: tcp\n'
        '    ignore: true\n',
        encoding="utf-8",
    )
    must_fail("signer automatic UDP forwarding remains enabled",
              lambda: module.validate_signer_lima_policy(signer_lima))

    image_packages = temporary / "image.top-level"
    image_packages.write_text("ca-certificates=20250419\n", encoding="utf-8")
    must_fail("missing guest dbus and iproute2 pins", lambda: module.validate_image_package_inputs(image_packages))

    shutdown_root = temporary / "shutdown-root"
    power_policy = shutdown_root / "etc/systemd/logind.conf.d/10-osq-power-key.conf"
    power_policy.parent.mkdir(parents=True)
    power_policy.write_text("[Login]\nHandlePowerKey=poweroff\n", encoding="utf-8")
    incomplete_builder = temporary / "build-guest.sh"
    incomplete_builder.write_text("dpkg-deb --root-owner-group --build\n", encoding="utf-8")
    must_fail("missing packaged logind linger directory", lambda: module.validate_guest_shutdown_policy(shutdown_root, incomplete_builder))

    ssh_root = temporary / "ssh-root"
    import shutil
    shutil.copytree(root / "packages/osq-base/root", ssh_root)
    (ssh_root / "etc/sudoers.d/osq-developer").write_text(
        "developer ALL=(ALL:ALL) ALL\n", encoding="utf-8"
    )
    must_fail("blanket developer sudo", lambda: module.validate_guest_ssh_policy(ssh_root))

    hosts_root = temporary / "hosts-root"
    shutil.copytree(root / "packages/osq-base/root", hosts_root)
    (hosts_root / "etc/hosts").write_text("127.0.0.1 localhost\n", encoding="utf-8")
    must_fail("missing deterministic hostname resolution", lambda: module.validate_guest_shutdown_policy(hosts_root))

    serial = temporary / "serial.ndjson"
    serial.write_text('OSQ_READY {"network":true,"ssh":true,"boot_id":"x","extra":true}\n', encoding="utf-8")
    must_fail("malformed serial grammar", lambda: module.validate_serial_contract(serial))

    serial.write_text(
        'OSQ_IP {"address":"192.0.2.1","address":"192.0.2.1"}\n'
        'OSQ_READY {"network":true,"ssh":true,"boot_id":"x"}\n',
        encoding="utf-8",
    )
    must_fail("duplicate OSQ_IP JSON key", lambda: module.validate_serial_contract(serial))

    serial.write_text(
        'OSQ_IP {"address":"192.0.2.1"}\n'
        'OSQ_READY {"network":true,"ssh":true,"boot_id":"x","boot_id":"x"}\n',
        encoding="utf-8",
    )
    must_fail("duplicate OSQ_READY JSON key", lambda: module.validate_serial_contract(serial))

    invalid_init = copy.deepcopy(json.loads(
        (root / "tests/fixtures/contracts/osq-init.v1.json").read_text(encoding="utf-8")
    ))
    invalid_init["files"]["authorized_key"] = invalid_init["files"].pop("authorized_keys")
    original_loader = module.load_json
    module.load_json = lambda path: invalid_init if path.name == "osq-init.v1.json" else original_loader(path)
    must_fail("incorrect authorized_keys filename", module.validate_init_contract)
    module.load_json = original_loader

    placeholder_path = temporary / "osq-repo-keyring-path.txt"
    placeholder_path.write_text("pool/main/o/osq-repo-keyring/osq-repo-keyring_*_all.deb\n", encoding="utf-8")
    must_fail("placeholder keyring path", lambda: module.validate_materialized_path(module.load_lock(), placeholder_path))

schema = json.loads((root / "config/schemas/artifact-manifest.v1.schema.json").read_text())
fixture = json.loads((root / "tests/fixtures/contracts/artifact-manifest.json").read_text())
invalid = copy.deepcopy(fixture)
invalid["architecture"] = "amd64"
if not module.schema_errors(invalid, schema, schema):
    raise AssertionError("wrong-architecture artifact manifest unexpectedly passed")
invalid = copy.deepcopy(fixture)
invalid["invented_field"] = True
if not module.schema_errors(invalid, schema, schema):
    raise AssertionError("artifact manifest with invented field unexpectedly passed")

summary_schema = module.load_json(root / "config/schemas/test-summary.v1.schema.json")
summary_fixture = module.load_json(root / "tests/fixtures/contracts/test-summary.json")
if module.schema_errors(summary_fixture, summary_schema, summary_schema):
    raise AssertionError("valid NOT_PRODUCED/MATCHED test summary unexpectedly failed")

produced = copy.deepcopy(summary_fixture)
produced["bindings"] = {
    "artifact_manifest": {
        "status": "PRODUCED", "path": "out/artifact.json", "sha256": "a" * 64, "bytes": 1,
    },
    "base_disk": {
        "status": "PRODUCED", "path": "out/base.raw", "sha256": "b" * 64, "bytes": 1, "mode": "0444",
    },
    "runner": {
        "status": "PRODUCED", "path": "out/runner", "sha256": "c" * 64, "bytes": 1,
        "build_id": "osq-vm-swift-2",
    },
}
if module.schema_errors(produced, summary_schema, summary_schema):
    raise AssertionError("valid PRODUCED test-summary branches unexpectedly failed")

drifted = copy.deepcopy(summary_fixture)
drifted["source_tree"]["verification"] = {
    "result": "DRIFTED",
    "current_source_tree_sha256": None,
    "current_file_count": None,
    "error": "source snapshot unavailable",
}
if module.schema_errors(drifted, summary_schema, summary_schema):
    raise AssertionError("valid DRIFTED/null test-summary branch unexpectedly failed")

forged = copy.deepcopy(summary_fixture)
forged["source_tree"]["verification"] = "forged"
if not module.schema_errors(forged, summary_schema, summary_schema):
    raise AssertionError("forged source verification unexpectedly passed")

forged = copy.deepcopy(summary_fixture)
forged["bindings"]["runner"] = {"status": "NOT_PRODUCED", "path": "out/forged"}
if not module.schema_errors(forged, summary_schema, summary_schema):
    raise AssertionError("NOT_PRODUCED runner with path unexpectedly passed")

forged = copy.deepcopy(summary_fixture)
forged["bindings"]["base_disk"] = "forged"
if not module.schema_errors(forged, summary_schema, summary_schema):
    raise AssertionError("forged base-disk binding unexpectedly passed")

if not module.schema_errors("none", {"oneOf": [{"const": "left"}, {"const": "right"}]}, {}):
    raise AssertionError("zero-match oneOf unexpectedly passed")
if not module.schema_errors("value", {"oneOf": [{}, {}]}, {}):
    raise AssertionError("multiple-match oneOf unexpectedly passed")
if module.schema_errors(None, {"type": "null"}, {}) or not module.schema_errors("null", {"type": "null"}, {}):
    raise AssertionError("null type validation mismatch")

lock = module.load_lock()
expected = module.expected_keyring_path(lock)
if "*" in expected or "<" in expected or not expected.endswith("_all.deb"):
    raise AssertionError("keyring path is not exact and architecture-derived")
PY

python3 tests/host/test_check.py >/dev/null
python3 -m unittest discover -s tests/codex -p 'test_*.py' >/dev/null
python3 -m unittest discover -s tests/agy -p 'test_*.py' >/dev/null
/bin/bash tests/signer/test_lifecycle.sh >/dev/null

if grep -rnIE --exclude-dir=.git --exclude-dir=.omc --exclude-dir=.omx --exclude-dir=out \
  --exclude-dir=node_modules --exclude-dir=dist --exclude-dir=.build \
  '(BEGIN (RSA |OPENSSH |EC )?PRIVATE KEY|\$[156]\$(rounds=[0-9]+\$)?[^$[:space:]]{1,16}\$[A-Za-z0-9./]{20,}|\$y\$[^$[:space:]]+\$[^$[:space:]]+\$[A-Za-z0-9./]{20,}|(api[_-]?key|token)[[:space:]]*=[[:space:]]*[A-Za-z0-9_-]{16,})' .; then
  printf 'OSQ_E_SECRET_FOUND: committed secret-like content found\n' >&2
  exit 65
fi

expected_path='pool/main/o/osq-repo-keyring/osq-repo-keyring_0.1.0-dev1_all.deb'
actual_path=$(cat out/contracts/osq-repo-keyring-path.txt)
[[ "$actual_path" == "$expected_path" ]] || fail 'materialized keyring path'
[[ $(wc -l < out/contracts/osq-repo-keyring-path.txt | tr -d ' ') == 1 ]] || fail 'materialized keyring line count'

printf 'OSQ: ST-001 ST-002 ST-004 ST-005 ST-007 UT-SH-001 CT-001 PASS\n'
