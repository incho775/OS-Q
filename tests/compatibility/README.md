# G007 compatibility tests

`scripts/test/compatibility.sh` owns the host orchestration. It performs static
host preflight checks, boots exactly one disposable VM, uploads only public
fixtures, runs `guest-native.sh`, conditionally runs `guest-rosetta.sh`, powers
the VM off, proves cleanup and immutable-base invariants, then builds and
validates the evidence document.

The guest scripts emit only structured `OSQ_TEST` and `OSQ_OBS` records.
`build_evidence.py` rejects malformed, duplicated, missing, or reordered test
records and hashes every supporting log. `validate_evidence.py` additionally
recomputes the exact image input-set digest, verifies the manifest/base binding,
re-hashes current supporting bytes, re-parses their structured markers, and
enforces exact keys, mandatory-versus-optional results, reason/exit-mapped
Rosetta skips, zero residue, measured secret/install-API counts, and the UI/FSD
results.

Run the fast hostile parser and validator checks without a VM:

```sh
python3 tests/compatibility/test_build_evidence.py
python3 tests/compatibility/test_validate_evidence.py
python3 tests/compatibility/test_fsd_isolation.py
bash tests/compatibility/test_tls_fixture.sh
bash tests/compatibility/test_private_key_scan.sh
```

The TLS self-test uses the same CA generator and certificate extensions as the
guest CP-004/CP-005 path. It checks Python's verified TLS connection and the
fail-closed stderr forwarding contract without exposing generated private keys.

The private-key scanner self-test locks fail-closed ripgrep status handling,
safe runtime-input validation, scanner-source coverage, and finding counts that
never copy matched payloads into logs.

The FSD isolation scanner rejects quoted and bare `ui`, `ui/...`, `../ui`,
`../../ui/...`, `@/ui`, Python imports, JavaScript static/dynamic imports,
`require(...)`, and shell directory references from non-UI source roots.

Run the complete target-VM gate with `make test-compat`. Private TLS keys and
the SSH identity are generated only in runtime temporary directories and are
removed on every exit path.
