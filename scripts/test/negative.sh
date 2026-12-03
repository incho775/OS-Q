#!/usr/bin/env bash
set -Eeuo pipefail
IFS=$'\n\t'

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)
cd "$repo_root"
evidence=out/reports/g008-negative-evidence.json
source_manifest=out/reports/g008-negative-source-tree.json
build_input_binding=out/reports/g008-negative-build-input-binding.json
manifest=out/artifacts/0.1.0-dev/artifact-manifest.json
base=out/artifacts/0.1.0-dev/osq-0.1.0-dev-arm64.raw
runner_bin_rel=$(cd "$repo_root/vm-runner" && swift build -c release --show-bin-path | sed "s|^$(pwd -P)/||")
runner=vm-runner/$runner_bin_rel/osq-vm
temporary=$(mktemp -d "${TMPDIR:-/tmp}/osq-g008-negative.XXXXXX")
runner_pid=
fail() { printf 'OSQ_E_G008_NEGATIVE: %s\n' "$*" >&2; exit 1; }
monotonic_ns() { /usr/bin/perl -MTime::HiRes=clock_gettime,CLOCK_MONOTONIC -e 'print int(clock_gettime(CLOCK_MONOTONIC) * 1000000000)'; }
cleanup() {
  if [ -n "$runner_pid" ] && kill -0 "$runner_pid" 2>/dev/null; then
    kill -TERM "$runner_pid" 2>/dev/null || true
    wait "$runner_pid" 2>/dev/null || true
  fi
  rm -rf "$temporary"
}
trap cleanup EXIT HUP INT TERM
snapshot() {
  if find "${TMPDIR:-/tmp}" -maxdepth 1 -type d -name 'osq-init.*' -print 2>/dev/null | LC_ALL=C sort > "$1.init"; then status=0; else status=$?; fi
  [ "$status" -eq 0 ] || fail "init snapshot exit $status"
  if find out/vm/disposable -maxdepth 1 -type f -name '*.raw' -print 2>/dev/null | LC_ALL=C sort > "$1.disposable"; then status=0; else status=$?; fi
  [ "$status" -eq 0 ] || fail "disposable snapshot exit $status"
  if ps -axo pid=,comm= | awk '$2 ~ /\/osq-vm$/ {print $1 ":" $2}' | LC_ALL=C sort > "$1.runners"; then status=0; else status=$?; fi
  [ "$status" -eq 0 ] || fail "runner snapshot exit $status"
}

mkdir -p out/logs out/reports out/vm/disposable
rm -f "$evidence" "$source_manifest" "$build_input_binding" out/logs/g008-negative-*.log out/logs/g008-negative-*.serial.log \
  out/reports/g008-negative-sigint-run.json
[ -f "$manifest" ] && [ ! -L "$manifest" ] || fail 'artifact manifest input'
[ -f "$base" ] && [ ! -L "$base" ] && [ "$(stat -f '%Lp' "$base")" = 444 ] || fail 'immutable base input'
[ -x "$runner" ] && [ ! -L "$runner" ] || fail 'release runner input'
python3 tests/performance/check_build_inputs.py --root "$repo_root" --manifest "$manifest" --output "$build_input_binding"

python3 scripts/test/source-tree.py snapshot --root . --output "$source_manifest" > out/logs/g008-negative-source-tree.log
python3 tests/compatibility/test_fsd_isolation.py > out/logs/g008-negative-fsd.log 2>&1
python3 tests/compatibility/check_fsd_isolation.py --exclude tests/compatibility/test_fsd_isolation.py \
  builder scripts vm-runner packages config tests >> out/logs/g008-negative-fsd.log 2>&1
grep -Fx 'non_ui_ui_dependency_count=0' out/logs/g008-negative-fsd.log >/dev/null || fail 'FSD non-UI isolation count'
grep -Fx 'result=PASS' out/logs/g008-negative-fsd.log >/dev/null || fail 'FSD non-UI isolation result'
base_before=$(shasum -a 256 "$base" | awk '{print $1}')
manifest_sha=$(shasum -a 256 "$manifest" | awk '{print $1}')

for target in test-repo test-vm test-ssh test-compat; do
  log="out/logs/g008-negative-${target}.log"
  if [ "${OSQ_G008_REUSE_FRESH:-0}" = 1 ]; then
    source_log="out/logs/g008-stage-${target}.log"
    [ -f "$source_log" ] && [ ! -L "$source_log" ] || fail "fresh integrated stage log missing: $target"
    cp "$source_log" "$log"
  else
    if make "$target" > "$log" 2>&1; then status=0; else status=$?; fi
    [ "$status" -eq 0 ] || { cat "$log" >&2; fail "$target exit $status"; }
  fi
done

for report in out/reports/g003-repository-evidence.json out/reports/g006-ssh-evidence.json out/reports/g007-compatibility-evidence.json; do
  [ -f "$report" ] && [ ! -L "$report" ] || fail "required negative source report missing: $report"
done
python3 - <<'PY'
import json
for path, ids in (
    ('out/reports/g003-repository-evidence.json', [f'NG-{i:03d}' for i in range(1, 6)]),
    ('out/reports/g006-ssh-evidence.json', ['NG-006','NG-009','NG-010','NG-011','NG-012']),
):
    value=json.load(open(path))
    for test_id in ids:
        row=value['tests'][test_id]
        result=row if isinstance(row,str) else row['result']
        assert result == 'PASS', (path,test_id,result)
value=json.load(open('out/reports/g007-compatibility-evidence.json'))
assert value['overall_result']=='PASS'
assert value['security']['rosetta_install_api_findings']==0
PY
if bash tests/performance/test_ng007_cli.sh > out/logs/g008-negative-ng007.log 2>&1; then status=0; else status=$?; fi
[ "$status" -eq 0 ] || { cat out/logs/g008-negative-ng007.log >&2; fail "NG-007 actual CLI preflight exit $status"; }
if grep -rnE 'installRosetta|VZLinuxRosettaDirectoryShare[.]install' vm-runner/Sources > out/logs/g008-negative-ng008.log 2>&1; then
  fail 'Rosetta installation API found'
else
  status=$?
  [ "$status" -eq 1 ] || fail "Rosetta policy scan exit $status"
fi
printf 'coverage=policy-static\nfault_injected=false\nresult=PASS\n' >> out/logs/g008-negative-ng008.log

# NG-012 supplements the existing real SIGTERM lifecycle with an actual SIGINT=130 run.
ssh-keygen -q -t ed25519 -N '' -C '' -f "$temporary/id_ed25519"
snapshot "$temporary/before"
sigint_started=$(monotonic_ns)
./scripts/vm/run.sh --ssh-public-key "$temporary/id_ed25519.pub" --require-ssh --noninteractive \
  --serial-log out/logs/g008-negative-sigint.serial.log \
  --run-report out/reports/g008-negative-sigint-run.json \
  >/dev/null 2>"$temporary/sigint-runner.stderr.log" &
runner_pid=$!
for _ in $(seq 1 300); do
  if [ ! -e out/logs/g008-negative-sigint.serial.log ]; then match_status=1
  elif grep -aq 'Welcome to' out/logs/g008-negative-sigint.serial.log; then match_status=0
  else match_status=$?
  fi
  if [ "$match_status" -eq 0 ]; then break; fi
  [ "$match_status" -eq 1 ] || fail "SIGINT serial scan exit $match_status"
  kill -0 "$runner_pid" 2>/dev/null || break
  sleep 0.1
done
grep -aq 'Welcome to' out/logs/g008-negative-sigint.serial.log || fail 'SIGINT VM did not reach initial boot'
if grep -aq '^OSQ_READY ' out/logs/g008-negative-sigint.serial.log; then fail 'SIGINT fixture reached readiness before injection'; fi
kill -INT "$runner_pid"
if wait "$runner_pid"; then sigint_status=0; else sigint_status=$?; fi
runner_pid=
sigint_ended=$(monotonic_ns)
[ "$sigint_status" -eq 130 ] || fail "SIGINT runner exit $sigint_status"
python3 - out/reports/g008-negative-sigint-run.json <<'PY'
import json,sys
def pairs(items):
 value={}
 for key,item in items:
  assert key not in value
  value[key]=item
 return value
value=json.load(open(sys.argv[1]),object_pairs_hook=pairs)
assert set(value)=={'schema_version','run_id','login_prompt_ms','guest_records','shutdown_trigger','request_stop_issued','forced_stop_issued','terminal_stop_reason','shutdown_duration_ms'}
assert value['schema_version']==2
assert isinstance(value['run_id'],str) and value['run_id']
assert value['login_prompt_ms'] is None or type(value['login_prompt_ms']) is int and value['login_prompt_ms']>=0
assert isinstance(value['guest_records'],list)
assert value['shutdown_trigger']=='signal'
assert value['request_stop_issued'] is True
assert type(value['forced_stop_issued']) is bool
assert value['terminal_stop_reason'] in ('guestDidStop','forcedStop')
assert value['forced_stop_issued'] is (value['terminal_stop_reason']=='forcedStop')
assert type(value['shutdown_duration_ms']) is int and 0 <= value['shutdown_duration_ms'] <= 6000
PY
snapshot "$temporary/after"
cmp "$temporary/before.init" "$temporary/after.init" >/dev/null || fail 'SIGINT init-share residue'
cmp "$temporary/before.disposable" "$temporary/after.disposable" >/dev/null || fail 'SIGINT disposable residue'
cmp "$temporary/before.runners" "$temporary/after.runners" >/dev/null || fail 'SIGINT runner residue'
base_after=$(shasum -a 256 "$base" | awk '{print $1}')
[ "$base_after" = "$base_before" ] && [ "$(stat -f '%Lp' "$base")" = 444 ] || fail 'base changed during negative tests'
runner_sha=$(shasum -a 256 "$runner" | awk '{print $1}')
printf 'signal=SIGINT\nexit_status=%s\nstarted_monotonic_ns=%s\nended_monotonic_ns=%s\ninit_share_residue=0\ndisposable_disk_residue=0\nrunner_process_residue=0\nbase_sha256_before=%s\nbase_sha256_after=%s\nbase_mode_after=0444\nresult=PASS\n' \
  "$sigint_status" "$sigint_started" "$sigint_ended" "$base_before" "$base_after" > out/logs/g008-negative-sigint.log

python3 - "$evidence" "$source_manifest" "$manifest_sha" "$base" "$base_before" "$base_after" "$runner" "$runner_sha" <<'PY'
import hashlib,json,pathlib,sys
destination,source_path,manifest_sha,base_path,base_before,base_after,runner_path,runner_sha=sys.argv[1:]
root=pathlib.Path.cwd()
source=json.load(open(source_path))
paths=[
 'out/logs/g008-negative-source-tree.log',
 'out/logs/g008-negative-fsd.log',
 'out/logs/g008-negative-test-repo.log','out/logs/g008-negative-test-vm.log',
 'out/logs/g008-negative-test-ssh.log','out/logs/g008-negative-test-compat.log',
 'out/logs/g008-negative-ng007.log','out/logs/g008-negative-ng008.log',
 'out/logs/g008-negative-sigint.log','out/logs/g008-negative-sigint.serial.log',
 'out/reports/g008-negative-sigint-run.json',
 'out/reports/g003-repository-evidence.json','out/reports/g006-ssh-evidence.json',
 'out/reports/g007-compatibility-evidence.json',source_path,
 'out/reports/g008-negative-build-input-binding.json',
]
def record(path):
 p=root/path; return {'path':path,'sha256':hashlib.sha256(p.read_bytes()).hexdigest(),'bytes':p.stat().st_size}
repo='out/logs/g008-negative-test-repo.log'; vm='out/logs/g008-negative-test-vm.log'
ssh='out/logs/g008-negative-test-ssh.log'; compat='out/logs/g008-negative-test-compat.log'
tests=[]
for index in range(1,13):
 test_id=f'NG-{index:03d}'
 if index <= 5: level,actual,evidence='actual',True,[repo,'out/reports/g003-repository-evidence.json']
 elif index==6: level,actual,evidence='actual',True,[ssh,'out/reports/g006-ssh-evidence.json']
 elif index==7: level,actual,evidence='actual',True,[vm,'out/logs/g008-negative-ng007.log']
 elif index==8: level,actual,evidence='policy-static',False,[compat,'out/logs/g008-negative-ng008.log','out/reports/g007-compatibility-evidence.json']
 elif index in (9,10,11): level,actual,evidence='actual',True,[ssh,'out/reports/g006-ssh-evidence.json']
 else: level,actual,evidence='composite',True,[ssh,'out/reports/g006-ssh-evidence.json','out/logs/g008-negative-sigint.log','out/reports/g008-negative-sigint-run.json']
 tests.append({'id':test_id,'result':'PASS','coverage_level':level,'fault_injected':actual,'evidence_paths':evidence})
value={
 'schema_version':1,'document_kind':'g008-negative-evidence','overall_result':'PASS',
 'source_tree':{'manifest_path':source_path,'source_tree_sha256':source['source_tree_sha256'],'file_count':source['file_count']},
 'bindings':{'artifact_manifest_path':'out/artifacts/0.1.0-dev/artifact-manifest.json','artifact_manifest_sha256':manifest_sha,'base_path':base_path,'base_sha256_before':base_before,'base_sha256_after':base_after,'base_mode':'0444','runner_path':runner_path,'runner_sha256':runner_sha},
 'tests':tests,'supporting_logs':[record(path) for path in paths],
}
pathlib.Path(destination).write_text(json.dumps(value,indent=2,sort_keys=True)+'\n')
PY
python3 tests/g008/validate_negative.py "$evidence" --repo-root "$repo_root"
printf 'OSQ: NG-001 NG-002 NG-003 NG-004 NG-005 NG-006 NG-007 NG-008 NG-009 NG-010 NG-011 NG-012 PASS\n'
