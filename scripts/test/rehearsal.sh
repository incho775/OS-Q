#!/usr/bin/env bash
set -Eeuo pipefail
IFS=$'\n\t'

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)
cd "$repo_root"
temporary=$(mktemp -d "${TMPDIR:-/tmp}/osq-g008-rehearsal.XXXXXX")
seed=$temporary/seed
clone=$temporary/clone
source_manifest=out/reports/g008-rehearsal-source-tree.json
transcript=out/logs/g008-rehearsal-transcript.log
evidence=out/reports/g008-rehearsal-evidence.json
steps=$temporary/steps.ndjson
runner_source_root=/tmp/osq-g008-runner-source
runner_source_receipt=$temporary/runner-source.json
runner_build_receipt=$temporary/runner-build.json
runner_lock_receipt=$temporary/runner-lock.json
runner_lock_owned=0
fail() { printf 'OSQ_E_G008_REHEARSAL: %s\n' "$*" >&2; exit 1; }
monotonic_ns() { /usr/bin/perl -MTime::HiRes=clock_gettime,CLOCK_MONOTONIC -e 'print int(clock_gettime(CLOCK_MONOTONIC) * 1000000000)'; }
release_runner_lock() {
  python3 tests/g008/validate_rehearsal.py --release-runner-lock \
    --lock-receipt "$runner_lock_receipt" >> "$transcript" 2>&1
  runner_lock_owned=0
}
cleanup() {
  if [ "$runner_lock_owned" -eq 1 ]; then
    if ! release_runner_lock; then
      printf 'OSQ_E_G008_REHEARSAL: owned runner lock cleanup failed; receipt preserved at %s\n' "$runner_lock_receipt" >&2
      return 1
    fi
  fi
  rm -rf "$temporary"
}
trap cleanup EXIT HUP INT TERM
run_step() {
  local id=$1 command=$2 started ended status
  started=$(monotonic_ns)
  printf 'STEP %s COMMAND %s\n' "$id" "$command" | tee -a "$transcript"
  if (cd "$clone" && /bin/bash -c "$command") >> "$transcript" 2>&1; then status=0; else status=$?; fi
  ended=$(monotonic_ns)
  python3 - "$steps" "$id" "$command" "$started" "$ended" "$status" <<'PY'
import json,pathlib,sys
path=pathlib.Path(sys.argv[1])
row={'id':sys.argv[2],'command':sys.argv[3],'started_monotonic_ns':int(sys.argv[4]),'ended_monotonic_ns':int(sys.argv[5]),'exit_status':int(sys.argv[6]),'result':'PASS' if sys.argv[6]=='0' else 'FAIL'}
with path.open('a') as handle: handle.write(json.dumps(row,sort_keys=True)+'\n')
PY
  [ "$status" -eq 0 ] || fail "rehearsal step $id exit $status"
}

mkdir -p out/logs out/reports
rm -f "$source_manifest" "$transcript" "$evidence" out/reports/g008-rehearsal-*.json out/logs/g008-rehearsal-*.serial.log
rm -f out/reports/g008-rehearsal-InRelease out/reports/g008-rehearsal-Release \
  out/reports/g008-rehearsal-Release.gpg out/reports/g008-rehearsal-keyring.deb \
  out/reports/g008-rehearsal-osq-vm
: > "$transcript"
bash scripts/test/private-key-scan.sh tree "$repo_root" > "$temporary/secret-count"
[ "$(cat "$temporary/secret-count")" = 0 ] || fail 'source tree contains private-key material'
[ -f out/secrets/osq-repo-key-fingerprint.txt ] && [ ! -L out/secrets/osq-repo-key-fingerprint.txt ] || fail 'current reviewed fingerprint input missing'
main_fingerprint=$(tr -d '\n' < out/secrets/osq-repo-key-fingerprint.txt)
python3 scripts/test/source-tree.py snapshot --root . --output "$source_manifest" >> "$transcript"
python3 scripts/test/source-tree.py copy --root . --manifest "$source_manifest" --destination "$seed" >> "$transcript"
(
  cd "$seed"
  git init -q
  git config user.name 'OS-Q Rehearsal'
  git config user.email 'rehearsal@os-q.invalid'
  git add --all
  GIT_AUTHOR_DATE='2000-01-01T00:00:00Z' GIT_COMMITTER_DATE='2000-01-01T00:00:00Z' \
    git commit -q -m 'OS-Q explicit source-manifest seed'
)
seed_commit=$(git -C "$seed" rev-parse HEAD)
seed_tree=$(git -C "$seed" rev-parse 'HEAD^{tree}')
printf 'GIT init/add/commit fixed_identity=true fixed_dates=true\nseed_head=%s\nseed_tree=%s\nGIT clone --no-local\n' "$seed_commit" "$seed_tree" >> "$transcript"
git clone -q --no-local "$seed" "$clone"
[ -z "$(git -C "$clone" status --porcelain=v1)" ] || fail 'fresh clone is not clean'
clone_head=$(git -C "$clone" rev-parse HEAD)
clone_tree=$(git -C "$clone" rev-parse 'HEAD^{tree}')
[ "$clone_head" = "$seed_commit" ] && [ "$clone_tree" = "$seed_tree" ] || fail 'clone commit/tree identity mismatch'
printf 'clone_head=%s\nclone_tree=%s\nclone_status=clean\n' "$clone_head" "$clone_tree" >> "$transcript"
python3 scripts/test/source-tree.py verify --root "$clone" --manifest "$source_manifest" >> "$transcript"
source_digest=$(python3 - "$source_manifest" <<'PY'
import json,sys
print(json.load(open(sys.argv[1]))['source_tree_sha256'])
PY
)
clone_manifest=$temporary/clone-source.json
python3 "$clone/scripts/test/source-tree.py" snapshot --root "$clone" --output "$clone_manifest" >> "$transcript"
clone_digest=$(python3 - "$clone_manifest" <<'PY'
import json,sys
print(json.load(open(sys.argv[1]))['source_tree_sha256'])
PY
)
[ "$clone_digest" = "$source_digest" ] || fail 'clone path/mode/content digest mismatch'
[ ! -e "$clone/out/secrets/osq-repo-signing-private.asc" ] || fail 'current private key copied into clone'

run_step bootstrap 'make bootstrap'
run_step ui-install 'make ui-install'
run_step key-generate 'make repo-key-init'
fingerprint=$(tr -d '\n' < "$clone/out/secrets/osq-repo-key-fingerprint.txt")
case "$fingerprint" in *[!0-9A-F]*|'') fail 'generated fingerprint grammar' ;; esac
[ "${#fingerprint}" -eq 40 ] || fail 'generated fingerprint length'
[ "$fingerprint" != "$main_fingerprint" ] || fail 'clone generated the current workspace key instead of a fresh key'
run_step adopt-fingerprint "bash scripts/repo/adopt-lock.sh fingerprint --confirm '$fingerprint'"
run_step refresh-repository 'OSQ_REPO_LOCK_REFRESH=1 make repo-build'
keyring_sha=$(tr -d '\n' < "$clone/out/keyring-sha256.txt")
case "$keyring_sha" in *[!0-9a-f]*|'') fail 'generated keyring digest grammar' ;; esac
[ "${#keyring_sha}" -eq 64 ] || fail 'generated keyring digest length'
run_step adopt-keyring "bash scripts/repo/adopt-lock.sh keyring-sha256 --confirm '$keyring_sha'"
run_step contracts 'make contracts'
diff_names=$(git -C "$clone" diff --name-only)
[ "$diff_names" = config/versions.lock ] || fail 'adoption changed source outside config/versions.lock'
diff_numstat=$(git -C "$clone" diff --numstat -- config/versions.lock)
[ "$diff_numstat" = $'2\t2\tconfig/versions.lock' ] || fail 'adoption must change exactly two reviewed lock records'
printf 'post_adoption_diff_names=%s\npost_adoption_diff_numstat=%s\n' "$diff_names" "$diff_numstat" >> "$transcript"
run_step repository 'make repo-build'
run_step build 'make build'
python3 tests/g008/validate_rehearsal.py --acquire-runner-lock --owner-pid "$$" \
  --receipt "$runner_lock_receipt" >> "$transcript"
runner_lock_owned=1
python3 tests/g008/validate_rehearsal.py --stage-runner-source "$clone" \
  --source-manifest "$source_manifest" --destination "$runner_source_root" \
  --lock-receipt "$runner_lock_receipt" --receipt "$runner_source_receipt" >> "$transcript"
python3 tests/g008/validate_rehearsal.py --build-fixed-runner \
  --destination "$runner_source_root" --lock-receipt "$runner_lock_receipt" \
  --receipt "$runner_build_receipt" >> "$transcript"
runner_bin_rel=$(cd "$repo_root/vm-runner" && swift build -c release --show-bin-path | sed "s|^$(pwd -P)/||")
prebuilt_runner=$runner_source_root/vm-runner/$runner_bin_rel/osq-vm
[ -f "$prebuilt_runner" ] && [ ! -L "$prebuilt_runner" ] && [ "$(stat -f '%Lp' "$prebuilt_runner")" = 755 ] || fail 'fixed runner build output'
prebuilt_runner_sha=$(shasum -a 256 "$prebuilt_runner" | awk '{print $1}')
clone_base=$clone/out/artifacts/0.1.0-dev/osq-0.1.0-dev-arm64.raw
[ -f "$clone_base" ] && [ ! -L "$clone_base" ] && [ "$(stat -f '%Lp' "$clone_base")" = 444 ] || fail 'clone base pre-runtime mode'
clone_base_before=$(shasum -a 256 "$clone_base" | awk '{print $1}')
run_step run-login-apt-shutdown "OSQ_PREBUILT_RUNNER='$prebuilt_runner' OSQ_PREBUILT_RUNNER_SHA256='$prebuilt_runner_sha' make test-compat"

clone_compat=$clone/out/reports/g007-compatibility-evidence.json
clone_run=$clone/out/reports/g007-compatibility-run.json
clone_serial=$clone/out/logs/g007-compatibility-serial.log
clone_inrelease=$clone/out/repository/dists/osq/InRelease
clone_release=$clone/out/repository/dists/osq/Release
clone_release_gpg=$clone/out/repository/dists/osq/Release.gpg
clone_keyring_relative=$(tr -d '\n' < "$clone/out/osq-repo-keyring-path.txt")
clone_keyring=$clone/out/repository/$clone_keyring_relative
clone_runner=$prebuilt_runner
for path in "$clone_compat" "$clone_run" "$clone_serial"; do [ -f "$path" ] && [ ! -L "$path" ] || fail 'clone lifecycle evidence missing'; done
for path in "$clone_inrelease" "$clone_release" "$clone_release_gpg" "$clone_keyring" "$clone_runner"; do [ -f "$path" ] && [ ! -L "$path" ] || fail 'clone public artifact missing'; done
[ "$(stat -f '%Lp' "$clone_runner")" = 755 ] || fail 'clone release runner mode'
python3 - "$clone_compat" "$clone_run" "$clone_serial" <<'PY'
import json,pathlib,sys
compat=json.load(open(sys.argv[1])); run=json.load(open(sys.argv[2])); serial=pathlib.Path(sys.argv[3]).read_text(errors='replace')
expected=['CP-%03d' % index for index in range(1,10)]+['NG-008']
assert [row.get('id') for row in compat['tests'] if isinstance(row,dict)]==expected
tests={row['id']:row for row in compat['tests']}
assert compat['overall_result']=='PASS' and tests['CP-001']['result']=='PASS'
assert tests['CP-001']['observations']['version_v1']=='1.0.0-1' and tests['CP-001']['observations']['version_v2']=='2.0.0-1'
assert run['terminal_stop_reason']=='guestDidStop' and run['forced_stop_issued'] is False
assert sum(line.startswith('OSQ_SSH_KEY ') for line in serial.splitlines())==1
assert sum(line.startswith('OSQ_READY ') for line in serial.splitlines())==1
PY
cp "$clone_compat" out/reports/g008-rehearsal-compatibility.json
cp "$clone_run" out/reports/g008-rehearsal-run.json
cp "$clone_serial" out/logs/g008-rehearsal-serial.log
cp "$clone/out/artifacts/0.1.0-dev/artifact-manifest.json" out/reports/g008-rehearsal-artifact-manifest.json
cp "$clone_inrelease" out/reports/g008-rehearsal-InRelease
cp "$clone_release" out/reports/g008-rehearsal-Release
cp "$clone_release_gpg" out/reports/g008-rehearsal-Release.gpg
cp "$clone_keyring" out/reports/g008-rehearsal-keyring.deb
cp -p "$clone_runner" out/reports/g008-rehearsal-osq-vm
cmp -s "$clone_inrelease" out/reports/g008-rehearsal-InRelease || fail 'copied InRelease mismatch'
cmp -s "$clone_release" out/reports/g008-rehearsal-Release || fail 'copied Release mismatch'
cmp -s "$clone_release_gpg" out/reports/g008-rehearsal-Release.gpg || fail 'copied Release.gpg mismatch'
cmp -s "$clone_keyring" out/reports/g008-rehearsal-keyring.deb || fail 'copied keyring mismatch'
cmp -s "$clone_runner" out/reports/g008-rehearsal-osq-vm || fail 'copied runner mismatch'
fingerprint_receipt=$(find "$clone/out/reports" -maxdepth 1 -type f -name 'repo-lock-adoption-fingerprint-*.json' -print | LC_ALL=C sort)
keyring_receipt=$(find "$clone/out/reports" -maxdepth 1 -type f -name 'repo-lock-adoption-keyring-sha256-*.json' -print | LC_ALL=C sort)
[ "$(printf '%s\n' "$fingerprint_receipt" | sed '/^$/d' | wc -l | tr -d ' ')" -eq 1 ] || fail 'fingerprint receipt cardinality'
[ "$(printf '%s\n' "$keyring_receipt" | sed '/^$/d' | wc -l | tr -d ' ')" -eq 1 ] || fail 'keyring receipt cardinality'
cp "$fingerprint_receipt" out/reports/g008-rehearsal-fingerprint-adoption.json
cp "$keyring_receipt" out/reports/g008-rehearsal-keyring-adoption.json
clone_base_sha=$(shasum -a 256 "$clone_base" | awk '{print $1}')
[ "$clone_base_sha" = "$clone_base_before" ] && [ "$(stat -f '%Lp' "$clone_base")" = 444 ] || fail 'clone base changed during runtime'
clone_manifest_sha=$(shasum -a 256 out/reports/g008-rehearsal-artifact-manifest.json | awk '{print $1}')
release_runner_lock

OSQ_RUNNER_BIN_REL=$runner_bin_rel python3 - "$evidence" "$source_manifest" "$transcript" "$steps" "$seed_commit" "$seed_tree" "$source_digest" "$clone_digest" "$fingerprint" "$keyring_sha" "$clone_keyring_relative" "$clone_base_before" "$clone_base_sha" "$clone_manifest_sha" "$runner_source_receipt" "$runner_build_receipt" <<'PY'
import hashlib,json,os,pathlib,sys
destination,source_manifest,transcript,steps,seed_commit,seed_tree,source_digest,clone_digest,fingerprint,keyring_sha,keyring_relative,base_before,base_after,manifest_sha,runner_source_receipt,runner_build_receipt=sys.argv[1:]
root=pathlib.Path.cwd()
paths=[source_manifest,transcript,'out/reports/g008-rehearsal-compatibility.json','out/reports/g008-rehearsal-run.json','out/logs/g008-rehearsal-serial.log','out/reports/g008-rehearsal-artifact-manifest.json','out/reports/g008-rehearsal-fingerprint-adoption.json','out/reports/g008-rehearsal-keyring-adoption.json','out/reports/g008-rehearsal-InRelease','out/reports/g008-rehearsal-Release','out/reports/g008-rehearsal-Release.gpg','out/reports/g008-rehearsal-keyring.deb','out/reports/g008-rehearsal-osq-vm']
def file_hash(path):
 p=root/path; return {'path':path,'sha256':hashlib.sha256(p.read_bytes()).hexdigest(),'bytes':p.stat().st_size}
source=json.load(open(source_manifest)); run=json.load(open('out/reports/g008-rehearsal-run.json')); runner_source=json.load(open(runner_source_receipt)); runner_build=json.load(open(runner_build_receipt))
rows=[json.loads(line) for line in pathlib.Path(steps).read_text().splitlines()]
runner_artifact=file_hash('out/reports/g008-rehearsal-osq-vm')
assert runner_artifact['sha256']==runner_build['runner_sha256'] and runner_artifact['bytes']==runner_build['runner_bytes']
value={
 'schema_version':1,'document_kind':'g008-clean-checkout-rehearsal','overall_result':'PASS',
 'workspace_limitation':{'main_workspace_head_does_not_track_source':True,'resolution':'explicit allowlisted source manifest seeded into an isolated commit'},
 'source':{'manifest_path':source_manifest,'source_tree_sha256':source_digest,'file_count':source['file_count'],'seed_commit':seed_commit,'seed_tree':seed_tree,'deterministic_commit':True,'clone_method':'git clone --no-local','clone_initially_clean':True,'clone_head':seed_commit,'clone_tree':seed_tree,'clone_source_tree_sha256':clone_digest},
 'signing':{'current_private_key_copied':False,'new_key_differs_from_current':True,'new_fingerprint':fingerprint,'new_keyring_sha256':keyring_sha,'adoption_order':['fingerprint','refresh-repository','keyring-sha256'],'source_diff_paths':['config/versions.lock'],'source_diff_numstat':'2\t2\tconfig/versions.lock'},
 'artifact':{'artifact_manifest_sha256':manifest_sha,'base_sha256_before_runtime':base_before,'base_sha256_after_runtime':base_after,'base_mode_before_runtime':'0444','base_mode_after_runtime':'0444'},
 'public_artifacts':{
   'inrelease':dict(file_hash('out/reports/g008-rehearsal-InRelease'),source_path='out/repository/dists/osq/InRelease'),
   'keyring_package':dict(file_hash('out/reports/g008-rehearsal-keyring.deb'),source_path='out/repository/'+keyring_relative),
   'runner':dict(runner_artifact,source_path='/tmp/osq-g008-runner-source/vm-runner/'+os.environ['OSQ_RUNNER_BIN_REL']+'/osq-vm',mode='0755',build_id='osq-vm-swift-2',source_sha256=runner_source['source_sha256'],source_file_count=runner_source['source_file_count'],build_recipe=runner_build['build_recipe']),
 },
 'lifecycle':{'strict_ssh_login_observed':True,'apt_v1_v2_lifecycle':'PASS','terminal_stop_reason':run['terminal_stop_reason'],'forced_stop_issued':run['forced_stop_issued']},
 'steps':rows,'tests':{'DOC-001':'PASS'},'supporting_logs':[file_hash(path) for path in paths],
}
pathlib.Path(destination).write_text(json.dumps(value,indent=2,sort_keys=True)+'\n')
PY
python3 tests/g008/validate_rehearsal.py "$evidence" --repo-root "$repo_root"
printf 'OSQ: DOC-001 clean-checkout bootstrap build run login APT shutdown rehearsal PASS\n'
