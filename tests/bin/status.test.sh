#!/usr/bin/env bash
# bin/dev status: read-only, names what is missing with its remedy, the holder
# of a busy lock, and the checks a changed path needs. A path no rule knows
# must fall back to the full gate, never to nothing; one that only a CI job
# outside the gate can check must get that job's own command.
set -euo pipefail
cd "$(dirname "$0")/../.."
root=$PWD
work=$(mktemp -d)
trap 'kill $(jobs -p) 2>/dev/null || true; rm -rf "$work"' EXIT

fail() { printf 'FAIL: %s\n' "$1" >&2; exit 1; }

# shellcheck source=bin/lib/status.sh
. bin/lib/status.sh
plan() { plan_checks "$@" > "$work/plan"; }
planned() { grep -qF -- "$1" "$work/plan" || fail "plan lacks '$1': $(<"$work/plan")"; }
not_planned() { ! grep -qF -- "$1" "$work/plan" || fail "plan has '$1': $(<"$work/plan")"; }

plan src/exec/registry.rs
planned 'bin/snapshot-check --slot <you> --lib src/exec/registry.rs'
planned 'bin/snapshot-check --slot <you> src/exec/registry.rs'
planned 'bin/test --test it_db <module>::'
not_planned 'bin/test-k8s'
# Never the command that rewrites every agent's changed files.
planned 'bin/fmt src/exec/registry.rs'
not_planned 'bin/fmt --changed'
plan "$root/tests/it_db/explain_e2e.rs" tests/it_db/cli_doctor.rs
planned 'bin/test --test it_db cli_doctor:: explain_e2e::'
not_planned '<module>'
plan tests/it_db/explain_e2e.rs tests/common/env.rs
planned '<module>::'
plan src/exec/k8s/client.rs && planned 'bin/test-k8s'
plan bin/lint && planned 'bash tests/bin/lint.test.sh' && planned 'shellcheck -x -S warning bin/lint'
not_planned 'snapshot-check'
plan CLAUDE.md && planned 'bin/snapshot-check --slot <you> CLAUDE.md'
# A page a database test reads needs that test, as in ci.yml.
plan website/docs/deployment/operations.md && planned 'bin/snapshot-check --slot <you> website/docs/deployment/operations.md -- bin/test --test it_db audit_role_split_real_db::'
plan website/docs/deployment/kubernetes.md && not_planned 'it_db'
plan .claude-plugin/marketplace.json plugins/x/plugin.json && not_planned 'bin/check' && not_planned '--lib'
plan src/exec/pg/advice/mod.rs && planned 'bin/test-yugabyte'
plan tests/doc_drift.rs && planned 'bin/snapshot-check --slot <you> tests/doc_drift.rs'
plan tests/it_global/json_logging.rs && planned 'bin/test --test it_global'
# What bin/check never does must not be delegated to it.
for image in Dockerfile .dockerignore; do
  plan "$image" && planned "bin/snapshot-check --slot <you> $image -- docker build ." && not_planned 'bin/check '
done
planned 'python3 -I .github/scripts/test_ci_workflow.py'
plan .github/workflows/ci.yml
for want in 'actionlint .github/workflows/ci.yml' 'python3 -I .github/scripts/test_ci_workflow.py' 'bash tests/bin/ci-steps.test.sh' \
  'bash tests/bin/check.test.sh' 'bin/snapshot-check --slot <you> .github/workflows/ci.yml'; do
  planned "$want"
done
plan .github/workflows/pages.yml && planned 'bash tests/bin/pages-workflow.test.sh'
plan Cargo.lock && planned 'cargo audit' && planned "cargo +$(sed -n 's/^rust-version = "\(.*\)"$/\1/p' Cargo.toml) check --locked"
plan examples/demo/docker-compose.yml && planned 'bash tests/bin/demo.test.sh'
plan benchmarks/load_gate.sh && planned 'bash benchmarks/load_gate.test.sh'
plan some/new/thing.xyz && planned 'bin/check   (no narrower rule for: some/new/thing.xyz)'
# Whatever is tracked gets a check beyond the public-tree scan.
while IFS= read -r file; do
  plan "$file"
  (( $(wc -l < "$work/plan") > 1 )) || fail "no check planned for $file"
done < <(git ls-files | awk -F/ '{ ext = $NF; sub(/.*\./, "", ext); kind = $1 "/" (NF > 2 ? $2 : "") "/" ext } !seen[kind]++')

# The report itself, on a fixture with stub tools and a held lock.
repo=$work/repo
mkdir -p "$repo/bin" "$work/tools"
cp bin/dev "$repo/bin/"
cp -r bin/lib "$repo/bin/"
git init -q "$repo"
git -C "$repo" -c user.name=t -c user.email=t@example.invalid commit -q --allow-empty -m base
cat > "$work/tools/docker" <<'STUB'
#!/usr/bin/env bash
case "$*" in
  *' config --services') printf 'state-db\ntarget-db\n' ;;
  *' ps -a '*) printf 'state-db running healthy\ntarget-db running unhealthy\n' ;;
esac
STUB
printf '#!/usr/bin/env bash\nexit 1\n' > "$work/tools/rustc"
printf '#!/usr/bin/env bash\necho header\necho "/dev/x 100 90 1048576 90%% /"\n' > "$work/tools/df"
printf '#!/usr/bin/env bash\nexit 0\n' > "$work/tools/cargo"
chmod +x "$work/tools/"*
(cd "$repo" && . bin/lib/queue.sh && unset DBMCP_QUEUE_HELD DBMCP_NO_QUEUE && queue_lock heavy 'bin/test --unit' && touch "$work/held" && sleep 30) &
for _ in $(seq 100); do [[ -e $work/held ]] && break; sleep 0.05; done
before=$(git -C "$repo" status --porcelain)
(cd "$repo" && PATH="$work/tools:$PATH" STATE_DB_URL='postgres://localhost:5999/g?user=g' STATE_DB_PORT=5433 bin/dev status src/x.rs) > "$work/out" 2>&1 \
  || fail "bin/dev status failed: $(<"$work/out")"
for want in 'missing   rustc: ' 'missing   a state DB on port 5999' 'stack     not healthy: target-db. bin/dev up' \
  "s by pid $$: bin/test --unit, 0 waiting" 'db        free' 'bin/snapshot-check --slot <you> src/x.rs'; do
  grep -qF -- "$want" "$work/out" || fail "status lacks '$want': $(<"$work/out")"
done
# Its remedies are safe beside a running check: a slot in use is not deleted.
grep -qF 'missing   disk: 1 GB free' "$work/out" && ! grep -qF 'rm -rf' "$work/out" || fail "the remedy for a full disk: $(<"$work/out")"
# A user called localhost, whose password is a number, is no local database.
(cd "$repo" && PATH="$work/tools:$PATH" STATE_DB_URL=postgres://localhost:5999@db.example.invalid/g STATE_DB_PORT=5433 bin/dev status) > "$work/remote" 2>&1 \
  || fail "bin/dev status failed: $(<"$work/remote")"
! grep -qF 5999 "$work/remote" || fail "a remote database reads as a local one: $(<"$work/remote")"
! grep -qF 'postgres://' "$work/out" || fail 'status printed a connection string'
[[ $(git -C "$repo" status --porcelain) == "$before" ]] || fail 'status changed the checkout'

echo 'ok: bin/dev status'
