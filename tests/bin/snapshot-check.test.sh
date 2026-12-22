#!/usr/bin/env bash
# bin/snapshot-check: the snapshot is HEAD plus exactly the listed paths (an
# unlisted working-tree edit stays out, a listed deleted file is removed),
# paths resolve from the caller's directory or as absolute paths inside the
# repo, the command runs in the snapshot with its own CARGO_TARGET_DIR, a
# rerun gives a new mtime to exactly the files whose content changed, and a
# path that is outside the repo, ignored or nowhere is a usage error.
# shellcheck disable=SC2015,SC2016  # `fail` exits; quoted text is for another shell
set -euo pipefail
cd "$(dirname "$0")/../.."
work=$(mktemp -d)
trap 'kill $(jobs -p) 2>/dev/null || true; rm -rf "$work"' EXIT

fail() { printf 'FAIL: %s\n' "$1" >&2; exit 1; }

repo=$work/repo
mkdir -p "$repo/bin" "$repo/src/sub" "$work/tools"
cp bin/snapshot-check "$repo/bin/"
cp -r bin/lib "$repo/bin/"
# Like cargo, it leaves a dep-info file naming what it compiled: every .rs file
# but $UNCOMPILED.
cat > "$work/tools/cargo" <<'CARGO'
#!/usr/bin/env bash
{ printf '%s %s\n' "${0##*/}" "$*"; echo "cwd=$PWD target=$CARGO_TARGET_DIR"; } >> "$CALLS"
out=$CARGO_TARGET_DIR/debug/build/db-mcp-gateway/x/out
mkdir -p "$out"
find src tests -name '*.rs' 2> /dev/null | grep -vxF "${UNCOMPILED:-none}" | sed 's/$/:/' > "$out/lib.d"
CARGO
chmod +x "$work/tools/cargo"

git_() { git -C "$repo" -c user.name=t -c user.email=t@example.invalid "$@"; }
git_ init -q
printf 'target/\nsecret.key\n' > "$repo/.gitignore"
for f in mine theirs gone sub/nested; do echo committed > "$repo/src/$f.rs"; done
git_ add -A && git_ commit -qm base
for f in mine theirs sub/nested; do echo edited > "$repo/src/$f.rs"; done
echo fresh > "$repo/src/new.rs"
rm "$repo/src/gone.rs"

snap() {
  : > "$work/calls"
  (cd "$repo/${DIR:-}" && PATH="$work/tools:$PATH" CALLS="$work/calls" DBMCP_NO_QUEUE=1 \
    bash "$repo/bin/snapshot-check" "$@") > "$work/out" 2>&1
}
tree=$repo/target/snapshot/default/tree
index_before=$(sha256sum "$repo/.git/index")
objects_before=$(git_ count-objects)

snap src/mine.rs "$repo/src/new.rs" src/gone.rs || fail "snapshot-check failed: $(<"$work/out")"
[[ $(<"$tree/src/mine.rs") == edited ]] || fail 'listed file not overlaid'
[[ $(<"$tree/src/theirs.rs") == committed ]] || fail "an unlisted edit leaked into the snapshot"
[[ $(<"$tree/src/new.rs") == fresh ]] || fail 'listed untracked file (absolute path) missing'
[[ ! -e $tree/src/gone.rs ]] || fail 'listed deleted file still in the snapshot'
want="cargo clippy --all-targets --all-features -- -D warnings
cwd=$tree target=$repo/target/snapshot/default/target
cargo test --lib --bins --test it_offline --all-features -- --skip promtool
cwd=$tree target=$repo/target/snapshot/default/target"
[[ $(<"$work/calls") == "$want" ]] || fail "unexpected default commands: $(<"$work/calls")"
# The repository's own index and object database belong to whoever commits.
[[ $(sha256sum "$repo/.git/index") == "$index_before" ]] || fail "the repository's index changed"
[[ $(git_ count-objects) == "$objects_before" ]] || fail "objects were written to the repository"

DIR=src snap --slot b sub/nested.rs -- cargo check --lib || fail "relative path from a subdir failed: $(<"$work/out")"
[[ $(<"$repo/target/snapshot/b/tree/src/sub/nested.rs") == edited ]] || fail 'subdir-relative path not resolved'
[[ $(head -1 "$work/calls") == 'cargo check --lib' ]] || fail "custom command not run: $(<"$work/calls")"
[[ $(<"$tree/src/mine.rs") == edited ]] || fail 'another slot touched the default slot'

# Fewer targets only where the paths cannot affect the rest.
ran() { grep '^cargo' "$work/calls"; }
mkdir -p "$repo/tests/it_db" "$repo/tests/common"
echo x > "$repo/tests/it_db/a.rs"; echo x > "$repo/tests/common/env.rs"; echo x > "$repo/README.md"
echo x > "$repo/tests/doc_drift.rs"; echo x > "$repo/tests/deploy_catalogue.rs"
git_ add tests/doc_drift.rs tests/deploy_catalogue.rs && git_ commit -qm guards
snap --slot n tests/it_db/a.rs || fail "group run failed: $(<"$work/out")"
[[ $(ran) == 'cargo clippy --test it_db --test it_offline --all-features -- -D warnings
cargo test --test it_offline --all-features' ]] || fail "one test group: $(ran)"
# Its own tests were compiled, not run: the verdict must not read as if they had.
[[ $(tail -1 "$work/out") == 'bin/snapshot-check: PASSED in '*'NOT RUN, they need the dev stack: the tests of it_db (-- bin/test --test <group> <module>::)'* ]] \
  || fail "the verdict hides the tests that did not run: $(tail -1 "$work/out")"
snap --slot n README.md || fail "doc run failed: $(<"$work/out")"
guarded='cargo test --lib --bins --test it_offline --test deploy_catalogue --test doc_drift --all-features -- --skip promtool'
[[ $(ran) == "$guarded" ]] || fail "docs only: $(ran)"
! tail -1 "$work/out" | grep -qF 'NOT RUN' || fail "nothing was left out: $(tail -1 "$work/out")"
# The drift guards hold the docs against the code: a change to a guard, or to
# either side of one, runs them all.
for wide in tests/doc_drift.rs 'tests/it_db/a.rs tests/common/env.rs' 'tests/it_db/a.rs README.md' 'README.md src/new.rs' src; do
  # shellcheck disable=SC2086
  snap --slot n $wide || fail "'$wide' failed: $(<"$work/out")"
  [[ $(ran) == "cargo clippy --all-targets --all-features -- -D warnings
$guarded" ]] || fail "'$wide' was narrowed: $(ran)"
done
snap --slot n --lib src/new.rs || fail '--lib failed'
[[ $(ran) == 'cargo clippy --lib --bins --all-features -- -D warnings' ]] || fail "--lib: $(ran)"
git_ rm -rq --cached tests && git_ commit -qm no-guards && rm -r "$repo/tests" "$repo/README.md"

# tests/it_*/main.rs is shared: another agent's `mod` line without its file is
# dropped, a listed module gets its line, listed main.rs or not.
mkdir -p "$repo/tests/it_db"
printf '#[path = "../common/mod.rs"]\nmod common;\nmod old;\n' > "$repo/tests/it_db/main.rs"
echo old > "$repo/tests/it_db/old.rs"
git_ add tests && git_ commit -qm it_db
printf '#[path = "../common/mod.rs"]\nmod common;\nmod mine;\nmod old;\nmod theirs;\n' > "$repo/tests/it_db/main.rs"
echo mine > "$repo/tests/it_db/mine.rs"; echo theirs > "$repo/tests/it_db/theirs.rs"
modules() { sed -n 's/^mod //p' "$repo/target/snapshot/n/tree/tests/it_db/main.rs" | sort | tr -d '\n'; }
for paths in tests/it_db/mine.rs 'tests/it_db/mine.rs tests/it_db/main.rs'; do
  # shellcheck disable=SC2086
  snap --slot n $paths -- true || fail "'$paths' failed: $(<"$work/out")"
  [[ $(modules) == 'common;mine;old;' ]] || fail "main.rs for '$paths': $(modules)"
  ! grep -qF "add 'mod" "$work/out" || fail 'asked for a mod line that is there'
done
# Listed with a change of its own, the root is what is graded: a module whose
# line is gone stays out though its file is still there.
sed -i '/^mod old;/d' "$repo/tests/it_db/main.rs"
snap --slot n tests/it_db/main.rs -- true || fail "a listed root failed: $(<"$work/out")"
[[ $(modules) == 'common;' ]] || fail "the removed line came back: $(modules)"
! grep -qF "add 'mod" "$work/out" || fail 'asked for the line that was removed'
echo new > "$repo/tests/it_db/orphan.rs"
snap --slot n tests/it_db/orphan.rs -- true || fail 'orphan module failed'
grep -qF "add 'mod orphan;' to tests/it_db/main.rs" "$work/out" || fail "missing mod line not reported: $(<"$work/out")"
snap --slot n src/new.rs -- true && [[ $(modules) == 'common;old;' ]] || fail 'main.rs changed for a run that lists no test'

# A listed file no target compiled is not a pass.
snap --slot n src/mine.rs || fail "a compiled file was refused: $(<"$work/out")"
export UNCOMPILED=src/new.rs
rc=0; snap --slot n src/mine.rs src/new.rs || rc=$?
[[ $rc == 1 ]] && grep -qxF 'not compiled, so not checked: src/new.rs' "$work/out" || fail "uncompiled file passed (rc=$rc)"
snap --slot n --lib src/new.rs || fail '--lib must only note a file it does not compile'
# Another profile's build of the same slot proves it only while nothing it read
# has changed since: here lib.rs, which then loses the module's line.
other=$repo/target/snapshot/n/target/ci/build/db-mcp-gateway/y/out
mkdir -p "$other" "$repo/tests/common"
echo shared > "$repo/tests/common/shared.rs"; echo 'mod new;' > "$repo/src/lib.rs"
snap --slot n src/new.rs src/lib.rs tests -- true || fail "$(<"$work/out")"
printf 'lib.rmeta: src/lib.rs src/new.rs\n\nsrc/lib.rs:\nsrc/new.rs:\n' > "$other/lib.d"
snap --slot n src/new.rs src/lib.rs tests || fail "a file another profile compiled was refused: $(<"$work/out")"
sleep 0.05; : > "$repo/src/lib.rs"
rc=0; snap --slot n src/new.rs src/lib.rs tests || rc=$?
[[ $rc == 1 ]] && grep -qxF 'not compiled, so not checked: src/new.rs' "$work/out" || fail "an old build proved a file nothing compiles now (rc=$rc)"
# A `#[path]` module is spelled through its includer.
export UNCOMPILED=tests/common/shared.rs
printf 'it_db: tests/it_db/../common/shared.rs\n\ntests/it_db/../common/shared.rs:\n' > "$other/it_db.d"
snap --slot n tests/common/shared.rs tests/it_db || fail "a file compiled through its includer was refused: $(<"$work/out")"
unset UNCOMPILED; rm "$repo/src/lib.rs"
git_ rm -rq --cached tests && git_ commit -qm no-tests && rm -r "$repo/tests"

# A new slot takes finished dependency units from another build directory, and
# nothing else: not an unfinished unit, not the gateway's own crate.
unit() { mkdir -p "$1/$2/fingerprint" "$1/$2/out"; echo "$2" > "$1/$2/out/lib"; }
donor=$repo/target/debug/build
unit "$donor" serde/aaa; echo '{}' > "$donor/serde/aaa/fingerprint/lib-serde.json"
unit "$donor" half/bbb
unit "$donor" db-mcp-gateway/ccc; echo '{}' > "$donor/db-mcp-gateway/ccc/fingerprint/lib.json"
snap --slot seeded src/new.rs -- true || fail "seeding failed: $(<"$work/out")"
grep -qF 'copying 1 compiled dependencies from target' "$work/out" || fail "seed not announced: $(<"$work/out")"
[[ $(cd "$repo/target/snapshot/seeded/target/debug/build" && echo */*) == serde/aaa ]] || fail 'wrong units seeded'
snap --slot seeded src/new.rs -- true && ! grep -qF copying "$work/out" || fail 'an existing slot was seeded again'

# A slot unused for two days is deleted, unless a run holds it.
snap --slot old src/new.rs -- true && snap --slot held src/new.rs -- true
touch -d '3 days ago' "$repo/target/snapshot/"{old,held}/lock
exec 5>>"$repo/target/snapshot/held/lock"
touch -d '3 days ago' "$repo/target/snapshot/held/lock"
flock 5
snap src/mine.rs -- true || fail "pruning run failed: $(<"$work/out")"
exec 5>&-
[[ ! -e $repo/target/snapshot/old/tree && ! -e $repo/target/snapshot/old/target ]] || fail 'the old slot was kept'
[[ -e $repo/target/snapshot/held/tree && -e $repo/target/snapshot/seeded/tree ]] || fail 'a slot in use, or a recent one, was deleted'
# A nearly full disk shortens that to an hour.
touch -d '2 hours ago' "$repo/target/snapshot/seeded/lock"
snap src/mine.rs -- true && [[ -e $repo/target/snapshot/seeded/tree ]] || fail 'a slot used today was deleted with disk to spare'
printf '#!/usr/bin/env bash\necho header\necho "/dev/x 100 90 1048576 90%% /"\n' > "$work/tools/df"
chmod +x "$work/tools/df"
touch -d '2 hours ago' "$repo/target/snapshot/seeded/lock"
snap src/mine.rs -- true && [[ ! -e $repo/target/snapshot/seeded/tree ]] || fail 'an idle slot survived a full disk'
rm "$work/tools/df"
rm -rf "$repo/target/debug" "$repo/target/snapshot/held"

# The dev stack a command in the slot reaches is the checkout's, and the shared
# compile queue is not taken for a private build directory.
snap --slot env src/new.rs -- sh -c 'echo "$COMPOSE_PROJECT_NAME|$DBMCP_COMPOSE_FILE|$DBMCP_QUEUE_HELD|$DBMCP_SNAPSHOT_SLOT"' || fail 'env run failed'
[[ $(tail -1 "$work/out") == "repo|$repo/docker-compose.dev.yml| heavy|env" ]] || fail "slot environment: $(tail -1 "$work/out")"

# The slot is taken before the ledger, so a run waiting for its slot reserves
# nothing; the run under `heavy` does not wait for its own lock.
cat > "$work/tools/heavy" <<'HEAVY'
#!/usr/bin/env bash
while [[ $1 == --* ]]; do shift 2; done
echo heavy >> "$CALLS"
"$@"
HEAVY
chmod +x "$work/tools/heavy"
queued_snap() {
  (cd "$repo" && env -u DBMCP_IN_HEAVY -u DBMCP_NO_QUEUE PATH="$work/tools:$PATH" CALLS="$work/calls" \
    timeout 20 bash bin/snapshot-check --slot q src/new.rs -- "$@")
}
: > "$work/calls"
queued_snap sh -c 'touch ../started; while [ ! -e ../go ]; do sleep 0.05; done' > /dev/null 2>&1 &
for _ in $(seq 200); do [[ -e $repo/target/snapshot/q/started ]] && break; sleep 0.05; done
queued_snap true > /dev/null 2> "$work/second.err" &
second=$!
for _ in $(seq 200); do [[ -s $work/second.err ]] && break; sleep 0.05; done
grep -qF "slot 'q' is in use" "$work/second.err" || fail 'the second run did not say it waits for the slot'
[[ $(grep -c heavy "$work/calls") == 1 ]] || fail 'a run waiting for its slot already took a ledger place'
touch "$repo/target/snapshot/q/go"
wait "$second" || fail 'the waiting run never finished'
wait
rm "$work/tools/heavy"

# cargo compares mtimes with its last build, so a rerun must date exactly the
# files whose content changed. Every working-tree file here is OLDER than the
# last build: keeping its mtime would leave the change uncompiled and pass.
find "$repo/src" -type f -exec touch -d '1 hour ago' {} +
stamp() { find "$tree" -type f -exec touch -d '10 minutes ago' {} +; touch -d '5 minutes ago' "$work/last-build"; }
rewritten() { (cd "$tree" && find . -type f -newer "$work/last-build" | sort); }
stamp
snap src/mine.rs src/new.rs src/gone.rs -- true || fail "rerun failed: $(<"$work/out")"
snap src/mine.rs src/new.rs src/gone.rs -- true || fail "rerun failed: $(<"$work/out")"
touch "$work/last-build"
snap src/mine.rs src/new.rs src/gone.rs -- true || fail "rerun failed: $(<"$work/out")"
[[ -z $(rewritten) ]] || fail "an unchanged rerun rewrote: $(rewritten)"
sleep 0.05
snap src/mine.rs src/new.rs src/gone.rs src/theirs.rs -- true || fail "adding a file failed: $(<"$work/out")"
[[ $(rewritten) == ./src/theirs.rs && $(<"$tree/src/theirs.rs") == edited ]] \
  || fail "newly listed old file must look new to cargo, got: $(rewritten)"
touch "$work/last-build"; sleep 0.05
snap src/new.rs src/gone.rs src/theirs.rs -- true || fail "dropping a file failed: $(<"$work/out")"
[[ $(rewritten) == ./src/mine.rs && $(<"$tree/src/mine.rs") == committed ]] \
  || fail "a file no longer listed must go back to HEAD and look new, got: $(rewritten)"
snap src/mine.rs -- true || fail "dropping new and deleted files failed: $(<"$work/out")"
[[ ! -e $tree/src/new.rs && -e $tree/src/gone.rs ]] || fail 'the tree kept an earlier listing'

# What a command left behind, ignored files included, is gone on the next run;
# a directory stands for everything changed under it.
snap src -- sh -c 'mkdir -p target/x && echo x > target/x/f && echo x > stray.rs && echo x > src/mine.rs' \
  || fail "directory failed: $(<"$work/out")"
[[ -e $tree/stray.rs && -e $tree/src/new.rs && $(<"$tree/src/theirs.rs") == edited ]] || fail 'directory not overlaid'
snap src/mine.rs -- true || fail "cleanup run failed: $(<"$work/out")"
[[ ! -e $tree/stray.rs && ! -e $tree/target && $(<"$tree/src/mine.rs") == edited ]] || fail 'leftovers survived'
[[ -e $repo/src/new.rs && $(<"$repo/src/theirs.rs") == edited ]] || fail 'the working tree was touched'

echo k > "$repo/secret.key"
for bad in '../outside.rs' '/etc/passwd' 'src/../../x.rs' src/typo.rs secret.key; do
  rc=0; snap "$bad" || rc=$?
  [[ $rc == 2 && ! -s $work/calls ]] || fail "'$bad' exited $rc or ran cargo"
done
# A symlinked directory would carry a listed path outside the repository: a
# link committed in HEAD, and one only in the working tree.
mkdir -p "$work/outside"
echo victim > "$work/outside/x.rs"
ln -s "$work/outside" "$repo/escape"
ln -s "$work/outside" "$repo/head-escape"
git_ add escape head-escape && git_ commit -qm link
ln -s "$work/outside" "$repo/local-escape"
for bad in escape/x.rs escape/new.rs local-escape/x.rs; do
  rc=0; snap "$bad" || rc=$?
  [[ $rc == 2 && ! -s $work/calls ]] || fail "'$bad' under a symlinked directory exited $rc or ran cargo"
done
# A link only in HEAD, a real directory in the working tree: replaced.
rm "$repo/head-escape" && mkdir "$repo/head-escape" && echo mine > "$repo/head-escape/x.rs"
snap head-escape/x.rs -- true || fail "replacing a committed directory link failed: $(<"$work/out")"
[[ ! -L $tree/head-escape && $(<"$tree/head-escape/x.rs") == mine ]] || fail 'committed directory link not replaced'
# The listed file itself a link in HEAD: replaced, never written through.
ln -s "$work/outside/x.rs" "$repo/src/link.rs"
git_ add src/link.rs && git_ commit -qm file-link
rm "$repo/src/link.rs" && echo mine > "$repo/src/link.rs"
snap --slot c src/link.rs -- true || fail "overlaying a committed link failed: $(<"$work/out")"
[[ $(<"$work/outside/x.rs") == victim && ! -e $work/outside/new.rs ]] || fail 'a link carried a write outside the snapshot'

for usage in '' '-- cargo check' '--slot' '--slot a/b x.rs' '--slot .. x.rs' 'x.rs --'; do
  rc=0
  # shellcheck disable=SC2086
  snap $usage || rc=$?
  [[ $rc == 2 && ! -s $work/calls ]] || fail "usage '$usage' exited $rc"
done

echo 'ok: bin/snapshot-check'
