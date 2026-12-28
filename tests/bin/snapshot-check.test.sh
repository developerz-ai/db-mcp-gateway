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
# Asked for JSON, it names two artifacts, with the dep-info of what it compiled
# beside each: every .rs file but $UNCOMPILED, a shared module through its includer.
cat > "$work/tools/cargo" <<'CARGO'
#!/usr/bin/env bash
if [[ " $* " != *' --message-format=json '* ]]; then
  { printf '%s %s\n' "${0##*/}" "$*"; echo "cwd=$PWD target=$CARGO_TARGET_DIR"; } >> "$CALLS"
  exit
fi
args=$*
[[ $(grep '^cargo clippy' "$CALLS" | tail -1) == "cargo ${args/--message-format=json /}" ]] || exit 9
out=$CARGO_TARGET_DIR/debug/build/db-mcp-gateway/x/out
mkdir -p "$out"
{ echo "$out/libx-1a.rmeta: src/lib.rs"; echo
  find src tests -name '*.rs' 2> /dev/null | grep -vxF "${UNCOMPILED:-none}" | sed 's/$/:/; s,^tests/common/,tests/it_db/../common/,'; } > "$out/x-1a.d"
printf 'build_script_build: build.rs\n\nbuild.rs:\n' > "$out/build_script_build.d"
printf '{"reason":"compiler-artifact","package_id":"registry+https://x#serde","filenames":["/nowhere/libserde.rmeta"],"fresh":true}\n'
printf '{"reason":"compiler-artifact","package_id":"path+file://%s#0.1.0","target":{"name":"x"},"filenames":["%s"],"executable":null,"fresh":true}\n' "$PWD" "$out/libx-1a.rmeta" "$PWD" "$out/build_script_build"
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
mkdir -p "$repo/plugins"; echo '{}' > "$repo/plugins/plugin.json"
snap --slot n plugins/plugin.json || fail "plugin run failed: $(<"$work/out")"
[[ $(ran) == "$guarded" ]] || fail "the plugin is not compiled: $(ran)"
rm -r "$repo/plugins"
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

# tests/it_*/main.rs is shared. A listed new module brings its own line and
# nothing else of the checkout's, which may use a module that is not here.
mkdir -p "$repo/tests/it_db" "$repo/tests/common"
printf '#[path = "../common/mod.rs"]\nmod common;\n\nmod moved;\nmod old;\n' > "$repo/tests/it_db/main.rs"
for f in it_db/old it_db/moved common/mod; do echo "$f" > "$repo/tests/$f.rs"; done
git_ add tests && git_ commit -qm it_db
shared=$repo/target/snapshot/n/tree/tests
cat > "$repo/tests/it_db/main.rs" <<'ROOT'
#[path = "../common/mod.rs"]
mod common;
#[path = "../common/extra.rs"]
mod extra;
mod helper;

// Not on every platform.
#[cfg(unix)]
pub(crate) mod mine;
mod moved;
mod nested;
use helper::setup;
ROOT
mkdir "$repo/tests/it_db/nested" "$repo/tests/it_db/moved"
mv "$repo/tests/it_db/moved.rs" "$repo/tests/it_db/moved/mod.rs"
for f in it_db/mine it_db/nested/mod it_db/helper common/extra; do echo "$f" > "$repo/tests/$f.rs"; done
snap --slot n tests/it_db/mine.rs tests/it_db/nested tests/it_db/moved.rs tests/it_db/moved || fail "new modules failed: $(<"$work/out")"
diff - "$shared/it_db/main.rs" <<'ROOT' || fail "main.rs is not HEAD's and the listed modules' lines"
#[path = "../common/mod.rs"]
mod common;

mod moved;
mod old;
// Not on every platform.
#[cfg(unix)]
pub(crate) mod mine;
mod nested;
ROOT
[[ $(<"$shared/it_db/mine.rs") == it_db/mine && ! -e $shared/it_db/helper.rs ]] || fail 'not HEAD and the listed modules'
snap --slot n src/new.rs tests/it_db/old.rs -- true && git_ show HEAD:tests/it_db/main.rs | cmp - "$shared/it_db/main.rs" \
  || fail 'main.rs changed for a run that adds no module'
# Listed, it is the checkout's as it is, lines taken out included; a module
# another agent is adding is there but empty, however it is declared.
for paths in 'tests/it_db/mine.rs tests/it_db/main.rs' tests/it_db/main.rs; do
  # shellcheck disable=SC2086
  snap --slot n $paths || fail "'$paths' failed: $(<"$work/out")"
  cmp "$repo/tests/it_db/main.rs" "$shared/it_db/main.rs" || fail "'$paths': main.rs is not the checkout's"
  for f in it_db/helper it_db/nested/mod common/extra; do
    [[ -e $shared/$f.rs && ! -s $shared/$f.rs ]] || fail "'$paths': $f.rs is not an empty file"
  done
  grep -q '^snapshot-check: empty here, being added by others and not listed: tests/common/extra.rs tests/it_db/helper.rs ' "$work/out" \
    || fail "the empty files are not named: $(<"$work/out")"
done

# A listed file no target compiled is not a pass, listed itself or in a directory.
snap --slot n src/mine.rs tests/common/extra.rs || fail "a compiled file was refused: $(<"$work/out")"
export UNCOMPILED=src/new.rs
touch "$repo/build.rs"
snap --slot n build.rs || fail "a build script was refused: $(<"$work/out")"
rm "$repo/build.rs"
for paths in 'src/mine.rs src/new.rs' src; do
  # shellcheck disable=SC2086
  rc=0; snap --slot n $paths || rc=$?
  [[ $rc == 1 ]] && grep -qxF 'not compiled, so not checked: src/new.rs' "$work/out" || fail "'$paths': uncompiled file passed (rc=$rc)"
done
snap --slot n --lib src/new.rs || fail '--lib must only note a file it does not compile'
grep -qxF 'not compiled, so not checked: src/new.rs' "$work/out" || fail '--lib does not note it'
# What an earlier build of the slot left, for another profile or a target that is
# gone since, proves nothing: only the dep-info of what cargo names as this run's,
# not another one beside it.
for old in x/out/gone.d x/out/x-2b.d x/out/libx-1a.d y/out/x-1a.d; do
  old=$repo/target/snapshot/n/target/debug/build/db-mcp-gateway/$old
  mkdir -p "${old%/*}"
  printf 'gone.rmeta: src/new.rs\n\nsrc/new.rs:\n' > "$old"
done
rc=0; snap --slot n src/new.rs || rc=$?
[[ $rc == 1 ]] || fail "an old build proved a file nothing compiles now (rc=$rc)"
unset UNCOMPILED
git_ rm -rq --cached tests && git_ commit -qm no-tests && rm -r "$repo/tests"

# A new slot takes finished dependency units from another build directory, and
# nothing else: not an unfinished unit, not the gateway's own crate. A library
# rustc made is the donor's file, on the disk once; whatever a build script wrote
# is the slot's own, so that it can write there again.
unit() { mkdir -p "$1/$2/fingerprint" "$1/$2/out"; echo "$2" | tee "$1/$2/out/"{lib.rlib,lib.rmeta,lib.so} > "$1/$2/out/lib.d"; }
donor=$repo/target/debug/build
unit "$donor" serde/aaa; echo '{}' > "$donor/serde/aaa/fingerprint/lib-serde.json"
unit "$donor" serde/run; echo '{}' > "$donor/serde/run/fingerprint/run-build-script-build-script-build.json"
unit "$donor" half/bbb
unit "$donor" db-mcp-gateway/ccc; echo '{}' > "$donor/db-mcp-gateway/ccc/fingerprint/lib.json"
snap --slot seeded src/new.rs -- true || fail "seeding failed: $(<"$work/out")"
grep -qF 'taking 2 compiled dependencies from target' "$work/out" || fail "seed not announced: $(<"$work/out")"
seeded=$repo/target/snapshot/seeded/target/debug/build
[[ $(cd "$seeded" && echo */*) == 'serde/aaa serde/run' ]] || fail 'wrong units seeded'
diff -r "$donor/serde" "$seeded/serde" || fail 'what was seeded is not what the donor has'
for f in lib.rlib lib.rmeta; do
  [[ $seeded/serde/aaa/out/$f -ef $donor/serde/aaa/out/$f ]] || fail "$f was copied, not linked"
done
for f in "$seeded"/serde/run/out/* "$seeded"/serde/aaa/out/lib.{so,d}; do
  echo again >> "$f"
  ! grep -q again "$donor/${f#"$seeded/"}" || fail "writing to ${f#"$seeded/"} changed the donor"
done
snap --slot seeded src/new.rs -- true && ! grep -qF 'new slot' "$work/out" || fail 'an existing slot was seeded again'

# Another dependency set, profile or compiler renames every target of the
# gateway: what was built under the old names goes, in every profile, and what is
# built after that stays.
printf '#!/usr/bin/env bash\necho "${COMPILER:-rustc 1}"\n' > "$work/tools/rustc"
chmod +x "$work/tools/rustc"
echo old > "$repo/Cargo.lock"
mkdir -p "$repo/.cargo"; echo old > "$repo/.cargo/config.toml"
own=("$seeded/db-mcp-gateway" "${seeded%/build}/incremental" "$repo/target/snapshot/seeded/target/release/build/db-mcp-gateway")
seeded_run() {
  mkdir -p "${own[@]}"
  snap --slot seeded Cargo.lock .cargo -- sh -c 'echo "debug=$CARGO_PROFILE_DEV_DEBUG"' || fail "run failed: $(<"$work/out")"
}
goes() { local dir; for dir in "${own[@]}"; do [[ ! -e $dir ]] || fail "$1: old builds stay in ${dir#"$repo"/}"; done; [[ -e $seeded/serde/aaa ]] || fail "$1: dependencies are gone"; }
stays() { seeded_run; [[ -e ${own[0]} && -e ${own[2]} ]] || fail "$1: the builds of this very set were deleted"; }
seeded_run; goes 'the first record'; stays 'the first record'
[[ $(tail -1 "$work/out") == debug=false ]] || fail "a slot builds debug info: $(tail -1 "$work/out")"
echo new > "$repo/Cargo.lock"; seeded_run; goes 'new dependencies'; stays 'new dependencies'
echo new > "$repo/.cargo/config.toml"; seeded_run; goes 'a new cargo configuration'; stays 'a new cargo configuration'
COMPILER='rustc 2' seeded_run; goes 'another compiler'; seeded_run; goes 'the first compiler again'
printf '#!/usr/bin/env bash\necho mine\n' > "$work/tools/my-rustc"
chmod +x "$work/tools/my-rustc"
RUSTC=my-rustc seeded_run; goes 'the compiler RUSTC names'; seeded_run; goes 'the default compiler again'
CARGO_PROFILE_DEV_DEBUG=full seeded_run; goes 'another debug setting'
[[ $(tail -1 "$work/out") == debug=full ]] || fail "the caller's debug setting is ignored: $(tail -1 "$work/out")"
seeded_run; stays 'the default debug setting again'
CARGO_PROFILE_DEV_OPT_LEVEL=2 seeded_run; goes 'another optimization level'
rm -r "$repo/Cargo.lock" "$repo/.cargo"

# A slot unused for six hours is deleted, unless a run holds it.
snap --slot old src/new.rs -- true && snap --slot held src/new.rs -- true
touch -d '7 hours ago' "$repo/target/snapshot/"{old,held}/lock
exec 5>>"$repo/target/snapshot/held/lock"
touch -d '7 hours ago' "$repo/target/snapshot/held/lock"
flock 5
snap src/mine.rs -- true || fail "pruning run failed: $(<"$work/out")"
exec 5>&-
[[ ! -e $repo/target/snapshot/old/tree && ! -e $repo/target/snapshot/old/target ]] || fail 'the old slot was kept'
[[ -e $repo/target/snapshot/held/tree && -e $repo/target/snapshot/seeded/tree ]] || fail 'a slot in use, or a recent one, was deleted'
# A nearly full disk shortens that to an hour.
touch -d '2 hours ago' "$repo/target/snapshot/seeded/lock"
# target/ may be a disk of its own: that one counts.
disk() {
  printf '#!/usr/bin/env bash\ngb=99; [[ ${!#} != */target/snapshot ]] || gb=%s\necho header\necho "/dev/x 100 90 $((gb * 1048576)) 90%% /"\n' "$1" > "$work/tools/df"
  chmod +x "$work/tools/df"
}
disk 41
snap src/mine.rs -- true && [[ -e $repo/target/snapshot/seeded/tree ]] || fail 'a slot used today was deleted with disk to spare'
disk 39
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
  (cd "$repo" && env -u DBMCP_IN_HEAVY -u DBMCP_NO_QUEUE PATH="${first_on_path:+$first_on_path:}$work/tools:$PATH" CALLS="$work/calls" \
    timeout 20 bash bin/snapshot-check --slot q src/new.rs -- "$@")
}
: > "$work/calls"
queued_snap sh -c 'touch ../started; while [ ! -e ../go ]; do sleep 0.05; done' > /dev/null 2>&1 &
for _ in $(seq 200); do [[ -e $repo/target/snapshot/q/started ]] && break; sleep 0.05; done
# This one has no working setpriv: it takes its turn all the same.
mkdir "$work/no-setpriv"
printf '#!/usr/bin/env bash\nexit 1\n' > "$work/no-setpriv/setpriv"
chmod +x "$work/no-setpriv/setpriv"
first_on_path=$work/no-setpriv queued_snap true > /dev/null 2> "$work/second.err" &
second=$!
for _ in $(seq 200); do [[ -s $work/second.err ]] && break; sleep 0.05; done
grep -qF "slot 'q' is in use" "$work/second.err" || fail 'the second run did not say it waits for the slot'
[[ $(grep -c heavy "$work/calls") == 1 ]] || fail 'a run waiting for its slot already took a ledger place'
# One stopped while it waits leaves nobody in that queue.
(cd "$repo" && exec env PATH="$work/tools:$PATH" bash bin/snapshot-check --slot q src/new.rs -- true) > /dev/null 2> "$work/third.err" &
third=$!
# shellcheck source=bin/lib/queue.sh
slot_waiters() { (. bin/lib/queue.sh && queue_waiters "$repo/target/snapshot/q/lock"); }
for _ in $(seq 200); do [[ $(slot_waiters) == 2 ]] && break; sleep 0.05; done
[[ $(slot_waiters) == 2 ]] || fail "the third run never queued: $(<"$work/third.err")"
kill -TERM "$third"; wait "$third" 2> /dev/null || true
for _ in $(seq 40); do [[ $(slot_waiters) == 1 ]] && break; sleep 0.05; done
[[ $(slot_waiters) == 1 ]] || fail 'a stopped run still waits for the slot'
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
# A typo is refused at once: not after a turn in the queue, so without a slot.
snap --slot typo src/typo.rs || true
grep -qF "'src/typo.rs' is neither in the working tree nor in HEAD" "$work/out" && [[ ! -e $repo/target/snapshot/typo ]] \
  || fail "a typo waited for a slot: $(<"$work/out")"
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

# The options in any order, before or after the paths.
snap --lib src/mine.rs --slot order || fail "options after a path failed: $(<"$work/out")"
[[ $(ran) == 'cargo clippy --lib --bins --all-features -- -D warnings' && -d $repo/target/snapshot/order/tree ]] || fail "an option was not read: $(ran)"

for usage in '' '-- cargo check' '--slot' '--slot a/b x.rs' '--slot .. x.rs' 'x.rs --' '--bogus x.rs'; do
  rc=0
  # shellcheck disable=SC2086
  snap $usage || rc=$?
  [[ $rc == 2 && ! -s $work/calls ]] || fail "usage '$usage' exited $rc"
done

echo 'ok: bin/snapshot-check'
