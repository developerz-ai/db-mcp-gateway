#!/usr/bin/env bash
# bin/dev clean deletes what nobody uses and nothing else: idle slots, never one
# in use, and the gateway's own builds in target, never under a running build.
# What it cannot judge it only names. bin/dev down takes the unnamed volumes with
# the containers. Stubbed docker, real locks.
set -euo pipefail
cd "$(dirname "$0")/../.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
fail() { printf 'FAIL: %s\n' "$1" >&2; exit 1; }

repo=$work/repo
mkdir -p "$repo/bin" "$work/tools"
cp bin/dev "$repo/bin/"
cp -r bin/lib "$repo/bin/"
git -C "$repo" init -q
cat > "$work/tools/docker" <<'STUB'
#!/usr/bin/env bash
echo "docker $*" >> "$CALLS"
if [[ $1 == volume ]]; then echo named; printf '%064d\n' 1 2; fi
STUB
chmod +x "$work/tools/docker"
dev() {
  : > "$work/calls"
  (cd "$repo" && PATH="$work/tools:$PATH" CALLS="$work/calls" bash bin/dev "$@") > "$work/out" 2>&1
}

dev clean || fail "clean failed in a fresh checkout: $(<"$work/out")"
[[ $(tail -1 "$work/out") == 'bin/dev clean: 0 GB given back, '* ]] || fail "fresh checkout: $(<"$work/out")"

slots=$repo/target/snapshot
for slot in idle recent held; do
  mkdir -p "$slots/$slot/"{tree,target,seed,objects}
  touch "$slots/$slot/lock"
done
own=("$repo/target/debug/incremental" "$repo/target/debug/build/db-mcp-gateway" "$repo/target/release/build/db-mcp-gateway")
mkdir -p "${own[@]}" "$repo/target/"{debug/build/serde,mine/target/debug/build/db-mcp-gateway,logs} "$work/elsewhere/"{tree,target}
ln -s "$work/elsewhere" "$slots/link"
touch -d '2 hours ago' "$slots/"{idle,held}/lock
exec 5>>"$slots/held/lock"
flock 5

# Whatever build directory the caller works with, it is the checkout's.
CARGO_TARGET_DIR=$repo/target/mine/target dev clean || fail "clean failed: $(<"$work/out")"
[[ $(ls "$slots/idle") == lock ]] || fail "of the idle slot are left: $(ls "$slots/idle")"
[[ -e $slots/recent/target && -e $slots/held/target ]] || fail 'a recent slot, or one in use, was deleted'
for dir in "${own[@]}"; do [[ ! -e $dir ]] || fail "own builds stay in ${dir#"$repo"/}"; done
[[ -e $repo/target/debug/build/serde ]] || fail 'the dependencies are gone'
[[ -e $repo/target/mine/target/debug/build/db-mcp-gateway ]] || fail 'a directory nobody asked about was cleaned'
grep -qF 'left alone: 2 unnamed Docker volumes' "$work/out" || fail "volumes not named: $(<"$work/out")"
! grep -qE 'docker volume (rm|prune)' "$work/calls" || fail "volumes of any project were deleted: $(<"$work/calls")"
[[ $(tail -1 "$work/out") == 'bin/dev clean: '*' GB free' ]] || fail "no verdict: $(tail -1 "$work/out")"

exec 4>>"$repo/.git/dbmcp-heavy.lock"
flock 4
mkdir -p "${own[@]}"
dev clean --all || fail "clean --all failed: $(<"$work/out")"
[[ -e $work/elsewhere/tree && -e $work/elsewhere/target ]] || fail 'a link led the deletion out of target/snapshot'
[[ ! -e $slots/recent/target && -e $slots/held/target ]] || fail '--all kept a slot nobody runs, or deleted one in use'
[[ -e ${own[0]} && -e ${own[1]} ]] || fail 'target was cleaned under a running build'
grep -qF "kept the gateway's own builds" "$work/out" || fail 'the kept build is not named'
rc=0; dev clean everything || rc=$?
[[ $rc == 2 && ! -s $work/calls ]] || fail "an unknown argument exited $rc"

dev down || fail "down failed: $(<"$work/out")"
[[ $(<"$work/calls") == 'docker compose -f docker-compose.dev.yml rm --stop --force --volumes
docker compose -f docker-compose.dev.yml down' ]] || fail "down: $(<"$work/calls")"
echo 'ok: bin/lib/disk.sh'
