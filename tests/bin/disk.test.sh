#!/usr/bin/env bash
# bin/dev clean deletes what nobody uses and nothing else: idle slots, never one
# in use, and the gateway's own builds in target/debug, never under a running
# build. What it cannot judge it only names. bin/dev down takes the unnamed
# volumes with the containers. Stubbed cargo and docker, real locks.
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
for tool in cargo docker; do
  printf '#!/usr/bin/env bash\necho "%s $*" >> "$CALLS"\n' "$tool" > "$work/tools/$tool"
  chmod +x "$work/tools/$tool"
done
cat >> "$work/tools/docker" <<'STUB'
if [[ $1 == volume ]]; then echo named; printf '%064d\n' 1 2; fi
STUB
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
mkdir -p "$repo/target/"{debug/build,mine,logs}
touch -d '2 hours ago' "$slots/"{idle,held}/lock
exec 5>>"$slots/held/lock"
flock 5

# Whatever build directory and profile the caller works with, these are the
# checkout's own.
CARGO_TARGET_DIR=$repo/target/mine dev clean || fail "clean failed: $(<"$work/out")"
[[ $(ls "$slots/idle") == lock ]] || fail "of the idle slot are left: $(ls "$slots/idle")"
[[ -e $slots/recent/target && -e $slots/held/target ]] || fail 'a recent slot, or one in use, was deleted'
grep -qxF 'cargo clean --quiet --offline -p db-mcp-gateway --profile dev --target-dir target' "$work/calls" || fail "target/debug: $(<"$work/calls")"
[[ -e $repo/target/mine ]] || fail 'a directory nobody asked about was deleted'
grep -qF 'left alone: 2 unnamed Docker volumes' "$work/out" || fail "volumes not named: $(<"$work/out")"
! grep -qE 'docker volume (rm|prune)' "$work/calls" || fail "volumes of any project were deleted: $(<"$work/calls")"
[[ $(tail -1 "$work/out") == 'bin/dev clean: '*' GB free' ]] || fail "no verdict: $(tail -1 "$work/out")"

exec 4>>"$repo/.git/dbmcp-heavy.lock"
flock 4
dev clean --all || fail "clean --all failed: $(<"$work/out")"
[[ ! -e $slots/recent/target && -e $slots/held/target ]] || fail '--all kept a slot nobody runs, or deleted one in use'
! grep -q '^cargo' "$work/calls" || fail 'target/debug was cleaned under a running build'
grep -qF 'kept target/debug' "$work/out" || fail 'the kept build is not named'
rc=0; dev clean everything || rc=$?
[[ $rc == 2 && ! -s $work/calls ]] || fail "an unknown argument exited $rc"

dev down || fail "down failed: $(<"$work/out")"
[[ $(<"$work/calls") == 'docker compose -f docker-compose.dev.yml rm --stop --force --volumes
docker compose -f docker-compose.dev.yml down' ]] || fail "down: $(<"$work/calls")"
echo 'ok: bin/lib/disk.sh'
