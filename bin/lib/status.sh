# shellcheck shell=bash
# Sourced by bin/dev (repo root, .env loaded): `bin/dev status [path...]`, the
# one read-only answer to "what is missing, is the stack up, who holds the
# queue, and what do I run for the files I changed".

dev_status() {
  status_missing
  status_stack
  status_queue
  if (( $# > 0 )); then
    printf '\nrun, for %s path(s), before CI runs all of its jobs on the PR:\n' "$#"
    plan_checks "$@" | sed 's/^/  /'
  else
    printf '\n%s files changed in this checkout, other agents'"'"' included. The checks for yours: bin/dev status <path>...\n' \
      "$({ git diff --name-only HEAD; git ls-files --others --exclude-standard; } | wc -l)"
  fi
}

line() { printf '%-9s %s\n' "$1" "$2"; }

# Each tool with what stops working without it and the one command that fixes it.
status_missing() {
  local found=false free
  absent() { found=true; line 'missing' "$1"; }
  rustc --version >/dev/null 2>&1 || absent 'rustc: nothing builds. Install the toolchain rust-toolchain.toml pins (rustup show)'
  cargo clippy --version >/dev/null 2>&1 || absent 'clippy: bin/lint. rustup component add clippy rustfmt'
  command -v cargo-nextest >/dev/null 2>&1 || absent 'cargo-nextest: bin/test falls back to cargo test, bin/test-yugabyte and bin/test-k8s stop. bin/setup'
  command -v cargo-audit >/dev/null 2>&1 || absent "cargo-audit: bin/check reports the audit NOT RUN. bin/setup"
  command -v python3 >/dev/null 2>&1 || absent 'python3: the Claude Code hooks, bin/regen-serial, bin/release. Install it'
  command -v jq >/dev/null 2>&1 || absent 'jq: bin/mcp-call, benchmarks/load_gate.sh. Install it'
  command -v flock >/dev/null 2>&1 || absent 'flock: runs do not queue and share the dev databases. Install util-linux'
  command -v shellcheck >/dev/null 2>&1 || absent 'shellcheck: bin/ edits are not linted. Install it'
  [[ -x website/node_modules/.bin/docusaurus ]] || absent 'website dependencies: bin/check reports the Pages job NOT RUN. cd website && npm ci'
  [[ -e .env ]] || absent '.env: defaults apply. cp .env.example .env'
  # The tests and bin/run read STATE_DB_URL before STATE_DB_PORT.
  if [[ ${STATE_DB_URL:-} =~ ^[a-z]+://([^/?#]*@)?(localhost|127\.0\.0\.1|\[::1]):([0-9]+)([/?#]|$) && ${BASH_REMATCH[3]} != "${STATE_DB_PORT:-5433}" ]]; then
    absent "a state DB on port ${BASH_REMATCH[3]}: STATE_DB_URL names it, STATE_DB_PORT is ${STATE_DB_PORT:-5433}. Make them agree in .env"
  fi
  free=$(df -Pk . | awk 'NR == 2 { print int($4 / 1048576) }')
  if (( free < 15 )); then absent "disk: ${free} GB free, a cold build needs about 5. bin/dev clean"; fi
  if [[ $found == false ]]; then line 'missing' 'nothing'; fi
}

status_stack() {
  local states down
  if ! states=$("${COMPOSE[@]}" ps -a --format '{{.Service}} {{.State}} {{.Health}}' 2>/dev/null); then
    line 'stack' 'Docker is unreachable: only bin/test --unit, bin/lint and bin/snapshot-check work'
    return 0
  fi
  down=$("${COMPOSE[@]}" config --services 2>/dev/null | while read -r service; do
    grep -qE "^$service running (healthy)?\$" <<< "$states" || printf '%s ' "$service"
  done)
  if [[ -z $down ]]; then
    line 'stack' 'healthy'
  else
    line 'stack' "not healthy: ${down% }. bin/dev up, then bin/dev logs <service>"
  fi
}

# Who holds each lock (bin/lib/queue.sh), for how long, how many wait.
status_queue() {
  local dir name lock slot busy='' idle=0
  dir=$(git rev-parse --git-common-dir)
  for name in heavy db; do
    lock=$dir/dbmcp-$name.lock
    if [[ ! -e $lock ]] || flock -n -s "$lock" true 2>/dev/null; then
      line "$name" 'free'
    else
      line "$name" "held $(queue_held_seconds "$lock")s by $(cut -c1-160 "$lock.holder" 2>/dev/null), $(queue_waiters "$lock") waiting"
    fi
  done
  for slot in target/snapshot/*/lock; do
    [[ -d ${slot%/lock}/tree ]] || continue
    if flock -n -s "$slot" true 2>/dev/null; then idle=$((idle + 1)); else busy+=" $(basename "${slot%/lock}")"; fi
  done
  line 'slots' "in use:${busy:- none}; idle: $idle"
  # A `heavy` wrapper of this repository without a child has not been admitted.
  if command -v heavy >/dev/null 2>&1; then
    line 'ledger' "$(ps -eo pid=,ppid=,etimes=,args= | awk '
      { parent[$2] }
      / heavy run .*--label db-mcp-gateway / && !/awk/ { age[$1] = $3 }
      END {
        for (p in age) if (p in parent) running++; else { queued++; if (age[p] > oldest) oldest = age[p] }
        printf "%d running, %d queued", running, queued
        if (queued) printf " (longest %ds)", oldest
      }')"
  fi
}

# The scripts that name <text>: they are what pins it.
naming_tests() {
  grep -lF -- "$1" tests/bin/*.test.sh .github/scripts/test_*.py \
    | sed -E 's/^(.*\.sh)$/bash \1/; s/^(.*\.py)$/python3 -I \1/' || true
}

# The modules of tests/it_db that name file <path> in a string: what ci.yml's
# `changes` looks for, so that a page they read gets them there too.
reading_modules() {
  git grep -lF -e "$1\"" -- tests/it_db | sed -E 's,^tests/it_db/([a-z0-9_]+).*,\1::,' || true
}

# The checks worth running here for these paths, one command a line, cheapest
# first; a path no rule knows gets the full gate. Not a copy of ci.yml's path
# rules: CI also builds the image and checks the MSRV for any change in src/,
# which costs many minutes and seldom says more than clippy did.
plan_checks() {
  local path files rust=false db=false k8s=false yugabyte=false image=false manifest=false guards=false unknown=''
  local -a modules=() first=() last=()
  files=$(printf '%q ' "$@")
  if (( $# > 6 )); then files='<the same paths> '; fi
  for path in "$@"; do
    path=${path#"$PWD"/}
    mapfile -t -O "${#modules[@]}" modules < <(reading_modules "$path")
    case $path in
      tests/it_db/main.rs | tests/common/*) rust=true db=true ;;
      tests/it_db/*.rs) rust=true path=${path#tests/it_db/}; modules+=("${path%%[./]*}::") ;;
      tests/it_k8s/*) rust=true k8s=true ;;
      tests/it_global/*) rust=true last+=("bin/snapshot-check --slot <you> $files-- bin/test --test it_global") ;;
      src/exec/k8s* | src/tools/cluster*) rust=true db=true k8s=true ;;
      src/exec/pg*) rust=true db=true yugabyte=true ;;
      build.rs | Cargo.toml | Cargo.lock | rust-toolchain.toml | third_party/*) rust=true db=true manifest=true ;;
      src | src/* | migrations* | .config/* | config/*) rust=true db=true ;;
      tests/bin/*.test.sh) first+=("bash $path") ;;
      tests/bin/*) unknown+=" $path" ;;
      tests/*.rs | tests/data/* | benchmarks/*.rs) rust=true ;;
      bin/CLAUDE.md) guards=true ;;
      bin/* | .githooks/*)
        first+=("shellcheck -x -S warning $path")
        mapfile -t -O "${#first[@]}" first < <(naming_tests "${path#.}") ;;
      .claude/hooks/*) first+=('python3 -I .claude/hooks/test_hooks.py') ;;
      .github/workflows/*)
        guards=true first+=("actionlint $path")
        mapfile -t -O "${#first[@]}" first < <(naming_tests "${path##*/}") ;;
      .github/scripts/*) first+=('ls .github/scripts/test_*.py | xargs -n1 python3 -I') ;;
      deploy/*) guards=true; first+=('bin/check-deploy') ;;
      docker-compose.dev.yml) guards=true db=true ;;
      Dockerfile | .dockerignore)
        image=true
        mapfile -t -O "${#first[@]}" first < <(naming_tests Dockerfile) ;;
      examples/demo/*) guards=true; first+=('bash tests/bin/demo.test.sh') ;;
      benchmarks/*.sh) first+=("shellcheck -x -S warning $path" 'bash benchmarks/load_gate.test.sh') ;;
      website/*) guards=true; first+=('bash tests/bin/doc-anchors.test.sh' '(cd website && npm run typecheck && npm run build)') ;;
      *.md | .claude/* | .claude-plugin/* | plugins/* | .dz/* | docs/* | .env.example) guards=true ;;
      *) unknown+=" $path" ;;
    esac
  done
  if [[ $rust == true ]]; then
    first=("bin/fmt ${files% }" "bin/snapshot-check --slot <you> --lib $files  (while editing)" "bin/snapshot-check --slot <you> $files  (once, when done)" "${first[@]}")
  elif [[ $guards == true ]]; then
    first+=("bin/snapshot-check --slot <you> $files")
  fi
  first+=('python3 -I .github/scripts/public_tree.py')
  if [[ $db == true ]]; then
    last+=("bin/snapshot-check --slot <you> $files-- bin/test --test it_db <module>::   (any module may reach these; all of them run in bin/check)")
  elif (( ${#modules[@]} > 0 )); then
    last+=("bin/snapshot-check --slot <you> $files-- bin/test --test it_db $(printf '%s\n' "${modules[@]}" | sort -u | tr '\n' ' ')")
  fi
  if [[ $yugabyte == true ]]; then last+=("bin/snapshot-check --slot <you> $files-- bin/test-yugabyte"); fi
  if [[ $k8s == true ]]; then last+=("bin/snapshot-check --slot <you> $files-- bin/test-k8s"); fi
  if [[ $manifest == true ]]; then
    last+=('cargo audit' "bin/snapshot-check --slot <you> $files-- cargo +$(sed -nE 's/^rust-version = "(.*)"$/\1/p' Cargo.toml) check --locked   (the declared minimum; rustup toolchain install it first)")
  fi
  if [[ $image == true ]]; then last+=("bin/snapshot-check --slot <you> $files-- docker build ."); fi
  if [[ -n $unknown ]]; then last+=("bin/check   (no narrower rule for:$unknown)"); fi
  printf '%s\n' "${first[@]}" "${last[@]}" | awk '{ sub(/ +$/, "") } !seen[$0]++'
}
