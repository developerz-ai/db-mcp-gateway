#!/usr/bin/env bash
# docker-compose.dev.yml: permissions-mysql readiness must mean the configured
# app user can query over TCP. A single `$MYSQL_PASSWORD` is interpolated by
# Compose from the host (unset here), yielding an empty password and an
# unhealthy container; `$$` defers expansion to the container shell.
set -euo pipefail
cd "$(dirname "$0")/../.."

compose_file=docker-compose.dev.yml

fail() { printf 'FAIL: %s\n' "$1" >&2; exit 1; }

# Extract only the permissions-mysql healthcheck test command, so assertions
# cannot accidentally pass by matching another service's settings.
healthcheck=$(
  python3 - "$compose_file" <<'PY'
import re
import sys
from pathlib import Path

lines = Path(sys.argv[1]).read_text().splitlines()
start = next(i for i, line in enumerate(lines) if re.match(r"^  permissions-mysql:\s*$", line))
end = next((i for i in range(start + 1, len(lines))
            if re.match(r"^  [a-zA-Z0-9_-]+:\s*$", lines[i])), len(lines))
block = lines[start:end]
line = next(l for l in block if l.lstrip().startswith("test:"))
f = line.find('"')
l = line.rfind('"')
if f < 0 or l <= f:
    sys.exit("no quoted healthcheck command")
# The YAML uses JSON-style escaped quotes inside the CMD-SHELL array item.
print(line[f + 1:l].replace('\\"', '"'))
PY
) || fail "cannot read permissions-mysql healthcheck from $compose_file"

[[ -n $healthcheck ]] || fail "empty permissions-mysql healthcheck"

# Readiness over TCP, not the socket-only first-boot init server.
grep -q -- '-h 127.0.0.1' <<<"$healthcheck" || fail "healthcheck does not force TCP (127.0.0.1)"

# Credentials are read from the container's environment at run time ($$), not
# from the host at Compose parse time ($). A literal password is never pinned.
# In YAML, `$$` survives Compose as one literal dollar for the container
# shell. A single `$MYSQL_PASSWORD` is consumed by Compose from the host.
# Match the whole assignment so `$$` cannot satisfy the single-$ pattern.
grep -qF '$MYSQL_PASSWORD' <<<"$healthcheck" \
  || fail 'healthcheck does not reference MYSQL_PASSWORD'
grep -qF 'MYSQL_PWD="$$MYSQL_PASSWORD"' <<<"$healthcheck" \
  || fail 'healthcheck does not defer MYSQL_PASSWORD to the container (use $$)'
grep -qF '$$MYSQL_USER' <<<"$healthcheck" || fail 'healthcheck does not use $$MYSQL_USER'
grep -qF '$$MYSQL_DATABASE' <<<"$healthcheck" || fail 'healthcheck does not use $$MYSQL_DATABASE'
if grep -Eq '(^|[[:space:]])-p([[:space:]]|$)' <<<"$healthcheck"; then
  fail 'healthcheck exposes a password on the CLI via -p'
fi

# A real read query against the configured database; no writes, no output.
grep -qF "SELECT 1" <<<"$healthcheck" || fail 'healthcheck does not run a real query'
grep -qF '>/dev/null 2>&1' <<<"$healthcheck" || fail 'healthcheck does not redirect its output'
grep -Eq '\b(INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|TRUNCATE|REPLACE|GRANT|REVOKE)\b' <<<"$healthcheck" \
  && fail 'healthcheck issues a write or DDL statement'

# Where Compose is available, render the config with a host sentinel. It must
# NOT appear: the container shell resolves the password from its own env.
if command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then
  rendered=$(MYSQL_PASSWORD=host-sentinel docker compose -f "$compose_file" config 2>/dev/null) \
    || fail 'docker compose config failed'
  if grep -q 'host-sentinel' <<<"$rendered"; then
    fail 'host MYSQL_PASSWORD leaked into the rendered config'
  fi
fi

echo 'ok: permissions-mysql healthcheck waits for a TCP app-user query'
