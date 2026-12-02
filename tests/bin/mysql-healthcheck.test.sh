#!/usr/bin/env bash
# docker-compose.dev.yml: permissions-mysql readiness must mean the configured
# app user can query over TCP. A single `$MYSQL_PASSWORD` is interpolated by
# Compose from the host (unset here), yielding an empty password and an
# unhealthy container; `$$` defers expansion to the container shell.
set -euo pipefail
cd "$(dirname "$0")/../.."

compose_file=docker-compose.dev.yml

fail() { printf 'FAIL: %s\n' "$1" >&2; exit 1; }

# Check the entire healthcheck argv, not substrings: extra shell commands can
# mask mysql's exit status, and password options can expose credentials.
python3 - "$compose_file" <<'PY' || fail "unexpected permissions-mysql healthcheck in $compose_file"
import json
import re
import sys
from pathlib import Path

lines = Path(sys.argv[1]).read_text().splitlines()
start = next(i for i, line in enumerate(lines) if re.match(r"^  permissions-mysql:\s*$", line))
end = next((i for i in range(start + 1, len(lines))
            if re.match(r"^  [a-zA-Z0-9_-]+:\s*$", lines[i])), len(lines))
block = lines[start:end]
line = next(l for l in block if l.lstrip().startswith("test:"))
actual = json.loads(line.split("test:", 1)[1].strip())
expected = [
    "CMD-SHELL",
    'MYSQL_PWD="$$MYSQL_PASSWORD" mysql -h 127.0.0.1 -u "$$MYSQL_USER" '
    '-D "$$MYSQL_DATABASE" -e \'SELECT 1\' >/dev/null 2>&1',
]
if actual != expected:
    sys.exit("healthcheck argv differs from the expected TCP app-user query")
PY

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
