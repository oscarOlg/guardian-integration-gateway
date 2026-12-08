#!/usr/bin/env bash
# The terminal session recorded for docs/demo (see docs/demo/README.md).
set -uo pipefail
cd "$(dirname "$0")/.."
run() { printf '\n\033[1;32m$\033[0m \033[1m%s\033[0m\n' "$*"; sleep 0.8; eval "$@"; sleep 1.2; }

run "git log --oneline -1 && docker --version"
run "docker compose down -v --remove-orphans 2>/dev/null; ./scripts/init-secrets.sh"
run "docker compose --progress plain up -d --no-build"
run "sleep 4; docker compose ps --format 'table {{.Name}}\t{{.Image}}\t{{.Status}}\t{{.Ports}}'"
run "pnpm -s test 2>&1 | tail -6"
run "docker compose exec -T gateway node --version; docker compose exec -T gateway id"
run "./scripts/demo.sh"
run "docker compose exec -T gateway ls -l /app/data"
run "docker compose exec -T gateway head -n 1 /app/data/audit-log.jsonl | jq ."
run "docker compose exec -T gateway node dist/decrypt-audit.js | head -8"
run "docker compose logs gateway --no-log-prefix | tail -5"
