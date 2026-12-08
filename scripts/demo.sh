#!/usr/bin/env bash
# Walks through every requirement against a running gateway (docker compose up).
# Usage: ./scripts/demo.sh [base-url]
set -euo pipefail
BASE="${1:-http://127.0.0.1:8080}"

step() { printf '\n\033[1;36m== %s\033[0m\n' "$*"; }
post() {
  curl -sS -o /tmp/gw-body -w '%{http_code} %{time_total}\n' -X POST "$BASE/secure-inquiry" \
    -H 'Content-Type: application/json' -d "$1" > /tmp/gw-meta
  read -r code secs < /tmp/gw-meta
  printf 'HTTP %s in %ss\n' "$code" "$secs"
  cat /tmp/gw-body; echo
}

step "Health and circuit state"
curl -sS "$BASE/health"; echo

step "1-2. Sanitize PII, then the mock AI answers after ~2 s"
post '{"userId":"user-42","message":"Hi, I am jane.doe@example.com. Card 4111 1111 1111 1111, SSN 123-45-6789, alt 987654321."}'

step "Evasion: fullwidth/Arabic digits, zero-width spaces, odd separators, spelled-out email"
post "$(printf '{"userId":"user-42","message":"ssn １２３-４５-６７８９, ١٢٣-٤٥-٦٧٨٩, card 4111\\u200b1111\\u200b1111\\u200b1111, 4111.1111.1111.1111, mail john at example dot com"}')"

step "Validation: unknown fields and bad input are rejected (400)"
post '{"userId":"user-42","message":"hi","role":"admin"}'

step "3. Twist: three AI failures in a row (each waits ~2 s)"
for i in 1 2 3; do post "{\"userId\":\"user-42\",\"message\":\"#fail attempt $i\"}"; done

step "Circuit is OPEN: instant 'Service Busy', no 2 s wait"
post '{"userId":"user-42","message":"A normal question"}'
curl -sS "$BASE/health"; echo
