#!/usr/bin/env bash
# Walks through every requirement against a running gateway.
# Start it first:  docker compose up -d --build
# Then run:        ./scripts/demo.sh
#
# Needs curl and jq. Set PAUSE=0 to run without the pauses between steps.
set -euo pipefail

BASE_URL="${BASE_URL:-http://localhost:3000}"
PAUSE="${PAUSE:-1}"
cd "$(dirname "$0")/.."

bold=$'\e[1m'; dim=$'\e[2m'; green=$'\e[32m'; yellow=$'\e[33m'; reset=$'\e[0m'

step() { printf '\n%s━━ %s%s\n' "$bold$yellow" "$1" "$reset"; }
note() { printf '%s%s%s\n' "$dim" "$1" "$reset"; }
pause() { if [[ "$PAUSE" == "1" ]]; then read -rp "${dim}(press enter)${reset}" _; fi; }

# POST /secure-inquiry, print status, wall time and body.
inquire() {
  local user="$1" message="$2"
  local body; body=$(jq -nc --arg u "$user" --arg m "$message" '{userId: $u, message: $m}')
  printf '%s$ curl -X POST %s/secure-inquiry -d %s%s\n' "$dim" "$BASE_URL" "$body" "$reset"
  local out; out=$(curl -sS -X POST "$BASE_URL/secure-inquiry" \
    -H 'content-type: application/json' -d "$body" \
    -w '\n%{http_code} %{time_total}')
  local meta; meta=$(tail -n1 <<<"$out")
  printf '%sHTTP %s  in %ss%s\n' "$green" "${meta% *}" "${meta#* }" "$reset"
  sed '$d' <<<"$out" | jq .
}

set_mode() {
  curl -sS -X POST "$BASE_URL/__mock/ai-mode" -H 'content-type: application/json' \
    -d "{\"mode\":\"$1\"}" | jq -c .
}

health() { curl -sS "$BASE_URL/health" | jq -c .; }

# Run a command inside the container if compose is managing the gateway, else locally.
in_gateway() {
  if docker compose ps --status running --quiet gateway 2>/dev/null | grep -q .; then
    docker compose exec -T gateway "$@"
  else
    "$@"
  fi
}

step "0. Health check"
health
set_mode success >/dev/null
pause

step "1. Clean message: passes through, AI answers after ~2s"
inquire "user-42" "What is your refund policy?"
pause

step "2. Sanitizer: email, credit card and SSN are redacted before the AI sees them"
inquire "user-42" "Hi, I'm jane.doe@example.com. Card 4111 1111 1111 1111, SSN 123-45-6789, alt id 987654321."
pause

step "3. Validation: bad input is rejected with 400"
inquire "user-42" ""
pause

step "4. Circuit breaker: make the mock AI fail"
set_mode failure
note "Each failure still waits ~2s for the AI, then returns the fallback."
for i in 1 2 3; do
  inquire "user-42" "Attempt $i"
done
health
pause

step "5. Circuit is OPEN: instant 'Service Busy', the AI is not called"
note "The AI is healthy again, but the breaker has not let a request through yet."
set_mode success
inquire "user-42" "Attempt 4"
inquire "user-42" "Attempt 5"
pause

step "6. Audit log: original encrypted, redacted in plaintext"
in_gateway node -e "
  const log = JSON.parse(require('fs').readFileSync(process.env.AUDIT_LOG_PATH ?? './data/audit-log.json', 'utf8'));
  const r = log.find(r => r.redactions.EMAIL > 0) ?? log.at(-1);
  console.log(JSON.stringify(r, null, 2));
  console.log('Total records:', log.length, ' outcomes:', log.map(r => r.aiOutcome).join(', '));
"
pause

step "7. Only the key holder can read the original"
in_gateway node scripts/decrypt-audit.ts | jq -c 'select(.original | test("@"))'
pause

step "8. Recovery: after the reset timeout, one trial call closes the circuit"
retry=$(curl -sS "$BASE_URL/health" | jq '.circuit.retryAfterMs')
note "Waiting $((retry / 1000 + 1))s for the circuit to go HALF_OPEN..."
sleep $((retry / 1000 + 1))
health
inquire "user-42" "Are you back?"
health

printf '\n%sDone.%s\n' "$bold$green" "$reset"
