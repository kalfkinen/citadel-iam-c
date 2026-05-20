#!/usr/bin/env sh
set -eu

BIN="${1:-./citadel-iamd}"
PORT="${CITADEL_TEST_PORT:-18088}"
HOST="127.0.0.1"
BASE="http://$HOST:$PORT"
LOG="${TMPDIR:-/tmp}/citadel-iamd-smoke.log"

"$BIN" "$HOST" "$PORT" --pseudo-sudo >"$LOG" 2>&1 &
PID="$!"
cleanup() {
  kill "$PID" >/dev/null 2>&1 || true
  wait "$PID" >/dev/null 2>&1 || true
}
trap cleanup EXIT INT TERM

for _ in 1 2 3 4 5 6 7 8 9 10; do
  if curl -fsS "$BASE/health" >/dev/null 2>&1; then
    break
  fi
  sleep 0.2
done

login() {
  curl -fsS -X POST "$BASE/v1/session" \
    -H 'Content-Type: application/json' \
    --data "{\"user\":\"$1\",\"password\":\"$2\",\"tenant\":\"$3\"}" |
    sed -n 's/.*"token":"\([^"]*\)".*/\1/p'
}

ALICE="$(login alice alice-pass acme)"
BOB="$(login bob bob-pass acme)"
ROOT="$(login root-ops ops-pass infra)"

test -n "$ALICE"
test -n "$BOB"
test -n "$ROOT"

curl -fsS "$BASE/v1/me" -H "Authorization: Bearer $ALICE" | grep -q '"subject":"alice"'
curl -fsS "$BASE/v1/tenants/acme/users" -H "Authorization: Bearer $BOB" | grep -q '"id":"alice"'
curl -fsS "$BASE/v1/audit" -H "Authorization: Bearer $BOB" | grep -q '"events"'
curl -fsS -X POST "$BASE/v1/ops/sudo" \
  -H "Authorization: Bearer $ROOT" \
  -H 'Content-Type: application/json' \
  --data '{"op":"read-note"}' | grep -q '"note"'

echo "ok"
