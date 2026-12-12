#!/usr/bin/env bash
# Smoke-тест запущенного CMS: health, readiness, OpenAPI, metrics и 401.
set -euo pipefail

BASE_URL="${BASE_URL:-http://127.0.0.1:8080}"
BASE_URL="${BASE_URL%/}"
TIMEOUT="${SMOKE_TIMEOUT:-60}"
body="$(mktemp)"
trap 'rm -f "$body"' EXIT

# get PATH печатает HTTP-код, тело складывает в $body.
get() {
  local code
  code="$(curl -sS --connect-timeout 2 --max-time 5 -o "$body" -w '%{http_code}' "$BASE_URL$1" 2>/dev/null)" || code="000"
  printf '%s' "$code"
}

# check NAME STATUS PATH [GREP] проверяет код и (опционально) тело.
check() {
  local name="$1" want="$2" path="$3" pattern="${4:-}" code
  code="$(get "$path")"
  if [ "$code" != "$want" ]; then
    printf 'FAIL %s: GET %s -> %s (want %s): %s\n' "$name" "$path" "$code" "$want" "$(head -c 300 "$body" 2>/dev/null)" >&2
    return 1
  fi
  if [ -n "$pattern" ] && ! grep -q "$pattern" "$body"; then
    printf 'FAIL %s: GET %s body lacks %q: %s\n' "$name" "$path" "$pattern" "$(head -c 300 "$body" 2>/dev/null)" >&2
    return 1
  fi
  printf 'ok   %s\n' "$name"
}

deadline=$((SECONDS + TIMEOUT))
while :; do
  failed=0
  check healthz 200 /healthz '^ok$' || failed=1
  check readyz 200 /readyz '^ok$' || failed=1
  check openapi 200 /api/v1/openapi.json '"openapi"' || failed=1
  check metrics 200 /metrics 'cms_http_requests_total' || failed=1
  check auth 401 /api/v1/organizations || failed=1

  if [ "$failed" -eq 0 ]; then
    echo "smoke: OK ($BASE_URL)"
    exit 0
  fi
  if [ "$SECONDS" -ge "$deadline" ]; then
    echo "smoke: FAILED after ${TIMEOUT}s ($BASE_URL)" >&2
    exit 1
  fi
  sleep 2
done
