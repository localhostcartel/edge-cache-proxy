#!/usr/bin/env bash
set -euo pipefail

EDGE_URL="${EDGE_URL:-http://127.0.0.1:8080}"

if command -v k6 >/dev/null 2>&1; then
  echo "Running k6 cold vs. warm benchmark against $EDGE_URL ..."
  exec k6 run -e EDGE_URL="$EDGE_URL" scripts/bench.js
elif command -v wrk >/dev/null 2>&1; then
  echo "k6 not found; running wrk warm-cache benchmark against $EDGE_URL/catalog/hot ..."
  # Prime cache key first
  curl -sf "$EDGE_URL/catalog/hot" >/dev/null
  exec wrk -t4 -c64 -d15s --latency "$EDGE_URL/catalog/hot"
else
  echo "Neither k6 nor wrk found in PATH. Running Go in-process benchmarks..."
  exec go test -bench=. -benchmem ./internal/cache ./internal/proxy
fi
