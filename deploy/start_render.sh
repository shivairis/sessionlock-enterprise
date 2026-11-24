#!/bin/bash
# Start the private risk API and the demo console in one Render web service.
#
# The demo console calls the risk API over localhost (SESSIONLOCK_API_URL).
# Running both processes here keeps the documented behaviour identical to the
# local start_demo.sh setup without paying for a second service.
set -euo pipefail

API_PORT="${SESSIONLOCK_API_PORT:-8000}"

cd /app
python -m uvicorn sessionlock.api.main:app \
  --host 127.0.0.1 --port "$API_PORT" --no-proxy-headers &
API_PID=$!

cleanup() {
  kill "$API_PID" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

# Wait briefly for the risk API so the first requests do not fail.
for _ in $(seq 1 30); do
  if python - "$API_PORT" <<'PY'
import sys, urllib.request
try:
    urllib.request.urlopen(f"http://127.0.0.1:{sys.argv[1]}/health", timeout=2)
except Exception:
    raise SystemExit(1)
PY
  then
    break
  fi
  sleep 1
done

cd /app/demo_app
exec python -m uvicorn app.main:app \
  --host 0.0.0.0 --port "${PORT:-8001}" --proxy-headers --forwarded-allow-ips "*"
