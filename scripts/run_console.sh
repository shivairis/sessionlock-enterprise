#!/bin/zsh
# Start the SessionLock demo console that the deployed Meridian portal talks to.
# This is the console at 127.0.0.1:8001 backed by demo_app/demo.db, using the
# project's own demo_app/.env (same invocation the developer uses by hand).
set -e
cd /Users/sahith/NEW/sessionlock-enterprise/demo_app
export DEMO_DB_URL=sqlite:////Users/sahith/NEW/sessionlock-enterprise/demo_app/demo.db
exec /Users/sahith/NEW/sessionlock-enterprise/.venv/bin/python -m uvicorn app.main:app \
  --env-file .env --host 127.0.0.1 --port 8001 --no-proxy-headers
