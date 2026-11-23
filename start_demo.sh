#!/bin/bash
set -euo pipefail
PROJECT_DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$PROJECT_DIR"
PYTHON="${PYTHON:-/opt/homebrew/bin/python3.11}"
if [[ ! -x "$PYTHON" ]]; then PYTHON="$(command -v python3)"; fi
if [[ ! -x .venv/bin/python ]]; then "$PYTHON" -m venv --system-site-packages .venv; fi
PYTHON="$PROJECT_DIR/.venv/bin/python"
if ! "$PYTHON" -c 'import sessionlock, sqlalchemy, pyotp, email_validator, dotenv, multipart, jose, passlib, webauthn, maxminddb' 2>/dev/null; then
  "$PYTHON" -m pip install -e . -r demo_app/requirements.txt
fi
mkdir -p work/run
for port in 8000 8001; do
  if lsof -nP -iTCP:"$port" -sTCP:LISTEN >/dev/null 2>&1; then
    echo "Port $port is already in use. Stop the existing service before starting."; exit 1
  fi
done
# Load the demo environment in both services; explicit shell values take priority.
ENV_FILE="$PROJECT_DIR/demo_app/.env"
if [[ ! -f "$ENV_FILE" ]]; then
  "$PYTHON" - <<'PY'
from pathlib import Path
import secrets
Path('demo_app/.env').write_text('DEMO_APP_SECRET='+secrets.token_urlsafe(32)+'\nSESSIONLOCK_API_KEY='+secrets.token_urlsafe(32)+'\nSESSIONLOCK_API_URL=http://127.0.0.1:8000\n')
PY
  chmod 600 "$ENV_FILE"
fi
start_service() {
  local name="$1" module="$2" dir="$3" port="$4" source_dir="$5"
  (cd "$dir"; exec "$PYTHON" -m uvicorn "$module" --env-file "$ENV_FILE" --host 127.0.0.1 --port "$port" --no-proxy-headers --reload --reload-dir "$source_dir") >"$PROJECT_DIR/work/run/$name.log" 2>&1 &
  echo $! >"$PROJECT_DIR/work/run/$name.pid"
}
export SESSIONLOCK_AUDIT_CHECKPOINT_DIR="${SESSIONLOCK_AUDIT_CHECKPOINT_DIR:-$PROJECT_DIR/work/audit-checkpoints}"
# Use the optional, locally installed model when no provider is configured.
CHAT_ROOT="$PROJECT_DIR/work/local-chat"
CHAT_BIN="${SESSIONLOCK_LOCAL_CHAT_BIN:-$CHAT_ROOT/llama-b12477/llama-server}"
CHAT_MODEL="${SESSIONLOCK_LOCAL_CHAT_MODEL:-$CHAT_ROOT/model.gguf}"
trap '"$PROJECT_DIR/stop_demo.sh"' INT TERM EXIT
if [[ -x "$CHAT_BIN" && -f "$CHAT_MODEL" ]] && ! "$PYTHON" -c '
import os, sys
from dotenv import load_dotenv
load_dotenv(sys.argv[1])
sys.exit(0 if os.getenv("SESSIONLOCK_AI_BASE_URL") else 1)
' "$ENV_FILE"; then
  if ! lsof -nP -iTCP:8011 -sTCP:LISTEN >/dev/null 2>&1; then
    export SESSIONLOCK_AI_API_KEY
    SESSIONLOCK_AI_API_KEY="$("$PYTHON" -c 'import secrets; print(secrets.token_urlsafe(32))')"
    LLAMA_API_KEY="$SESSIONLOCK_AI_API_KEY" "$CHAT_BIN" --model "$CHAT_MODEL" --alias qwen3.5-0.8b --host 127.0.0.1 --port 8011 \
      --ctx-size 8192 --parallel 1 --reasoning off >"$PROJECT_DIR/work/run/chat.log" 2>&1 &
    echo $! >"$PROJECT_DIR/work/run/chat.pid"
    export SESSIONLOCK_AI_BASE_URL=http://127.0.0.1:8011/v1
    export SESSIONLOCK_AI_MODEL=qwen3.5-0.8b
  else
    echo 'Port 8011 is already in use. Start with an explicit language model endpoint to use that service.'
  fi
fi
start_service api sessionlock.api.main:app "$PROJECT_DIR" 8000 "$PROJECT_DIR/sessionlock"
start_service demo app.main:app "$PROJECT_DIR/demo_app" 8001 "$PROJECT_DIR/demo_app/app"
for attempt in {1..30}; do
  if curl -fsS http://127.0.0.1:8000/health >/dev/null 2>&1 && curl -fsS http://127.0.0.1:8001/login >/dev/null 2>&1; then
    echo 'Demo ready: http://localhost:8001 (passkey domain; API: http://127.0.0.1:8000/docs)'
    echo 'Use the documented demo password and a real authenticator code. Run .venv/bin/python scripts/demo_totp.py EMAIL for local setup.'
    wait; exit $?
  fi
  sleep 1
done
echo 'Startup failed. See work/run/api.log and work/run/demo.log.'
exit 1
