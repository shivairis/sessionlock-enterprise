#!/bin/bash
set -euo pipefail
PROJECT_DIR="$(cd "$(dirname "$0")" && pwd)"
for name in api demo chat; do
  file="$PROJECT_DIR/work/run/$name.pid"
  if [[ -f "$file" ]]; then
    pid="$(cat "$file")"
    command_line="$(ps -p "$pid" -o command= 2>/dev/null || true)"
    if [[ "$command_line" == *uvicorn* && "$command_line" == *"--port 800"* ]] ||
       [[ "$name" == chat && "$command_line" == *llama-server* && "$command_line" == *"--port 8011"* ]]; then
      kill "$pid" 2>/dev/null || true
    fi
    rm -f "$file"
  fi
done
