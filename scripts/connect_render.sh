#!/bin/zsh
# Keep the deployed Meridian portal connected to this machine's SessionLock console.
#
#   ./scripts/connect_render.sh
#
# 1. verifies the console is listening on 127.0.0.1:8012
# 2. opens a public HTTPS tunnel to it (cloudflared quick tunnel)
# 3. writes the public URL into the Meridian repo's .env and pushes, which
#    triggers a Render redeploy automatically
#
# Run this again after a reboot, a network change, or if the tunnel URL rotates.
set -e

CONSOLE_PORT=${CONSOLE_PORT:-8012}
CONSOLE=http://127.0.0.1:$CONSOLE_PORT
MERIDIAN_DIR=${MERIDIAN_DIR:-/Users/sahith/NEW/meridian-portal}
LOG=/tmp/cloudflared-meridian.log

if ! curl -fsS -o /dev/null --max-time 5 "$CONSOLE/login"; then
  echo "SessionLock console is not answering on $CONSOLE" >&2
  echo "Start it first (see /tmp/run_console.sh) and run this again." >&2
  exit 1
fi

echo "• console is up on $CONSOLE"
pkill -f "cloudflared tunnel --url http://127.0.0.1:$CONSOLE_PORT" 2>/dev/null || true
sleep 1
: > "$LOG"
nohup cloudflared tunnel --url "$CONSOLE" --no-autoupdate > "$LOG" 2>&1 &
disown 2>/dev/null || true

URL=""
for _ in {1..40}; do
  URL=$(grep -o "https://[a-z0-9-]*\.trycloudflare\.com" "$LOG" | head -1 || true)
  [[ -n "$URL" ]] && break
  sleep 1
done

if [[ -z "$URL" ]]; then
  echo "Could not obtain a tunnel URL. Last log lines:" >&2
  tail -5 "$LOG" >&2
  exit 1
fi

for _ in {1..20}; do
  curl -fsS -o /dev/null --max-time 8 "$URL/login" && break
  sleep 1
done
if ! curl -fsS -o /dev/null --max-time 8 "$URL/login"; then
  # macOS sometimes caches the new hostname as missing for a few minutes.
  HOST=${URL#https://}
  IP=$(dig +short @1.1.1.1 "$HOST" | head -1)
  if [[ -n "$IP" ]] && curl -fsS -o /dev/null --max-time 8 --resolve "$HOST:443:$IP" "$URL/login"; then
    echo "• tunnel verified through public DNS (the local resolver is caching a miss)"
  else
    echo "Tunnel is up but not serving the console." >&2
    exit 1
  fi
fi

echo "• public console: $URL"

cd "$MERIDIAN_DIR"
CURRENT=$(grep -E '^SESSIONLOCK_URL=' .env | cut -d= -f2- || true)
if [[ "$CURRENT" == "$URL" ]]; then
  echo "• .env already points at this tunnel; nothing to push"
  exit 0
fi

/usr/bin/sed -i '' -E "s|^SESSIONLOCK_URL=.*|SESSIONLOCK_URL=$URL|" .env
git add .env
git commit -q -m "Point integration at console tunnel $URL"
git push -q origin main
echo "• pushed to GitHub; Render will redeploy in about a minute"
echo "• verify with: curl https://meridian-portal-hgnz.onrender.com/healthz/integration"
