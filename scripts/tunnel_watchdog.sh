#!/bin/zsh
# Keep the deployed Meridian portal wired to this machine, unattended.
#
#   console on 127.0.0.1:8001  ->  Cloudflare quick tunnel  ->  public feed
#
# The public address is published to a small public gist, and the portal reads
# that feed every minute. A tunnel restart therefore costs nothing: no redeploy,
# no stale configuration. The address is public by definition; no secret is put
# in the feed.
#
# The script is single-instance, tolerates slow responses, and restarts the
# tunnel only after three consecutive failures so one blip never rotates the URL.
# Log: /tmp/sessionlock-watchdog.log
CONSOLE_PORT=8001
CONSOLE=http://127.0.0.1:$CONSOLE_PORT
PROJECT=/Users/sahith/NEW/sessionlock-enterprise
MERIDIAN_DIR=/Users/sahith/NEW/meridian-portal
ENDPOINT_FILE=$MERIDIAN_DIR/console_endpoint.txt
TUNNEL_LOG=/tmp/cloudflared-meridian.log
LOCK=/tmp/sessionlock-watchdog.lock
CLOUDFLARED=/opt/homebrew/bin/cloudflared
GH=/opt/homebrew/bin/gh
GIST_ID=4c980c701fccbf89c288e05db49b4cd8
GIT=/usr/bin/git
CURL=/usr/bin/curl
RESTART_INTERVAL=120
LAST_RESTART=-120
FAILURES=0

log() { echo "$(date '+%Y-%m-%d %H:%M:%S') $*"; }

# Run a command with a hard time limit. macOS has no coreutils `timeout`, and a
# hung network call would otherwise stall the whole watchdog loop.
bounded() {
  local limit=$1; shift
  "$@" >/dev/null 2>&1 &
  local pid=$! waited=0
  while kill -0 $pid 2>/dev/null; do
    if (( waited >= limit )); then
      kill -9 $pid 2>/dev/null
      return 124
    fi
    sleep 1
    (( waited++ ))
  done
  wait $pid
  return $?
}

# ── single instance ────────────────────────────────────────────────────
if ! mkdir "$LOCK" 2>/dev/null; then
  holder=$(cat "$LOCK/pid" 2>/dev/null)
  if [[ -n $holder ]] && kill -0 "$holder" 2>/dev/null; then
    echo "watchdog already running as $holder; exiting"
    exit 0
  fi
  rm -rf "$LOCK"
  mkdir "$LOCK" || exit 1
fi
echo $$ > "$LOCK/pid"
trap 'rm -rf "$LOCK"' EXIT INT TERM

start_console() {
  if ! $CURL -fsS -o /dev/null --max-time 4 "$CONSOLE/login"; then
    log "starting console"
    nohup "$PROJECT/scripts/run_console.sh" >> /tmp/console.log 2>&1 &
    sleep 5
  fi
}

tunnel_url() {
  grep -Eo "https://[a-z0-9-]+\.trycloudflare\.com" "$TUNNEL_LOG" 2>/dev/null | tail -1
}

start_tunnel() {
  if pgrep -f "cloudflared tunnel --url $CONSOLE" >/dev/null; then
    return
  fi
  log "starting tunnel"
  : > "$TUNNEL_LOG"
  nohup $CLOUDFLARED tunnel --url "$CONSOLE" --no-autoupdate >> "$TUNNEL_LOG" 2>&1 &
  sleep 10
}

restart_tunnel() {
  local now=$SECONDS
  if (( now - LAST_RESTART < RESTART_INTERVAL )); then
    return
  fi
  log "restarting tunnel after $FAILURES failed checks"
  pkill -f "cloudflared tunnel --url $CONSOLE" 2>/dev/null
  sleep 1
  start_tunnel
  LAST_RESTART=$SECONDS
  FAILURES=0
}

healthy() {
  $CURL -fsS -o /dev/null --max-time 20 --connect-timeout 5 "$1/login"
}

publish() {
  local url=$1 current
  current=$(cat "$ENDPOINT_FILE" 2>/dev/null)
  [[ "$current" == "$url" ]] && return 0

  log "publishing $url (was ${current:-none})"
  # The feed is the live channel, so it is tried first and retried next loop on
  # failure. The address is public; no secret is published.
  if ! bounded 25 $GH api -X PATCH "/gists/$GIST_ID" \
      -f "files[console_endpoint.txt][content]=$url"; then
    log "public feed update failed; will retry"
    return 1
  fi
  printf '%s\n' "$url" > "$ENDPOINT_FILE"
  log "public feed updated"
  if grep -qE '^SESSIONLOCK_URL=' "$MERIDIAN_DIR/.env" 2>/dev/null; then
    /usr/bin/sed -i '' -E "s|^SESSIONLOCK_URL=.*|SESSIONLOCK_URL=$url|" "$MERIDIAN_DIR/.env"
  fi
  # Repository hygiene only: the portal already follows the feed, so a slow or
  # failing push must never delay recovery.
  ( cd "$MERIDIAN_DIR" && \
    $GIT add .env console_endpoint.txt 2>/dev/null && \
    $GIT commit -q -m "Point integration at console tunnel" 2>/dev/null && \
    $GIT push -q origin main 2>/dev/null ) &
  log "published"
}

log "watchdog up (pid $$)"
while true; do
  owner=$(cat "$LOCK/pid" 2>/dev/null)
  if [[ $owner != $$ ]]; then
    log "lock owned by ${owner:-nobody}; pid $$ exiting"
    exit 0
  fi

  start_console
  start_tunnel

  url=$(tunnel_url)
  if [[ -n $url ]] && healthy "$url"; then
    FAILURES=0
    publish "$url"
  else
    (( FAILURES++ ))
    log "tunnel check failed (${FAILURES}/3): ${url:-no-url}"
    if (( FAILURES >= 3 )); then
      restart_tunnel
    fi
  fi

  sleep 20
done
