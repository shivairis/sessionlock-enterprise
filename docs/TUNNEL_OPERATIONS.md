# Tunnel operations

The hosted portal at `https://meridian-portal-hgnz.onrender.com/app` talks to the
console running on this laptop through a Cloudflare quick tunnel. This note is
the one-page runbook for that link.

## How the link survives

```
browser → Render (Meridian) → public feed (current address) → Cloudflare → laptop:8001
```

- The tunnel is supervised by `launchd` (one instance, restarts after sleep or
  crash).
- When the tunnel reconnects it gets a new address. The watchdog publishes that
  address to a small **public** feed and the portal resolves it at runtime, so
  **no redeploy is needed**.
- The feed carries an address, never a credential.

## One-time install / reinstall

```bash
cp scripts/com.sessionlock.meridian-tunnel.plist ~/Library/LaunchAgents/
launchctl bootout   gui/$UID/com.sessionlock.meridian-tunnel 2>/dev/null
launchctl bootstrap gui/$UID ~/Library/LaunchAgents/com.sessionlock.meridian-tunnel.plist
launchctl print     gui/$UID/com.sessionlock.meridian-tunnel | grep -E "state|pid"
```

`KeepAlive` is `true`, so stopping it by hand is temporary; boot it out to stop
it for good.

## Is everything healthy?

```bash
curl -s https://meridian-portal-hgnz.onrender.com/healthz | python3 -m json.tool
```

A healthy chain looks like:

```json
{"status": "ok", "console": "ok", "console_source": "published-feed", ...}
```

- `console: "unreachable"` or `"http-502"` → the laptop tunnel is down; the
  watchdog replaces it within about a minute.
- `console_source: "local-config"` → the feed could not be read; the portal fell
  back to the address committed in the repository. Still functional, but the
  address may be stale.

## During a viva

1. Open the portal and sign in. The page shows a discreet **SL connected** mark.
2. If sign-in reports “security service could not be reached”, wait ~60 seconds
   and retry. That is the fail-closed message, not a loop.
3. If it persists, check the watchdog:

```bash
tail -20 /tmp/sessionlock-watchdog.log
curl -s -o /dev/null -w "%{http_code}\n" http://127.0.0.1:8001/login   # must be 200
```

4. Restart cleanly if needed:

```bash
launchctl kickstart -k gui/$UID/com.sessionlock.meridian-tunnel
```

## Files

| Path | Purpose |
|---|---|
| `scripts/tunnel_watchdog.sh` | Single-instance supervisor: console, tunnel, feed publish |
| `scripts/com.sessionlock.meridian-tunnel.plist` | launchd agent definition |
| `/tmp/sessionlock-watchdog.log` | Watchdog log |
| `/tmp/cloudflared-meridian.log` | Tunnel log |
| `meridian-portal/console_endpoint.txt` | Last published address (in the portal repo) |

## Why not a fixed address?

A stable hostname needs a Cloudflare account with a named tunnel and a domain,
or a paid plan from the tunnel provider. The feed removes the *cost* of a
changing address (no redeploy, automatic recovery), which is what actually
threatens a live demo. A fixed address remains the production option.
