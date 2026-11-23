# Reference Checkout — independent Session Risk API client

This is a **second** reference integration, independent from Meridian and from
the SessionLock codebase. It talks only to the documented Session Risk API over
HTTP.

## Run

```bash
python -m venv .venv && . .venv/bin/activate
pip install fastapi uvicorn httpx jinja2 python-multipart
export SESSIONLOCK_URL=https://console.example.com
export SESSIONLOCK_KEY=slw_...
uvicorn app:app --reload --port 8090
```

## What it proves

- No shared code or database with SessionLock.
- Uses only `/baseline`, `/check`, `/recover`.
- Fails closed when the engine is unreachable.
- Renders neutral states: active / verify / paused / sign in again.
