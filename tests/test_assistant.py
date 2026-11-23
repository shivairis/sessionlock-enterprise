"""Ask SessionLock: page, streaming chat, grounding and guards."""
import json

import pytest
import httpx

from tests.test_demo import demo_client, login


@pytest.mark.asyncio
async def test_provider_repetition_is_stopped(monkeypatch):
    from app import assistant

    chunk = " ".join("token" + str(i) for i in range(16)) + " "
    frames = "".join('data: ' + json.dumps({"choices": [{"delta": {"content": chunk}}]}) + '\n\n' for _ in range(20))
    async_client = httpx.AsyncClient

    def client(**kwargs):
        return async_client(transport=httpx.MockTransport(lambda request: httpx.Response(200, text=frames)), **kwargs)

    monkeypatch.setattr(assistant.httpx, "AsyncClient", client)
    monkeypatch.setattr(assistant, "BASE_URL", "http://model.test/v1")
    answer = "".join([frame async for frame in assistant._general_stream("Write code", [])])
    assert "model began repeating" in _deltas(answer)
    assert _deltas(answer).count("token0") == 2
    assert answer.endswith("data: [DONE]\n\n")


def test_short_repeated_code_is_allowed():
    from app.assistant import repetitive_tail

    assert not repetitive_tail("print(1)\nprint(1)\nprint(1)")


def _deltas(body: str) -> str:
    out = []
    for frame in body.split("\n\n"):
        frame = frame.strip()
        if not frame.startswith("data:"):
            continue
        payload = frame[5:].strip()
        if not payload or payload == "[DONE]":
            continue
        out.append(json.loads(payload)["delta"])
    return "".join(out)


@pytest.mark.asyncio
async def test_assistant_page_requires_auth(demo_client):
    client, _ = demo_client
    response = await client.get("/assistant", follow_redirects=False)
    assert response.status_code in {302, 303, 307}
    assert response.headers["location"] == "/login"


@pytest.mark.asyncio
async def test_assistant_page_renders_with_suggestions(demo_client):
    client, factory = demo_client
    await login(client, factory, "admin")
    response = await client.get("/assistant")
    assert response.status_code == 200
    assert "Ask <em>SessionLock</em>" in response.text
    assert "data-assistant" in response.text
    assert "What’s risky right now?" in response.text
    assert "local analyst" in response.text
    assert 'data-initial-mode="general"' in response.text
    explicit = await client.get("/assistant?mode=workspace")
    assert 'data-initial-mode="workspace"' in explicit.text


@pytest.mark.asyncio
async def test_assistant_responds_to_greeting(demo_client):
    client, factory = demo_client
    await login(client, factory)
    for mode in ("general", "workspace"):
        response = await client.post("/api/assistant/chat", json={"mode": mode, "message": "Hi!"})
        assert response.status_code == 200
        assert _deltas(response.text).startswith("Hey! What can I help you with?")


@pytest.mark.asyncio
async def test_chat_streams_grounded_answer(demo_client):
    client, factory = demo_client
    await login(client, factory, "admin")
    response = await client.post("/api/assistant/chat", json={"message": "What’s risky right now?"})
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/event-stream")
    assert "data:" in response.text
    assert "[DONE]" in response.text
    text = _deltas(response.text)
    assert "active" in text.lower()
    assert "risk" in text.lower()


@pytest.mark.asyncio
async def test_chat_accepts_history_and_answers_follow_up(demo_client):
    client, factory = demo_client
    await login(client, factory, "admin")
    response = await client.post(
        "/api/assistant/chat",
        json={
            "message": "and the incidents?",
            "history": [
                {"role": "user", "content": "What’s risky right now?"},
                {"role": "assistant", "content": "Nothing is elevated."},
            ],
        },
    )
    assert response.status_code == 200
    text = _deltas(response.text)
    assert "incident" in text.lower() or "case" in text.lower()


@pytest.mark.asyncio
async def test_chat_rejects_empty_and_oversized_messages(demo_client):
    client, factory = demo_client
    await login(client, factory, "admin")
    empty = await client.post("/api/assistant/chat", json={"message": ""})
    assert empty.status_code == 422
    oversized = await client.post("/api/assistant/chat", json={"message": "x" * 2001})
    assert oversized.status_code == 422


@pytest.mark.asyncio
async def test_general_chat_does_not_read_workspace_snapshot(demo_client, monkeypatch):
    from app import assistant

    client, factory = demo_client
    await login(client, factory)
    monkeypatch.setattr(assistant, "BASE_URL", "http://provider.invalid")
    monkeypatch.setattr(assistant, "MODEL", "isolated-model")

    def unexpected_snapshot(*args):
        pytest.fail("General chat accessed workspace records")

    async def model(question, history):
        assert question == "Add type hints"
        assert history == [{"role": "user", "content": "Write Python code"}]
        yield assistant._sse("A model-generated answer")

    monkeypatch.setattr(assistant, "snapshot", unexpected_snapshot)
    monkeypatch.setattr(assistant, "_general_stream", model)
    response = await client.post("/api/assistant/chat", json={"mode": "general", "message": "Add type hints",
                                 "history": [{"role": "user", "content": "Write Python code"}]})
    assert _deltas(response.text) == "A model-generated answer"
    response = await client.post("/api/assistant/chat", json={"mode": "general", "message": "Decode base64 U2Vzc2lvbkxvY2s="})
    assert "SessionLock" in _deltas(response.text)
    patch = await client.post("/api/assistant/chat", json={"mode": "general", "message":
                              "diff calc.py\n    return a - b\n=== AFTER ===\n    return a + b"})
    assert "--- a/calc.py\n+++ b/calc.py" in _deltas(patch.text)
    assert "-    return a - b\n+    return a + b\n" in _deltas(patch.text)
