"""Integration tests for FastAPI proxy, SSE buffer state machine, and Playground."""

import json

from fastapi.testclient import TestClient

from core.vault import MappingVault
from proxy.main import create_app
from proxy.sse import SSEBufferStateMachine


def test_sse_buffer_state_machine_split_chunks() -> None:
    vault = MappingVault()
    p1 = vault.get_or_create("PERSON", "Alice Vance")
    e1 = vault.get_or_create("EMAIL", "alice@acme.io")
    assert p1 == "[PERSON_1]"
    assert e1 == "[EMAIL_1]"

    fsm = SSEBufferStateMachine(vault)
    # Split placeholders arbitrarily across chunks, including 1-char splits and false '['
    chunks = [
        "Hello ",
        "[",
        "PER",
        "SON_",
        "1]!",
        " [Note: keep this] ",
        "Contact [EM",
        "AIL_1",
        "] or arr[0] and [UNK",
        "NOWN_9].",
    ]
    out = "".join(fsm.feed(c) for c in chunks) + fsm.flush()
    assert (
        out
        == "Hello Alice Vance! [Note: keep this] Contact alice@acme.io or arr[0] and [UNKNOWN_9]."
    )


def test_sse_buffer_nested_bracket_recovery() -> None:
    vault = MappingVault()
    vault.get_or_create("PERSON", "Bob")
    fsm = SSEBufferStateMachine(vault)
    out = fsm.feed("[broken [PER") + fsm.feed("SON_1] ok") + fsm.flush()
    assert out == "[broken Bob ok"


def test_proxy_playground_and_health() -> None:
    app = create_app(mock_mode=True)
    client = TestClient(app)

    health = client.get("/health")
    assert health.status_code == 200
    assert health.json()["mock_mode"] is True

    home = client.get("/")
    assert home.status_code == 200
    assert "PromptShield" in home.text


def test_proxy_chat_completions_non_streaming() -> None:
    app = create_app(mock_mode=True)
    client = TestClient(app)

    prompt = (
        "Please review contract for Dr. Alice Vance (alice@acme.io) "
        "with fee $12,500 USD and SSN 123-45-6789."
    )
    resp = client.post(
        "/v1/chat/completions",
        json={
            "model": "gpt-4o-mini",
            "stream": False,
            "messages": [{"role": "user", "content": prompt}],
        },
    )
    assert resp.status_code == 200
    data = resp.json()

    # Outbound redacted prompt must not leak raw PII
    outbound = data["promptshield"]["redacted_messages"][0]["content"]
    assert "Alice Vance" not in outbound
    assert "alice@acme.io" not in outbound
    assert "$12,500 USD" not in outbound
    assert "123-45-6789" not in outbound

    # Restored assistant message must contain original PII
    content = data["choices"][0]["message"]["content"]
    assert "Alice Vance" in content
    assert "alice@acme.io" in content
    assert "$12,500 USD" in content
    assert "[PERSON_1]" not in content


def test_proxy_chat_completions_sse_streaming() -> None:
    app = create_app(mock_mode=True)
    client = TestClient(app)

    prompt = "Contact Marcus Chen at marcus@fintech.co regarding $9,000 USD."
    chunks_text: list[str] = []

    with client.stream(
        "POST",
        "/v1/chat/completions",
        json={
            "model": "gpt-4o-mini",
            "stream": True,
            "messages": [{"role": "user", "content": prompt}],
        },
    ) as resp:
        assert resp.status_code == 200
        saw_done = False
        for line in resp.iter_lines():
            if not line or not line.startswith("data:"):
                continue
            raw = line[5:].strip()
            if raw == "[DONE]":
                saw_done = True
                break
            frame = json.loads(raw)
            delta = frame["choices"][0]["delta"].get("content")
            if delta:
                chunks_text.append(delta)

    full_output = "".join(chunks_text)
    assert saw_done is True
    assert "Marcus Chen" in full_output
    assert "marcus@fintech.co" in full_output
    assert "$9,000 USD" in full_output
    assert "[PERSON_" not in full_output
    assert "[EMAIL_" not in full_output
    assert "[AMOUNT_" not in full_output
