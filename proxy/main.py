"""OpenAI-compatible FastAPI proxy with built-in --mock mode and HTML Playground."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import time
import uuid
from pathlib import Path
from typing import Any, AsyncIterator

import httpx
import uvicorn
from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse, StreamingResponse
from pydantic import BaseModel, Field

from core.engine import PromptShieldEngine
from proxy.sse import SSEBufferStateMachine

STATIC_DIR = Path(__file__).resolve().parent / "static"


class RedactRequest(BaseModel):
    text: str


class RestoreRequest(BaseModel):
    text: str


class ChatMessage(BaseModel):
    role: str
    content: Any


class ChatCompletionRequest(BaseModel):
    model: str = "gpt-4o-mini"
    messages: list[dict[str, Any]]
    stream: bool = False
    temperature: float | None = Field(default=None)
    max_tokens: int | None = Field(default=None)


def _extract_last_user_text(messages: list[dict[str, Any]]) -> str:
    for msg in reversed(messages):
        if msg.get("role") == "user":
            content = msg.get("content", "")
            if isinstance(content, str):
                return content
            if isinstance(content, list):
                return " ".join(
                    str(p.get("text", ""))
                    for p in content
                    if isinstance(p, dict) and p.get("type") == "text"
                )
    return ""


def _build_mock_llm_response(redacted_messages: list[dict[str, Any]]) -> str:
    """Generate a realistic mock LLM reply using ONLY the redacted placeholders."""
    redacted_prompt = _extract_last_user_text(redacted_messages)
    import re

    placeholders = list(dict.fromkeys(re.findall(r"\[[A-Z][A-Z0-9_]*_\d+\]", redacted_prompt)))
    if not placeholders:
        return (
            "PromptShield Mock LLM Summary: No sensitive PII placeholders were detected "
            "in your prompt. Everything was forwarded as-is."
        )

    summary_lines = [
        f"PromptShield Mock LLM Analysis (received {len(placeholders)} redacted token(s)):",
        "",
    ]
    by_prefix: dict[str, list[str]] = {}
    for ph in placeholders:
        prefix = ph.strip("[]").rsplit("_", 1)[0]
        by_prefix.setdefault(prefix, []).append(ph)

    if "PERSON" in by_prefix:
        summary_lines.append(
            f"- Parties / Contacts: {', '.join(by_prefix['PERSON'])}."
        )
    if "ORG" in by_prefix:
        summary_lines.append(
            f"- Organizations: {', '.join(by_prefix['ORG'])}."
        )
    if "EMAIL" in by_prefix or "PHONE" in by_prefix:
        contact_tokens = by_prefix.get("EMAIL", []) + by_prefix.get("PHONE", [])
        summary_lines.append(
            f"- Direct Contact Channels: {', '.join(contact_tokens)}."
        )
    if "AMOUNT" in by_prefix:
        summary_lines.append(
            f"- Financial Terms: Total referenced amounts include {', '.join(by_prefix['AMOUNT'])}."
        )
    if "API_KEY" in by_prefix or "CREDIT_CARD" in by_prefix or "SSN" in by_prefix or "ID_NUMBER" in by_prefix:
        sec_tokens = (
            by_prefix.get("API_KEY", [])
            + by_prefix.get("CREDIT_CARD", [])
            + by_prefix.get("SSN", [])
            + by_prefix.get("ID_NUMBER", [])
        )
        summary_lines.append(
            f"- Protected Credentials / IDs: {', '.join(sec_tokens)} (never exposed to upstream LLM)."
        )

    summary_lines.append("")
    summary_lines.append(
        f"Recommended Next Step: Confirm details with {placeholders[0]} before finalizing."
    )
    return "\n".join(summary_lines)


def _split_into_adversarial_chunks(text: str, chunk_size: int = 4) -> list[str]:
    """Split text into small chunks (often cutting through `[PLACEHOLDER_1]`) to exercise SSE buffering."""
    return [text[i : i + chunk_size] for i in range(0, len(text), chunk_size)] or [""]


def create_app(
    mock_mode: bool | None = None,
    upstream_url: str | None = None,
    engine: PromptShieldEngine | None = None,
) -> FastAPI:
    app = FastAPI(title="PromptShield Local Privacy Proxy", version="0.1.0")
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
        expose_headers=["X-PromptShield-Redacted-Count"],
    )

    resolved_mock = (
        mock_mode
        if mock_mode is not None
        else os.environ.get("PROMPTSHIELD_MOCK", "1") == "1"
    )
    resolved_upstream = upstream_url or os.environ.get(
        "PROMPTSHIELD_UPSTREAM_URL", "https://api.openai.com/v1"
    )
    shield = engine or PromptShieldEngine()

    app.state.mock_mode = resolved_mock
    app.state.upstream_url = resolved_upstream.rstrip("/")
    app.state.engine = shield

    @app.get("/", response_class=HTMLResponse)
    async def playground() -> HTMLResponse:
        html_path = STATIC_DIR / "index.html"
        if not html_path.exists():
            raise HTTPException(status_code=404, detail="Playground HTML not found")
        return HTMLResponse(content=html_path.read_text(encoding="utf-8"))

    @app.get("/health")
    async def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "mock_mode": app.state.mock_mode,
            "upstream_url": app.state.upstream_url,
            "vault_size": len(app.state.engine.vault),
        }

    @app.post("/v1/redact")
    async def redact_endpoint(payload: RedactRequest) -> dict[str, Any]:
        res = app.state.engine.redact(payload.text)
        return {
            "redacted_text": res.redacted_text,
            "entities": [
                {
                    "entity_type": e.entity_type,
                    "original": e.original,
                    "placeholder": e.placeholder,
                    "start": e.start,
                    "end": e.end,
                    "source": e.source,
                }
                for e in res.entities
            ],
            "mappings": res.mappings,
        }

    @app.post("/v1/restore")
    async def restore_endpoint(payload: RestoreRequest) -> dict[str, Any]:
        return {"restored_text": app.state.engine.restore(payload.text)}

    @app.get("/v1/mappings")
    async def get_mappings() -> dict[str, Any]:
        return {"mappings": app.state.engine.vault.export_mappings()}

    @app.post("/v1/mappings/clear")
    async def clear_mappings() -> dict[str, str]:
        app.state.engine.vault.clear()
        return {"status": "cleared"}

    @app.post("/v1/chat/completions")
    async def chat_completions(
        payload: ChatCompletionRequest, request: Request
    ) -> Any:
        redacted_messages, entities = app.state.engine.redact_messages(
            payload.messages
        )
        completion_id = f"chatcmpl-ps-{uuid.uuid4().hex[:12]}"
        created_ts = int(time.time())

        if app.state.mock_mode:
            raw_llm_text = _build_mock_llm_response(redacted_messages)

            if not payload.stream:
                restored_text = app.state.engine.restore(raw_llm_text)
                return JSONResponse(
                    content={
                        "id": completion_id,
                        "object": "chat.completion",
                        "created": created_ts,
                        "model": payload.model,
                        "choices": [
                            {
                                "index": 0,
                                "message": {
                                    "role": "assistant",
                                    "content": restored_text,
                                },
                                "finish_reason": "stop",
                            }
                        ],
                        "usage": {
                            "prompt_tokens": len(str(redacted_messages)) // 4,
                            "completion_tokens": len(restored_text) // 4,
                            "total_tokens": (len(str(redacted_messages)) + len(restored_text)) // 4,
                        },
                        "promptshield": {
                            "redacted_messages": redacted_messages,
                            "raw_llm_response": raw_llm_text,
                            "entities_redacted": len(entities),
                            "mappings": app.state.engine.vault.export_mappings(),
                        },
                    },
                    headers={"X-PromptShield-Redacted-Count": str(len(entities))},
                )

            async def _mock_sse_stream() -> AsyncIterator[str]:
                fsm = SSEBufferStateMachine(app.state.engine.vault)
                chunks = _split_into_adversarial_chunks(raw_llm_text, chunk_size=4)
                for piece in chunks:
                    restored_piece = fsm.feed(piece)
                    if restored_piece:
                        frame = {
                            "id": completion_id,
                            "object": "chat.completion.chunk",
                            "created": created_ts,
                            "model": payload.model,
                            "choices": [
                                {
                                    "index": 0,
                                    "delta": {"content": restored_piece},
                                    "finish_reason": None,
                                }
                            ],
                        }
                        yield f"data: {json.dumps(frame)}\n\n"
                    await asyncio.sleep(0.005)

                tail = fsm.flush()
                if tail:
                    frame = {
                        "id": completion_id,
                        "object": "chat.completion.chunk",
                        "created": created_ts,
                        "model": payload.model,
                        "choices": [
                            {
                                "index": 0,
                                "delta": {"content": tail},
                                "finish_reason": None,
                            }
                        ],
                    }
                    yield f"data: {json.dumps(frame)}\n\n"

                end_frame = {
                    "id": completion_id,
                    "object": "chat.completion.chunk",
                    "created": created_ts,
                    "model": payload.model,
                    "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}],
                }
                yield f"data: {json.dumps(end_frame)}\n\n"
                yield "data: [DONE]\n\n"

            return StreamingResponse(
                _mock_sse_stream(),
                media_type="text/event-stream",
                headers={
                    "Cache-Control": "no-cache",
                    "X-PromptShield-Redacted-Count": str(len(entities)),
                },
            )

        # Upstream forwarding mode
        upstream_endpoint = f"{app.state.upstream_url}/chat/completions"
        forward_headers = {"Content-Type": "application/json"}
        auth_header = request.headers.get("authorization")
        if auth_header:
            forward_headers["Authorization"] = auth_header
        elif os.environ.get("OPENAI_API_KEY"):
            forward_headers["Authorization"] = (
                f"Bearer {os.environ['OPENAI_API_KEY']}"
            )

        upstream_body = payload.model_dump(exclude_none=True)
        upstream_body["messages"] = redacted_messages

        if not payload.stream:
            async with httpx.AsyncClient(timeout=60.0) as client:
                resp = await client.post(
                    upstream_endpoint, headers=forward_headers, json=upstream_body
                )
            if resp.status_code >= 400:
                raise HTTPException(status_code=resp.status_code, detail=resp.text)
            data = resp.json()
            for choice in data.get("choices", []):
                msg = choice.get("message")
                if isinstance(msg, dict) and isinstance(msg.get("content"), str):
                    msg["content"] = app.state.engine.restore(msg["content"])
            return JSONResponse(
                content=data,
                headers={"X-PromptShield-Redacted-Count": str(len(entities))},
            )

        async def _upstream_sse_stream() -> AsyncIterator[str]:
            fsm = SSEBufferStateMachine(app.state.engine.vault)
            async with httpx.AsyncClient(timeout=120.0) as client:
                async with client.stream(
                    "POST",
                    upstream_endpoint,
                    headers=forward_headers,
                    json=upstream_body,
                ) as resp:
                    if resp.status_code >= 400:
                        err_text = await resp.aread()
                        yield f"data: {json.dumps({'error': err_text.decode('utf-8', 'replace')})}\n\n"
                        yield "data: [DONE]\n\n"
                        return

                    async for line in resp.aiter_lines():
                        if not line.startswith("data:"):
                            continue
                        raw_data = line[5:].strip()
                        if raw_data == "[DONE]":
                            tail = fsm.flush()
                            if tail:
                                tail_frame = {
                                    "id": completion_id,
                                    "object": "chat.completion.chunk",
                                    "created": created_ts,
                                    "model": payload.model,
                                    "choices": [
                                        {
                                            "index": 0,
                                            "delta": {"content": tail},
                                            "finish_reason": None,
                                        }
                                    ],
                                }
                                yield f"data: {json.dumps(tail_frame)}\n\n"
                            yield "data: [DONE]\n\n"
                            break
                        try:
                            chunk_obj = json.loads(raw_data)
                        except json.JSONDecodeError:
                            continue

                        for choice in chunk_obj.get("choices", []):
                            delta = choice.get("delta", {})
                            if isinstance(delta, dict) and isinstance(
                                delta.get("content"), str
                            ):
                                delta["content"] = fsm.feed(delta["content"])
                        yield f"data: {json.dumps(chunk_obj)}\n\n"

        return StreamingResponse(
            _upstream_sse_stream(),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache",
                "X-PromptShield-Redacted-Count": str(len(entities)),
            },
        )

    return app


app = create_app()


def main() -> None:
    parser = argparse.ArgumentParser(description="PromptShield Local Privacy Proxy")
    parser.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8000, help="Bind port (default: 8000)")
    parser.add_argument(
        "--mock",
        action="store_true",
        default=True,
        help="Run in built-in offline mock LLM mode (default: True)",
    )
    parser.add_argument(
        "--no-mock",
        dest="mock",
        action="store_false",
        help="Forward requests to --upstream instead of mock LLM",
    )
    parser.add_argument(
        "--upstream",
        default="https://api.openai.com/v1",
        help="Upstream OpenAI-compatible base URL when --no-mock is set",
    )
    args = parser.parse_args()

    configured_app = create_app(mock_mode=args.mock, upstream_url=args.upstream)
    uvicorn.run(configured_app, host=args.host, port=args.port)


if __name__ == "__main__":
    main()
