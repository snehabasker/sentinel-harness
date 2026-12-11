"""Chat backends with tool calling: Mistral API (La Plateforme) and a local Mistral model via Ollama.

Both speak one message format (system / user / assistant-with-tool_calls / tool), so the agent loop and
its eval are identical whether the model runs in Mistral's cloud or on the client's own GPU.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import time
from dataclasses import dataclass, field
from typing import Any, Protocol

import httpx

_MALFORMED_CALL = re.compile(r"invalid character|error parsing tool call|unexpected end of JSON", re.I)


@dataclass
class ToolCall:
    id: str
    name: str
    arguments: dict[str, Any]
    raw_arguments: str = ""
    parse_error: str | None = None


@dataclass
class ChatResult:
    content: str
    tool_calls: list[ToolCall] = field(default_factory=list)
    input_tokens: int = 0
    output_tokens: int = 0


class ChatModel(Protocol):
    name: str

    def chat(self, messages: list[dict], tools: list[dict]) -> ChatResult: ...


def new_call_id() -> str:
    # Mistral requires tool call ids of exactly 9 alphanumeric characters.
    alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
    return "".join(secrets.choice(alphabet) for _ in range(9))


def _parse_args(raw: Any) -> tuple[dict, str, str | None]:
    if isinstance(raw, dict):
        return raw, json.dumps(raw), None
    text = raw or "{}"
    try:
        value = json.loads(text)
    except json.JSONDecodeError as e:
        return {}, text, f"arguments are not valid JSON: {e}"
    if not isinstance(value, dict):
        return {}, text, "arguments must be a JSON object"
    return value, text, None


class MistralChat:
    """Mistral API via the official SDK. Needs MISTRAL_API_KEY."""

    def __init__(self, model: str = "mistral-medium-latest", api_key: str | None = None,
                 max_retries: int = 4, client: Any = None):
        self.name = f"mistral:{model}"
        self.model = model
        self.max_retries = max_retries
        if client is None:
            from mistralai.client import Mistral

            key = api_key or os.environ.get("MISTRAL_API_KEY")
            if not key:
                raise RuntimeError("MISTRAL_API_KEY is not set (put it in .env)")
            client = Mistral(api_key=key)
        self.client = client

    def chat(self, messages: list[dict], tools: list[dict]) -> ChatResult:
        for attempt in range(self.max_retries + 1):
            try:
                resp = self.client.chat.complete(
                    model=self.model, messages=messages, tools=tools or None,
                    tool_choice="any" if tools else None, temperature=0.0, random_seed=0,
                    parallel_tool_calls=False,
                )
                break
            except Exception as e:  # SDK raises typed errors carrying status_code
                status = getattr(e, "status_code", None)
                transient = status in (429, 500, 502, 503, 504) or isinstance(e, httpx.TransportError)
                if not transient or attempt == self.max_retries:
                    raise
                time.sleep(min(30, 2 ** attempt * 2))
        msg = resp.choices[0].message
        calls = []
        for tc in msg.tool_calls or []:
            args, raw, err = _parse_args(tc.function.arguments)
            calls.append(ToolCall(tc.id or new_call_id(), tc.function.name, args, raw, err))
        content = msg.content if isinstance(msg.content, str) else ""
        usage = resp.usage
        return ChatResult(content or "", calls, usage.prompt_tokens or 0, usage.completion_tokens or 0)


class OllamaChat:
    """A Mistral-family model served locally by Ollama (on-prem / air-gapped deployments)."""

    def __init__(self, model: str = "ministral-3:8b", host: str | None = None,
                 transport: httpx.BaseTransport | None = None, timeout: float = 300.0,
                 num_ctx: int | None = None):
        self.name = f"ollama:{model}"
        self.model = model
        # 8k fits an 8B model fully on an 8 GB GPU; triage prompts stay well under it.
        self.num_ctx = num_ctx or int(os.environ.get("OLLAMA_NUM_CTX", "8192"))
        base = host or os.environ.get("OLLAMA_HOST", "http://localhost:11434")
        if not base.startswith("http"):
            base = f"http://{base}"
        self.http = httpx.Client(base_url=base, timeout=timeout, transport=transport)

    @staticmethod
    def _to_ollama(messages: list[dict]) -> list[dict]:
        out = []
        for m in messages:
            if m["role"] == "assistant" and m.get("tool_calls"):
                out.append({"role": "assistant", "content": m.get("content") or "", "tool_calls": [
                    {"function": {"name": c["function"]["name"],
                                  "arguments": _parse_args(c["function"]["arguments"])[0]}}
                    for c in m["tool_calls"]]})
            elif m["role"] == "tool":
                out.append({"role": "tool", "content": m["content"], "tool_name": m.get("name", "")})
            else:
                out.append({"role": m["role"], "content": m["content"]})
        return out

    def chat(self, messages: list[dict], tools: list[dict]) -> ChatResult:
        r = self.http.post("/api/chat", json={
            "model": self.model, "messages": self._to_ollama(messages), "tools": tools, "stream": False,
            "options": {"temperature": 0, "seed": 0, "num_ctx": self.num_ctx},
        })
        if r.status_code == 500 and _MALFORMED_CALL.search(r.text):
            # The model wrote a tool call Ollama could not parse (e.g. `"a" + "b"` inside JSON).
            # That is the model's mistake: hand it back as a tool error so the loop can recover.
            err = r.json().get("error", r.text)[:300]
            return ChatResult("", [ToolCall(new_call_id(), "malformed_tool_call", {}, "{}",
                                            f"your tool call was not valid JSON ({err}); "
                                            "call the tool again with plain JSON string values")])
        if r.status_code >= 400:
            raise RuntimeError(f"ollama {r.status_code}: {r.text[:500]}")
        data = r.json()
        used = data.get("prompt_eval_count", 0)
        if used >= self.num_ctx - 16:
            # Ollama silently drops the start of an over-long prompt (the system prompt!) — refuse.
            raise RuntimeError(f"context overflow: prompt used {used} of num_ctx={self.num_ctx}")
        msg = data.get("message", {})
        calls = []
        for tc in msg.get("tool_calls") or []:
            args, raw, err = _parse_args(tc["function"].get("arguments"))
            calls.append(ToolCall(new_call_id(), tc["function"]["name"], args, raw, err))
        return ChatResult(msg.get("content") or "", calls,
                          data.get("prompt_eval_count", 0), data.get("eval_count", 0))


def make_model(backend: str, model: str | None = None) -> ChatModel:
    if backend == "mistral":
        return MistralChat(model or "mistral-medium-latest")
    if backend == "ollama":
        return OllamaChat(model or "ministral-3:8b")
    raise ValueError(f"unknown backend {backend!r} (expected mistral or ollama)")
