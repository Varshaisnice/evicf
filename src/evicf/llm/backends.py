"""Thin adapters so the rest of the code never cares which LLM is behind it."""
from __future__ import annotations

import json
import os
import urllib.request
from dataclasses import dataclass
from typing import Callable, Protocol


@dataclass
class LLMResponse:
    text: str
    in_tokens: int
    out_tokens: int  # billed output = visible answer + hidden reasoning
    reasoning_tokens: int = 0  # the hidden-reasoning part of out_tokens (0 when the backend does not report it)


class SystemInstructionUnsupported(RuntimeError):
    """The model rejected a separate system instruction; the backend now inlines the system text into the prompt (retry once)."""


def is_system_instruction_error(exc: BaseException) -> bool:
    low = str(exc).lower()
    return any(k in low for k in ("developer instruction", "system instruction", "system_instruction", "systeminstruction")) and any(
        k in low for k in ("not enabled", "not supported", "unsupported", "invalid", "not allowed"))


class Backend(Protocol):
    name: str
    model: str

    def generate(self, system: str, prompt: str, temperature: float, json_mode: bool) -> LLMResponse: ...


class GeminiBackend:
    name = "gemini"

    def __init__(self, model: str, api_key: str | None = None, thinking_budget: int | None = None, timeout_s: float | None = None) -> None:
        """`thinking_budget` None = the model's own default (what we measured and use); 0 would switch hidden reasoning off."""
        api_key = api_key or os.getenv("GEMINI_API_KEY") or os.getenv("GOOGLE_API_KEY")
        if not api_key:
            raise RuntimeError("Set GEMINI_API_KEY (copy .env.example to .env).")
        from google import genai  # imported lazily so tests run without the SDK
        from google.genai import types

        self.model = model
        self._types = types
        self.thinking_budget = thinking_budget
        self.system_mode = "native"  # becomes "inline" if the model rejects a separate system instruction
        # A hard per-call timeout: a hung request must FAIL (and be counted as a failure), never block a whole run for minutes.
        http = types.HttpOptions(timeout=int(timeout_s * 1000)) if timeout_s else None
        self._client = genai.Client(api_key=api_key, http_options=http)

    def generate(self, system: str, prompt: str, temperature: float, json_mode: bool) -> LLMResponse:
        extra = {}
        if self.thinking_budget is not None:
            extra["thinking_config"] = self._types.ThinkingConfig(thinking_budget=self.thinking_budget)
        inline = self.system_mode == "inline" and bool(system)
        contents = f"{system}\n\n----\n\n{prompt}" if inline else prompt
        cfg = self._types.GenerateContentConfig(
            system_instruction=None if inline else (system or None),
            temperature=temperature,
            response_mime_type="application/json" if json_mode else None,
            **extra,
        )
        try:
            resp = self._client.models.generate_content(model=self.model, contents=contents, config=cfg)
        except Exception as e:  # noqa: BLE001
            if system and not inline and is_system_instruction_error(e):
                self.system_mode = "inline"
                raise SystemInstructionUnsupported(str(e)[:200]) from e
            raise
        u = resp.usage_metadata
        in_t = (getattr(u, "prompt_token_count", 0) or 0) if u else 0
        # thinking tokens are billed as output
        think = (getattr(u, "thoughts_token_count", 0) or 0) if u else 0
        out_t = ((getattr(u, "candidates_token_count", 0) or 0) + think) if u else 0
        return LLMResponse(resp.text or "", in_t, out_t, think)


class OllamaBackend:
    name = "ollama"

    def __init__(self, model: str, base_url: str = "http://localhost:11434") -> None:
        self.model = model
        self._url = base_url.rstrip("/") + "/api/chat"

    def generate(self, system: str, prompt: str, temperature: float, json_mode: bool) -> LLMResponse:
        messages = ([{"role": "system", "content": system}] if system else []) + [
            {"role": "user", "content": prompt}
        ]
        body = {
            "model": self.model,
            "messages": messages,
            "stream": False,
            "options": {"temperature": temperature},
        }
        if json_mode:
            body["format"] = "json"
        req = urllib.request.Request(
            self._url, data=json.dumps(body).encode(), headers={"Content-Type": "application/json"}
        )
        with urllib.request.urlopen(req, timeout=300) as r:
            data = json.loads(r.read())
        return LLMResponse(
            data["message"]["content"], data.get("prompt_eval_count", 0), data.get("eval_count", 0)
        )


class MockBackend:
    """Offline backend for tests and dry runs. `responder(system, prompt) -> str`."""

    name = "mock"

    def __init__(self, responder: Callable[[str, str], str] | None = None, model: str = "mock-1") -> None:
        self.model = model
        self.responder = responder or (lambda s, p: '{"mock": true}')
        self.calls = 0

    def generate(self, system: str, prompt: str, temperature: float, json_mode: bool) -> LLMResponse:
        self.calls += 1
        text = self.responder(system, prompt)
        return LLMResponse(text, (len(system) + len(prompt)) // 4, len(text) // 4)
