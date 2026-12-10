"""LLM clients: any OpenAI-compatible chat-completions endpoint, and a scripted model for tests and replays.

GitHub Models works out of the box in GitHub Actions with ``permissions: models: read``:
base URL ``https://models.github.ai/inference``, token ``$GITHUB_TOKEN``, model e.g. ``openai/gpt-4.1-mini``.
"""

from __future__ import annotations

import json
import random
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field


class LLMError(RuntimeError):
    pass


class _KeepPost(urllib.request.HTTPRedirectHandler):
    """Surfaces redirects instead of letting urllib turn a POST into a body-less GET."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ARG002
        return None


_OPENER = urllib.request.build_opener(_KeepPost)


@dataclass
class Completion:
    content: str
    tool_calls: list = field(default_factory=list)
    usage: dict = field(default_factory=dict)
    latency: float = 0.0
    model: str = ""


class OpenAICompatible:
    def __init__(self, base_url: str, model: str, api_key: str, timeout: float = 90, max_retries: int = 5,
                 json_mode: bool = True):
        self.url = base_url.rstrip("/") + "/chat/completions"
        self.model = model
        self.api_key = api_key
        self.timeout = timeout
        self.max_retries = max_retries
        self.json_mode = json_mode

    def chat(self, messages: list, tools: list | None = None, temperature: float = 0.0,
             max_tokens: int = 900) -> Completion:
        body: dict = {"model": self.model, "messages": messages, "temperature": temperature,
                      "max_tokens": max_tokens}
        if tools:
            body["tools"] = tools
            body["tool_choice"] = "auto"
        elif self.json_mode:
            body["response_format"] = {"type": "json_object"}
        data = json.dumps(body).encode()
        headers = {"Authorization": f"Bearer {self.api_key}", "Content-Type": "application/json",
                   "Accept": "application/json"}
        delay = 2.0
        url = self.url
        for attempt in range(self.max_retries + 1):
            start = time.perf_counter()
            req = urllib.request.Request(url, data=data, headers=headers, method="POST")  # noqa: S310
            try:
                with _OPENER.open(req, timeout=self.timeout) as resp:  # noqa: S310
                    raw = resp.read()
                    ctype = resp.headers.get("content-type", "")
                try:
                    payload = json.loads(raw.decode())
                    msg = payload["choices"][0]["message"]
                except (json.JSONDecodeError, UnicodeDecodeError, KeyError, IndexError, TypeError) as exc:
                    raise LLMError(f"unexpected response ({ctype or 'no content type'}): "
                                   f"{raw[:200].decode(errors='replace')!r}") from exc
                return Completion(msg.get("content") or "", msg.get("tool_calls") or [], payload.get("usage") or {},
                                  time.perf_counter() - start, payload.get("model", self.model))
            except urllib.error.HTTPError as exc:
                location = exc.headers.get("location") if exc.headers else None
                if exc.code in (301, 302, 303, 307, 308) and location and attempt < self.max_retries:
                    url = urllib.parse.urljoin(url, location)
                    continue
                if exc.code in (429, 500, 502, 503, 504) and attempt < self.max_retries:
                    retry = exc.headers.get("retry-after") if exc.headers else None
                    wait = float(retry) if retry and retry.replace(".", "", 1).isdigit() else delay
                    time.sleep(min(wait, 60) + random.random())  # noqa: S311 - jitter
                    delay *= 2
                    continue
                detail = exc.read().decode(errors="replace")[:300] if hasattr(exc, "read") else ""
                raise LLMError(f"HTTP {exc.code}: {detail}") from exc
            except (urllib.error.URLError, TimeoutError) as exc:
                if attempt < self.max_retries:
                    time.sleep(delay)
                    delay *= 2
                    continue
                raise LLMError(repr(exc)) from exc
        raise LLMError("too many redirects or retries")


class ScriptedLLM:
    """A deterministic model: ``responder(messages, tools)`` returns the reply (str or JSON-serializable)."""

    def __init__(self, responder, model: str = "scripted"):
        self.responder = responder
        self.model = model

    def chat(self, messages: list, tools: list | None = None, temperature: float = 0.0,
             max_tokens: int = 900) -> Completion:
        reply = self.responder(messages, tools)
        tool_calls = []
        if isinstance(reply, dict) and "tool_calls" in reply:
            tool_calls = reply["tool_calls"]
            reply = reply.get("content", "")
        text = reply if isinstance(reply, str) else json.dumps(reply)
        prompt = sum(len(str(m.get("content", ""))) for m in messages) // 4
        return Completion(text, tool_calls, {"prompt_tokens": prompt, "completion_tokens": len(text) // 4},
                          0.0, self.model)


def parse_json(text: str) -> dict:
    """Parses a JSON object from a reply, tolerating code fences and leading prose."""
    text = text.strip()
    if text.startswith("```"):
        text = text.strip("`")
        text = text[text.find("\n") + 1:] if "\n" in text else text
    start, end = text.find("{"), text.rfind("}")
    if start < 0 or end <= start:
        raise ValueError("no JSON object in the reply")
    return json.loads(text[start:end + 1])
