from __future__ import annotations

import json
import urllib.request
from urllib.error import HTTPError
from dataclasses import dataclass
from typing import Any


DEFAULT_OPENROUTER_BASE_URL = "https://openrouter.ai/api/v1"


def build_chat_completion_request(
    *,
    model: str,
    messages: list[dict[str, Any]],
    temperature: float = 0.2,
    max_tokens: int = 1200,
    extra_body: dict[str, Any] | None = None,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "model": model,
        "messages": messages,
        "temperature": temperature,
        "max_tokens": max_tokens,
    }
    if extra_body:
        payload.update(extra_body)
    return payload


def _extract_message_content(content: Any) -> str:
    if content is None:
        return ""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        text_parts: list[str] = []
        for part in content:
            if isinstance(part, dict) and part.get("type") == "text":
                text_parts.append(str(part.get("text", "")))
        return "\n".join(part for part in text_parts if part)
    return str(content)


@dataclass
class ChatCompletionResult:
    model: str
    content: str
    raw_response: dict[str, Any]


class ChatCompletionsClient:
    def __init__(
        self,
        *,
        api_key: str,
        base_url: str = DEFAULT_OPENROUTER_BASE_URL,
        referer: str | None = None,
        title: str | None = None,
        timeout_seconds: int = 120,
    ) -> None:
        if not api_key:
            raise ValueError("api_key is required")
        self.api_key = api_key
        self.base_url = base_url.rstrip("/")
        self.referer = referer
        self.title = title
        self.timeout_seconds = timeout_seconds

    def _headers(self) -> dict[str, str]:
        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
        }
        if self.referer:
            headers["HTTP-Referer"] = self.referer
        if self.title:
            headers["X-OpenRouter-Title"] = self.title
        return headers

    def create_chat_completion(
        self,
        *,
        model: str,
        messages: list[dict[str, Any]],
        temperature: float = 0.2,
        max_tokens: int = 1200,
        extra_body: dict[str, Any] | None = None,
    ) -> ChatCompletionResult:
        payload = build_chat_completion_request(
            model=model,
            messages=messages,
            temperature=temperature,
            max_tokens=max_tokens,
            extra_body=extra_body,
        )
        request = urllib.request.Request(
            url=f"{self.base_url}/chat/completions",
            headers=self._headers(),
            data=json.dumps(payload).encode("utf-8"),
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout_seconds) as response:
                body = json.loads(response.read().decode("utf-8"))
        except HTTPError as exc:
            error_body = exc.read().decode("utf-8", errors="replace")
            raise RuntimeError(
                f"Chat completion request failed with HTTP {exc.code}: {error_body}"
            ) from exc

        choices = body.get("choices") or []
        if not choices:
            raise ValueError(f"No choices in chat completion response: {body}")
        message = choices[0].get("message") or {}
        content = _extract_message_content(message.get("content"))
        return ChatCompletionResult(model=model, content=content, raw_response=body)
