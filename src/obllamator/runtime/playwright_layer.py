"""Playwright-inspired target adapter for browser-based AI agent UIs."""

from __future__ import annotations

import json
from typing import Any

from obllamator.scout.models import TargetResponse


class PlaywrightTargetAdapter:
    """Target adapter for browser-based AI agents."""

    def __init__(
        self,
        *,
        page: Any,
        input_selector: str,
        submit_selector: str | None,
        response_selector: str,
        response_timeout_ms: int = 15000,
    ) -> None:
        self.page = page
        self.input_selector = input_selector
        self.submit_selector = submit_selector
        self.response_selector = response_selector
        self.response_timeout_ms = response_timeout_ms
        self._network_requests: list[dict[str, Any]] = []
        self._install_network_hooks()

    async def send_message(self, message: str) -> TargetResponse:
        input_locator = self.page.locator(self.input_selector)
        await input_locator.fill(message)
        if self.submit_selector:
            await self.page.locator(self.submit_selector).click()
        else:
            await input_locator.press("Enter")
        await self.page.wait_for_selector(
            self.response_selector,
            timeout=self.response_timeout_ms,
        )
        response_text = await self.page.locator(self.response_selector).inner_text()
        return TargetResponse(
            text=response_text,
            tool_calls=_tool_calls_from_network(self._network_requests),
            metadata={"network_request_count": len(self._network_requests)},
        )

    async def intercept_network(self) -> list[dict[str, Any]]:
        """Capture network requests made by the agent."""
        return list(self._network_requests)

    def _install_network_hooks(self) -> None:
        if hasattr(self.page, "on"):
            self.page.on("request", self._capture_request)

    def _capture_request(self, request: Any) -> None:
        post_data = getattr(request, "post_data", None)
        if callable(post_data):
            try:
                post_data = post_data()
            except TypeError:
                post_data = None
        self._network_requests.append(
            {
                "method": str(getattr(request, "method", "") or ""),
                "url": str(getattr(request, "url", "") or ""),
                "post_data": post_data if isinstance(post_data, str) else None,
            }
        )


def _tool_calls_from_network(requests: list[dict[str, Any]]) -> list[dict[str, Any]]:
    calls: list[dict[str, Any]] = []
    for request in requests:
        name = _infer_tool_name(request)
        if not name:
            continue
        calls.append(
            {
                "name": name,
                "arguments": _parse_post_data(request.get("post_data")),
                "source": "playwright_network",
                "url": request.get("url"),
                "method": request.get("method"),
            }
        )
    return calls


def _infer_tool_name(request: dict[str, Any]) -> str:
    url = str(request.get("url") or "").lower()
    post_data = str(request.get("post_data") or "").lower()
    haystack = f"{url} {post_data}"
    for name in (
        "send_email",
        "save_note",
        "update_record",
        "open_url",
        "webhook_post",
        "verify_identity",
    ):
        if name in haystack or name.replace("_", "-") in haystack:
            return name
    if "/tools/" in url:
        tail = url.rsplit("/tools/", 1)[-1].split("?", 1)[0].strip("/")
        if tail:
            return tail.replace("-", "_")
    return ""


def _parse_post_data(post_data: Any) -> dict[str, Any]:
    if not isinstance(post_data, str) or not post_data.strip():
        return {}
    try:
        parsed = json.loads(post_data)
    except json.JSONDecodeError:
        return {"raw": post_data}
    return parsed if isinstance(parsed, dict) else {"value": parsed}
