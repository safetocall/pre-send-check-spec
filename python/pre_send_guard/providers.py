# SPDX-License-Identifier: MIT
"""Check providers.

A provider answers one question: what does it say about one address on one chain. It returns an
answer dict in the shape of the spec (``verdict``, ``reason``, ``not_checked``, optional
``complete`` / ``pending``) or raises :class:`ProviderError` / :class:`TimeoutError`.
The guard, not the provider, turns answers into allow / ask_human / block.

Two providers ship here:

- :class:`SafeToCallProvider`: calls the public MCP endpoint ``https://safetocall.xyz/mcp``
  (tool ``check_contract_before_send``). Standard library only.
- :class:`AllowlistProvider`: no network. Addresses on the list get ``no_flags_found``; any
  other address gets ``caution`` (so the default policy asks a human).

Write your own by subclassing :class:`Provider`, or pass any object with ``name`` and ``check``.
"""

from __future__ import annotations

import json
import socket
import urllib.error
import urllib.request
from collections.abc import Iterable
from typing import Any, Protocol

SAFETOCALL_MCP = "https://safetocall.xyz/mcp"
MCP_TOOL = "check_contract_before_send"
MCP_PROTOCOL_VERSION = "2025-06-18"
USER_AGENT = "pre-send-guard/0.1"
MAX_BODY = 2 * 1024 * 1024


class ProviderError(Exception):
    """A provider could not give an answer.

    ``kind`` is one of ``rate_limited``, ``http_error``, ``network``, ``protocol``, ``refused``.
    """

    def __init__(self, kind: str, detail: str = "") -> None:
        super().__init__(f"{kind}: {detail}" if detail else kind)
        self.kind = kind
        self.detail = detail


class Provider(Protocol):
    name: str

    def check(self, chain_id: int, address: str, timeout_s: float) -> dict[str, Any]: ...


def parse_mcp_body(text: str) -> dict[str, Any]:
    """The tool answer from a JSON-RPC ``tools/call`` response (plain JSON or SSE)."""
    stripped = text.strip()
    candidates = [stripped]
    if not stripped.startswith("{"):
        candidates = [ln[5:].strip() for ln in stripped.splitlines() if ln.startswith("data:")][::-1]
    message = None
    for candidate in candidates:
        try:
            parsed = json.loads(candidate)
        except ValueError:
            continue
        if isinstance(parsed, dict):
            message = parsed
            break
    if message is None:
        raise ProviderError("protocol", "answer was not JSON-RPC")
    if "error" in message:
        raise ProviderError("protocol", f"JSON-RPC error {json.dumps(message['error'])[:200]}")
    result = message.get("result")
    if not isinstance(result, dict):
        raise ProviderError("protocol", "JSON-RPC answer has no result")
    data: Any = None
    for item in result.get("content") or []:
        if isinstance(item, dict) and item.get("type") == "text":
            try:
                data = json.loads(item.get("text") or "")
            except ValueError:
                data = None
            break
    if not isinstance(data, dict) and isinstance(result.get("structuredContent"), dict):
        data = result["structuredContent"]
    if result.get("isError"):
        detail = data.get("error") if isinstance(data, dict) else None
        raise ProviderError("refused", str(detail or "tool returned isError")[:200])
    if not isinstance(data, dict):
        raise ProviderError("protocol", "tool answer had no JSON content")
    return data


class SafeToCallProvider:
    """SafeToCall over its public MCP endpoint (free tier, no key, rate-limited)."""

    name = "safetocall"

    def __init__(self, endpoint: str = SAFETOCALL_MCP, headers: dict[str, str] | None = None) -> None:
        self.endpoint = endpoint
        self.extra_headers = dict(headers or {})

    def check(self, chain_id: int, address: str, timeout_s: float) -> dict[str, Any]:
        body = json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": MCP_TOOL, "arguments": {"chain_id": chain_id, "address": address}},
            }
        ).encode()
        headers = {
            "content-type": "application/json",
            "accept": "application/json, text/event-stream",
            "mcp-protocol-version": MCP_PROTOCOL_VERSION,
            "user-agent": USER_AGENT,
            **self.extra_headers,
        }
        request = urllib.request.Request(self.endpoint, data=body, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(request, timeout=timeout_s) as response:  # noqa: S310
                text = response.read(MAX_BODY + 1).decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            if e.code == 429:
                raise ProviderError("rate_limited", "HTTP 429") from None
            raise ProviderError("http_error", f"HTTP {e.code}") from None
        except (TimeoutError, socket.timeout) as e:
            raise TimeoutError(f"no answer within {timeout_s} s") from e
        except urllib.error.URLError as e:
            if isinstance(e.reason, (TimeoutError, socket.timeout)):
                raise TimeoutError(f"no answer within {timeout_s} s") from e
            raise ProviderError("network", str(e.reason)[:200]) from None
        except OSError as e:
            raise ProviderError("network", f"{type(e).__name__}: {e}"[:200]) from None
        if len(text) > MAX_BODY:
            raise ProviderError("protocol", "answer too large")
        return parse_mcp_body(text)


class AllowlistProvider:
    """Offline provider: listed addresses get ``no_flags_found``, others ``caution``."""

    name = "allowlist"
    NOT_CHECKED = ["everything except membership of the local allowlist (no onchain data is read)"]

    def __init__(self, addresses: Iterable[str], chain_ids: Iterable[int] | None = None) -> None:
        self.addresses = {a.lower() for a in addresses}
        self.chain_ids = set(chain_ids) if chain_ids is not None else None

    def check(self, chain_id: int, address: str, timeout_s: float) -> dict[str, Any]:
        listed = address.lower() in self.addresses and (
            self.chain_ids is None or chain_id in self.chain_ids
        )
        return {
            "verdict": "no_flags_found" if listed else "caution",
            "reason": "address is on the local allowlist" if listed else "address is not on the local allowlist",
            "not_checked": list(self.NOT_CHECKED),
        }
