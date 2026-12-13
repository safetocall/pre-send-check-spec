# SPDX-License-Identifier: MIT
"""A stub provider for offline tests and the conformance vectors (vectors/vectors.json)."""

from __future__ import annotations

import time
from collections.abc import Mapping
from typing import Any

from .providers import ProviderError


class StubProvider:
    """Answers from a table keyed by lower-case address.

    Each entry is one of:

    - ``{"answer": {...}}``: return this answer;
    - ``{"error": "rate_limited" | "http_error" | "network" | "protocol" | "refused"}``;
    - ``{"timeout": true}``: raise ``TimeoutError``;
    - ``{"delay_ms": n, ...}``: sleep first (to test the guard's own time budget).

    An address missing from the table raises ``ProviderError("protocol", "not stubbed")``.
    """

    def __init__(self, table: Mapping[str, Mapping[str, Any]], name: str = "stub") -> None:
        self.table = {k.lower(): v for k, v in table.items()}
        self.name = name
        self.calls: list[tuple[int, str, float]] = []

    def check(self, chain_id: int, address: str, timeout_s: float) -> dict[str, Any]:
        self.calls.append((chain_id, address.lower(), timeout_s))
        entry = self.table.get(address.lower())
        if entry is None:
            raise ProviderError("protocol", f"{address} not stubbed")
        if entry.get("delay_ms"):
            time.sleep(entry["delay_ms"] / 1000)
        if entry.get("timeout"):
            raise TimeoutError("stub timeout")
        if entry.get("error"):
            raise ProviderError(entry["error"], "stub error")
        answer = entry["answer"]
        return dict(answer) if isinstance(answer, Mapping) else answer
