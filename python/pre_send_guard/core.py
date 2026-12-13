# SPDX-License-Identifier: MIT
"""The guard: one transaction in, one decision out (allow / ask_human / block).

Rules (SPEC.md section 4):

- any check answer ``stop``                                   -> block
- ``caution``                                                 -> ask_human (policy ``on_caution``)
- ``no_flags_found`` with a non-empty ``not_checked`` list,
  and not marked partial                                      -> allow
- timeout, error, rate limit, partial answer, unknown verdict,
  missing ``not_checked``, calldata that does not decode       -> ask_human, never allow
- several addresses or providers: any block blocks, else any ask_human asks, else allow
- ``headless=True`` (nobody to ask): ask_human becomes block, with ``retry_after_s``

The raw provider answers are kept on the decision for an audit log (``Decision.audit()``).
"""

from __future__ import annotations

import asyncio
import concurrent.futures
import time
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from .calldata import ADDRESS_RE, CalldataError, decode
from .providers import Provider, ProviderError, SafeToCallProvider

SPEC_VERSION = "psch/0.1"
DECISIONS = ("allow", "ask_human", "block")
VERDICTS = ("no_flags_found", "caution", "stop")
ON_CAUTION = ("ask_human", "block", "allow")
_RANK = {"allow": 0, "ask_human": 1, "block": 2}


@dataclass
class Policy:
    """How answers become decisions.

    Args:
        on_caution: ``ask_human`` (default) | ``block`` | ``allow``.
        headless: True when no human can be asked: ``ask_human`` becomes ``block``.
        timeout_s: Time budget for all checks of one transaction (default 1.5 s). Run
            :meth:`Guard.precheck` earlier (at quote or plan time) so this call meets a warm answer.
        retry_after_s: Suggested wait returned with a decision caused by a timeout, a rate limit
            or a partial answer, when the provider gave none.
    """

    on_caution: str = "ask_human"
    headless: bool = False
    timeout_s: float = 1.5
    retry_after_s: float = 5.0

    def __post_init__(self) -> None:
        if self.on_caution not in ON_CAUTION:
            raise ValueError(f"on_caution: expected one of {ON_CAUTION}, got {self.on_caution!r}")
        if not (0 < float(self.timeout_s) <= 60):
            raise ValueError("timeout_s must be > 0 and <= 60")

    def to_dict(self) -> dict[str, Any]:
        return {
            "on_caution": self.on_caution,
            "headless": self.headless,
            "timeout_s": self.timeout_s,
        }


@dataclass
class Check:
    """One provider's answer about one address."""

    provider: str
    role: str
    address: str
    outcome: str
    reason: str
    verdict: str | None = None
    complete: bool | None = None
    not_checked_count: int | None = None
    error: str | None = None
    elapsed_ms: int = 0
    retry_after_s: float | None = None
    raw: Any = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "provider": self.provider,
            "role": self.role,
            "address": self.address,
            "outcome": self.outcome,
            "reason": self.reason,
            "verdict": self.verdict,
            "complete": self.complete,
            "not_checked_count": self.not_checked_count,
            "error": self.error,
            "elapsed_ms": self.elapsed_ms,
            "raw": self.raw,
        }


@dataclass
class Decision:
    decision: str
    reasons: list[str]
    request: dict[str, Any]
    targets: list[tuple[str, str]] = field(default_factory=list)
    checks: list[Check] = field(default_factory=list)
    call: str | None = None
    retry_after_s: float | None = None
    policy: dict[str, Any] = field(default_factory=dict)
    at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat(timespec="milliseconds"))

    @property
    def reason(self) -> str:
        return "; ".join(self.reasons)

    @property
    def allowed(self) -> bool:
        return self.decision == "allow"

    def to_dict(self) -> dict[str, Any]:
        """The decision as the spec's response object (without raw answers)."""
        out: dict[str, Any] = {"decision": self.decision, "reason": self.reason, "reasons": list(self.reasons)}
        if self.retry_after_s is not None:
            out["retry_after_s"] = self.retry_after_s
        out["checks"] = [
            {k: v for k, v in c.to_dict().items() if k != "raw"} for c in self.checks
        ]
        return out

    def audit(self) -> dict[str, Any]:
        """Everything needed to replay the decision later, raw answers included."""
        return {
            "spec": SPEC_VERSION,
            "at": self.at,
            "request": self.request,
            "decision": self.decision,
            "reasons": list(self.reasons),
            "retry_after_s": self.retry_after_s,
            "policy": self.policy,
            "call": self.call,
            "targets": [{"role": r, "address": a} for r, a in self.targets],
            "checks": [c.to_dict() for c in self.checks],
        }


# ------------------------------------------------------------------ request


def _quantity(value: Any) -> str | None:
    """A non-negative integer as a decimal string (from int, decimal string or 0x hex)."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return str(value) if value >= 0 else None
    if isinstance(value, str):
        v = value.strip()
        try:
            n = int(v, 16) if v.lower().startswith("0x") else int(v, 10)
        except ValueError:
            return None
        return str(n) if n >= 0 else None
    return None


def normalize_request(tx: Mapping[str, Any]) -> tuple[dict[str, Any], str | None]:
    """The request in canonical form (``chain_id, from, to, value, data``) and a problem, if any.

    Accepts ``chainId`` for ``chain_id`` and ``input`` for ``data``. ``value`` may be an int, a
    decimal string or a 0x hex string; it is returned as a decimal string.
    """
    if not isinstance(tx, Mapping):
        return {}, "request is not an object"
    chain = tx.get("chain_id", tx.get("chainId"))
    if isinstance(chain, str) and chain.strip().isdigit():
        chain = int(chain.strip())
    data = tx.get("data", tx.get("input"))
    data = "0x" if data in (None, "") else data
    value = _quantity(tx.get("value", 0))
    req = {
        "chain_id": chain,
        "from": tx.get("from"),
        "to": tx.get("to"),
        "value": value if value is not None else tx.get("value"),
        "data": data,
    }
    if isinstance(chain, bool) or not isinstance(chain, int) or chain <= 0:
        return req, "chain_id is not a positive integer"
    if req["to"] is not None and (not isinstance(req["to"], str) or not ADDRESS_RE.match(req["to"])):
        return req, "to is not a 0x address"
    if req["from"] is not None and (not isinstance(req["from"], str) or not ADDRESS_RE.match(req["from"])):
        return req, "from is not a 0x address"
    if value is None:
        return req, "value is not a non-negative integer"
    if not isinstance(data, str) or not data.startswith(("0x", "0X")):
        return req, "data is not a 0x hex string"
    return req, None


def targets_of(req: Mapping[str, Any]) -> tuple[str | None, list[tuple[str, str]], str | None]:
    """``(call name, [(role, address)], calldata problem)``; ``to`` first, duplicates removed."""
    out: list[tuple[str, str]] = []
    if req.get("to"):
        out.append(("to", req["to"]))
    problem = None
    try:
        call, extra = decode(req.get("data"))
    except CalldataError as e:
        call, extra, problem = None, [], str(e)
    seen = {a.lower() for _, a in out}
    for role, address in extra:
        if address.lower() not in seen:
            seen.add(address.lower())
            out.append((role, address))
    return call, out, problem


# ------------------------------------------------------------------ answers


def classify(answer: Any, policy: Policy) -> tuple[str, str, str | None, bool | None, int | None, float | None]:
    """``(outcome, short reason, verdict, complete, not_checked_count, retry_after_s)``."""
    if not isinstance(answer, Mapping):
        return "ask_human", "answer is not an object", None, None, None, None
    verdict = answer.get("verdict")
    text = str(answer.get("reason") or "").strip()
    not_checked = answer.get("not_checked")
    nc_count = len(not_checked) if isinstance(not_checked, list) else None
    pending = answer.get("pending")
    partial = answer.get("complete") is False or bool(pending)
    complete = not partial
    retry = None
    if isinstance(pending, Mapping):
        try:
            retry = float(pending.get("retry_after_s"))
        except (TypeError, ValueError):
            retry = None
    if verdict not in VERDICTS:
        shown = repr(verdict)[:40]
        return "ask_human", f"no usable verdict (got {shown})", None, complete, nc_count, retry
    if verdict == "stop":
        return "block", f"stop: {text or 'no reason given'}", verdict, complete, nc_count, retry
    if not nc_count:
        short = f"{verdict} but the answer lists nothing under not_checked"
        return "ask_human", short, verdict, complete, nc_count, retry
    if partial:
        return "ask_human", f"answer not complete yet ({verdict} so far)", verdict, complete, nc_count, retry
    if verdict == "caution":
        return policy.on_caution, f"caution: {text or 'no reason given'}", verdict, complete, nc_count, retry
    return "allow", f"no flags found ({nc_count} items not checked)", verdict, complete, nc_count, retry


def _ask_check(provider: Any, chain_id: int, role: str, address: str, timeout_s: float, policy: Policy) -> Check:
    name = str(getattr(provider, "name", type(provider).__name__))
    t0 = time.monotonic()
    try:
        answer = provider.check(chain_id, address, timeout_s)
    except TimeoutError as e:
        ms = int((time.monotonic() - t0) * 1000)
        return Check(name, role, address, "ask_human", f"{name}: no answer for {role} {address} within the time budget",
                     error=f"timeout: {e}"[:200], elapsed_ms=ms, retry_after_s=policy.retry_after_s)
    except ProviderError as e:
        ms = int((time.monotonic() - t0) * 1000)
        retry = policy.retry_after_s if e.kind in ("rate_limited", "network", "http_error") else None
        return Check(name, role, address, "ask_human", f"{name}: check of {role} {address} failed ({e.kind})",
                     error=str(e)[:200], elapsed_ms=ms, retry_after_s=retry)
    except Exception as e:  # a provider bug must not become an allow
        ms = int((time.monotonic() - t0) * 1000)
        return Check(name, role, address, "ask_human", f"{name}: check of {role} {address} failed",
                     error=f"{type(e).__name__}: {e}"[:200], elapsed_ms=ms)
    ms = int((time.monotonic() - t0) * 1000)
    outcome, short, verdict, complete, nc, retry = classify(answer, policy)
    if outcome == "ask_human" and verdict != "caution" and retry is None:
        retry = policy.retry_after_s
    return Check(name, role, address, outcome, f"{name} on {role} {address}: {short}", verdict=verdict,
                 complete=complete, not_checked_count=nc, elapsed_ms=ms, retry_after_s=retry, raw=answer)


# ------------------------------------------------------------------ guard


class Guard:
    """Pre-send guard. ``providers`` default to ``[SafeToCallProvider()]``; all must agree (AND)."""

    def __init__(self, providers: Iterable[Provider] | None = None, policy: Policy | None = None) -> None:
        self.providers = list(providers) if providers is not None else [SafeToCallProvider()]
        if not self.providers:
            raise ValueError("at least one provider is needed")
        self.policy = policy or Policy()

    def _final(self, d: Decision) -> Decision:
        if d.decision == "ask_human" and self.policy.headless:
            d.decision = "block"
            d.reasons = ["no human available (headless): " + r for r in d.reasons] or [
                "no human available (headless)"
            ]
        if d.decision == "allow":
            d.retry_after_s = None
        return d

    def check(self, tx: Mapping[str, Any]) -> Decision:
        """Decide one transaction. Never raises for provider problems; never returns allow for them."""
        req, problem = normalize_request(tx)
        base = Decision("ask_human", [], req, policy=self.policy.to_dict())
        if problem:
            base.reasons = [f"request not understood: {problem}"]
            return self._final(base)
        if not req["to"]:
            base.reasons = ["contract creation (no to address): nothing to check"]
            return self._final(base)
        call, targets, cd_problem = targets_of(req)
        base.call, base.targets = call, targets

        jobs = [(p, role, addr) for role, addr in targets for p in self.providers]
        budget = float(self.policy.timeout_s)
        checks: list[Check | None] = [None] * len(jobs)
        pool = concurrent.futures.ThreadPoolExecutor(max_workers=min(16, len(jobs)))
        try:
            futures = {
                pool.submit(_ask_check, p, req["chain_id"], role, addr, budget, self.policy): i
                for i, (p, role, addr) in enumerate(jobs)
            }
            done, _ = concurrent.futures.wait(futures, timeout=budget + 0.05)
            for fut in done:
                checks[futures[fut]] = fut.result()
        finally:
            pool.shutdown(wait=False, cancel_futures=True)
        for i, c in enumerate(checks):
            if c is None:
                p, role, addr = jobs[i]
                name = str(getattr(p, "name", type(p).__name__))
                checks[i] = Check(name, role, addr, "ask_human",
                                  f"{name}: no answer for {role} {addr} within {budget} s",
                                  error="timeout", elapsed_ms=int(budget * 1000),
                                  retry_after_s=self.policy.retry_after_s)
        base.checks = [c for c in checks if c is not None]

        worst = max((_RANK[c.outcome] for c in base.checks), default=_RANK["ask_human"])
        if cd_problem:
            worst = max(worst, _RANK["ask_human"])
        decision = DECISIONS[worst]
        base.decision = decision
        base.reasons = [c.reason for c in base.checks if c.outcome == decision]
        if cd_problem and decision == "ask_human":
            base.reasons.insert(0, f"calldata not decoded: {cd_problem}")
        if decision == "ask_human":
            # A stop is final; only an unanswered or unfinished check is worth retrying.
            retries = [c.retry_after_s for c in base.checks if c.retry_after_s is not None and c.outcome == "ask_human"]
            base.retry_after_s = max(retries) if retries else None
        return self._final(base)

    async def acheck(self, tx: Mapping[str, Any]) -> Decision:
        """Async form of :meth:`check` (runs it in a worker thread)."""
        return await asyncio.to_thread(self.check, tx)

    def precheck(self, tx_or_addresses: Mapping[str, Any] | Iterable[str], chain_id: int | None = None,
                 max_wait_s: float = 30.0, call_timeout_s: float = 10.0) -> dict[str, dict[str, str]]:
        """Warm the providers before sign time (at quote or plan time).

        Asks every provider about every address and, while an answer is partial, asks again
        after its ``retry_after_s``, up to ``max_wait_s`` per address. Returns
        ``{address: {provider: verdict | "unfinished" | "error: ..."}}``. It decides nothing.
        """
        if isinstance(tx_or_addresses, Mapping):
            req, problem = normalize_request(tx_or_addresses)
            if problem:
                raise ValueError(problem)
            chain_id = req["chain_id"]
            addresses = [a for _, a in targets_of(req)[1]]
        else:
            if chain_id is None:
                raise ValueError("chain_id is needed with a list of addresses")
            addresses = list(dict.fromkeys(tx_or_addresses))
        out: dict[str, dict[str, str]] = {}
        for address in addresses:
            out[address] = {}
            for provider in self.providers:
                name = str(getattr(provider, "name", type(provider).__name__))
                t0 = time.monotonic()
                while True:
                    left = max_wait_s - (time.monotonic() - t0)
                    if left <= 0:
                        out[address][name] = "unfinished"
                        break
                    try:
                        answer = provider.check(chain_id, address, min(call_timeout_s, left))
                    except Exception as e:  # noqa: BLE001 - reported, never raised
                        out[address][name] = f"error: {type(e).__name__}: {e}"[:200]
                        break
                    _, _, verdict, complete, _, retry = classify(answer, self.policy)
                    if complete:
                        out[address][name] = verdict or "no usable verdict"
                        break
                    wait = retry if retry is not None else 3.0
                    if (time.monotonic() - t0) + wait >= max_wait_s:
                        out[address][name] = "unfinished"
                        break
                    time.sleep(wait)
        return out
