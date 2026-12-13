# SPDX-License-Identifier: MIT
"""safetocall-preflight: the command transport of the pre-send check hook.

Reads one transaction as JSON on standard input::

    {"chain_id": 8453, "to": "0x...", "value": "0", "data": "0x..."}

(``chainId``, ``from`` and a hex ``value`` are accepted too), runs the guard with the SafeToCall
provider and writes one line of JSON to standard output::

    {"decision": "allow" | "warn" | "block", "reason": "..."}

This is the contract of the opt-in preflight command in evm-mcp-server's policy file and of
similar command hooks. ``ask_human`` is written as ``warn`` (the host shows the reason and asks
its human) unless ``--on-ask-human block`` is given, which is what an unattended agent should use.

Exit status: 0 with an answer on stdout; 2 when the input is not a transaction (nothing on stdout,
so the host applies its own ``on_error``). Provider errors, timeouts and rate limits are answers
(``warn`` or ``block``), never ``allow``.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from typing import Any

from .core import Guard, Policy, normalize_request
from .providers import SAFETOCALL_MCP, SafeToCallProvider

MAX_INPUT = 64 * 1024
MAX_REASON = 240


def _short(reasons: list[str]) -> str:
    if not reasons:
        return ""
    head = reasons[0]
    more = f" (+{len(reasons) - 1} more)" if len(reasons) > 1 else ""
    if len(head) + len(more) > MAX_REASON:
        head = head[: MAX_REASON - len(more) - 3] + "..."
    return head + more


def to_command_answer(decision: Any, on_ask_human: str) -> dict[str, str]:
    """Map a guard decision to the command contract (allow / warn / block)."""
    if decision.decision == "allow":
        n = len(decision.targets)
        return {"decision": "allow", "reason": _short(decision.reasons) or f"no flags found for {n} address(es)"}
    if decision.decision == "block":
        return {"decision": "block", "reason": _short(decision.reasons)}
    word = "warn" if on_ask_human == "warn" else "block"
    return {"decision": word, "reason": "needs a human look: " + _short(decision.reasons)}


def run(stdin_text: str, args: argparse.Namespace, provider: Any = None) -> tuple[int, str]:
    if len(stdin_text.encode("utf-8", "replace")) > MAX_INPUT:
        return 2, "input over 64 KiB"
    try:
        tx = json.loads(stdin_text)
    except ValueError:
        return 2, "input is not JSON"
    _, problem = normalize_request(tx if isinstance(tx, dict) else {})
    if problem:
        return 2, f"input is not a transaction: {problem}"
    policy = Policy(on_caution=args.on_caution, headless=False, timeout_s=args.timeout)
    guard = Guard([provider or SafeToCallProvider(args.endpoint)], policy)
    t0 = time.monotonic()
    decision = guard.check(tx)
    # Optional extra wait for an unfinished or unanswered check (never for a caution or stop).
    while decision.decision == "ask_human" and decision.retry_after_s is not None:
        left = args.wait - (time.monotonic() - t0)
        if left <= 0:
            break
        time.sleep(min(decision.retry_after_s, left))
        if args.wait - (time.monotonic() - t0) < 0.2:
            break
        decision = guard.check(tx)
    if args.audit_log:
        try:
            with open(args.audit_log, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(decision.audit(), default=str) + "\n")
        except OSError as e:
            print(f"safetocall-preflight: audit log not written: {e}", file=sys.stderr)
    if args.format == "full":
        out = decision.to_dict()
    else:
        out = to_command_answer(decision, args.on_ask_human)
    return 0, json.dumps(out, separators=(",", ":"))


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="safetocall-preflight",
        description="Pre-send check of one EVM transaction read from stdin (not an audit).",
    )
    p.add_argument("--on-ask-human", choices=("warn", "block"), default="warn",
                   help="answer when a human should look (default warn; use block when nobody reads warnings)")
    p.add_argument("--on-caution", choices=("ask_human", "block", "allow"), default="ask_human",
                   help="what a caution verdict becomes (default ask_human)")
    p.add_argument("--timeout", type=float, default=1.5, help="time budget of the first check, seconds (default 1.5)")
    p.add_argument("--wait", type=float, default=0.0,
                   help="extra seconds to wait for an unfinished check (default 0; keep below the host's timeout)")
    p.add_argument("--endpoint", default=SAFETOCALL_MCP, help="MCP endpoint (default %(default)s)")
    p.add_argument("--audit-log", help="append the full decision with the raw answers as one JSON line")
    p.add_argument("--format", choices=("command", "full"), default="command",
                   help="command: {decision, reason} only (default); full: the guard's decision object")
    return p


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    data = sys.stdin.buffer.read(MAX_INPUT + 1).decode("utf-8", "replace")
    code, text = run(data, args)
    if code == 0:
        sys.stdout.write(text + "\n")
    else:
        print(f"safetocall-preflight: {text}", file=sys.stderr)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
