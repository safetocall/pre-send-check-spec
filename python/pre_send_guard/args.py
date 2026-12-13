# SPDX-License-Identifier: MIT
"""Build a pre-send request from an agent tool call's arguments.

Framework adapters (LangChain middleware, OpenAI Agents guardrail, CrewAI hook, ...) see tool
arguments, not transactions. This reads the common argument names used by wallet tools (AgentKit,
GOAT, web3 tools); it is the same key list the SafeToCall framework packages use
(``integrations/_shared_py/_guard.py``). Pass your own function for other names.

``value`` is copied only when it is an integer or a ``0x`` hex string: tools often take amounts in
whole units ("1.5"), which are not wei. The decision does not depend on ``value``.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from typing import Any

from .calldata import ADDRESS_RE

ADDRESS_KEYS = (
    "to", "contract_address", "contractAddress", "to_address", "toAddress", "destination",
    "target", "contract", "spender", "router", "address",
)
DATA_KEYS = ("data", "calldata", "input", "call_data")
VALUE_KEYS = ("value_wei", "valueWei", "value")
CHAIN_KEYS = ("chain_id", "chainId", "chain", "network", "network_id", "networkId")

CHAIN_NAMES = {
    "1": 1, "ethereum": 1, "eth": 1, "mainnet": 1, "ethereum-mainnet": 1, "eip155:1": 1,
    "8453": 8453, "base": 8453, "base-mainnet": 8453, "eip155:8453": 8453,
    "42161": 42161, "arbitrum": 42161, "arbitrum-one": 42161, "arbitrum-mainnet": 42161, "eip155:42161": 42161,
    "10": 10, "optimism": 10, "op": 10, "optimism-mainnet": 10, "eip155:10": 10,
    "137": 137, "polygon": 137, "matic": 137, "polygon-mainnet": 137, "eip155:137": 137,
    "56": 56, "bsc": 56, "bnb": 56, "binance-smart-chain": 56, "eip155:56": 56,
}


def chain_id_from(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value > 0 else None
    if isinstance(value, str):
        v = value.strip().lower()
        if v.isdigit():
            return int(v) or None
        return CHAIN_NAMES.get(v)
    return None


def _mapping(args: Any) -> Mapping[str, Any]:
    if isinstance(args, Mapping):
        return args
    if hasattr(args, "model_dump"):
        try:
            return args.model_dump()
        except Exception:  # noqa: BLE001
            return {}
    if isinstance(args, str):
        try:
            parsed = json.loads(args)
        except ValueError:
            return {}
        return parsed if isinstance(parsed, Mapping) else {}
    return {}


def request_from_args(args: Any, default_chain_id: int | None = None) -> dict[str, Any] | None:
    """A request dict, or None when no destination address is found."""
    m = _mapping(args)
    to = next((m[k].strip() for k in ADDRESS_KEYS
               if isinstance(m.get(k), str) and ADDRESS_RE.match(m[k].strip())), None)
    if to is None:
        return None
    chain = next((c for c in (chain_id_from(m[k]) for k in CHAIN_KEYS if k in m) if c is not None), None)
    data = next((m[k] for k in DATA_KEYS if isinstance(m.get(k), str) and m[k].startswith(("0x", "0X"))), "0x")
    value = "0"
    for k in VALUE_KEYS:
        v = m.get(k)
        if isinstance(v, int) and not isinstance(v, bool) and v >= 0:
            value = str(v)
            break
        if isinstance(v, str) and v.lower().startswith("0x"):
            value = v
            break
    return {"chain_id": chain or default_chain_id, "to": to, "value": value, "data": data,
            "from": m["from"] if isinstance(m.get("from"), str) and ADDRESS_RE.match(m["from"]) else None}
