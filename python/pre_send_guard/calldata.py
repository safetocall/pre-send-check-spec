# SPDX-License-Identifier: MIT
"""Addresses a transaction hands a permission to, read from its calldata.

Only approval-style calls are decoded. For them the guard checks the spender, operator or token
as well as ``to``. Any other calldata is left alone and only ``to`` is checked.

No ABI library is used: every call below has a fixed layout, and the selectors are constants
(checked against ``cast sig`` in the tests).
"""

from __future__ import annotations

import re

ADDRESS_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")

# selector -> name
APPROVE = "095ea7b3"  # approve(address,uint256)
INCREASE_ALLOWANCE = "39509351"  # increaseAllowance(address,uint256)
PERMIT_2612 = "d505accf"  # permit(address,address,uint256,uint256,uint8,bytes32,bytes32)
PERMIT_DAI = "8fcbaf0c"  # permit(address,address,uint256,uint256,bool,uint8,bytes32,bytes32)
SET_APPROVAL_FOR_ALL = "a22cb465"  # setApprovalForAll(address,bool)
PERMIT2_APPROVE = "87517c45"  # approve(address,address,uint160,uint48)
PERMIT2_PERMIT_SINGLE = "2b67b570"  # permit(address,((address,uint160,uint48,uint48),address,uint256),bytes)
PERMIT2_PERMIT_BATCH = "2a2d80d1"  # permit(address,((address,uint160,uint48,uint48)[],address,uint256),bytes)

SELECTORS = {
    APPROVE: "approve",
    INCREASE_ALLOWANCE: "increaseAllowance",
    PERMIT_2612: "permit (EIP-2612)",
    PERMIT_DAI: "permit (DAI-style)",
    SET_APPROVAL_FOR_ALL: "setApprovalForAll",
    PERMIT2_APPROVE: "Permit2 approve",
    PERMIT2_PERMIT_SINGLE: "Permit2 permit (single)",
    PERMIT2_PERMIT_BATCH: "Permit2 permit (batch)",
}

MAX_BATCH = 64


class CalldataError(ValueError):
    """Calldata starts with a known approval selector but does not decode."""


def _words(body: bytes, need: int, name: str) -> list[bytes]:
    if len(body) < 32 * need:
        raise CalldataError(f"{name} calldata is too short ({len(body)} bytes after the selector)")
    return [body[i : i + 32] for i in range(0, len(body) - len(body) % 32, 32)]


def _address(word: bytes, name: str) -> str:
    if len(word) != 32 or any(word[:12]):
        raise CalldataError(f"{name} calldata has a malformed address word")
    return "0x" + word[12:].hex()


def _uint(word: bytes) -> int:
    return int.from_bytes(word, "big")


def decode(data: str | None) -> tuple[str | None, list[tuple[str, str]]]:
    """Return ``(call name, [(role, address)])``.

    ``(None, [])`` for empty calldata or a selector that is not an approval call.
    Raises :class:`CalldataError` when a known approval selector does not decode.
    """
    if data is None:
        return None, []
    if not isinstance(data, str) or not data.startswith(("0x", "0X")):
        raise CalldataError("data is not a 0x-prefixed hex string")
    hexpart = data[2:]
    if len(hexpart) % 2:
        raise CalldataError("data has an odd number of hex digits")
    try:
        raw = bytes.fromhex(hexpart)
    except ValueError as e:
        raise CalldataError("data is not hex") from e
    if len(raw) < 4:
        return None, []
    selector = raw[:4].hex()
    name = SELECTORS.get(selector)
    if name is None:
        return None, []
    body = raw[4:]

    if selector in (APPROVE, INCREASE_ALLOWANCE):
        w = _words(body, 2, name)
        return name, [("spender", _address(w[0], name))]
    if selector == PERMIT_2612:
        w = _words(body, 7, name)
        return name, [("spender", _address(w[1], name))]
    if selector == PERMIT_DAI:
        w = _words(body, 8, name)
        return name, [("spender", _address(w[1], name))]
    if selector == SET_APPROVAL_FOR_ALL:
        w = _words(body, 2, name)
        return name, [("operator", _address(w[0], name))]
    if selector == PERMIT2_APPROVE:
        w = _words(body, 4, name)
        return name, [("token", _address(w[0], name)), ("spender", _address(w[1], name))]
    if selector == PERMIT2_PERMIT_SINGLE:
        # owner, (token, amount, expiration, nonce), spender, sigDeadline, offset(signature)
        w = _words(body, 8, name)
        return name, [("token", _address(w[1], name)), ("spender", _address(w[5], name))]
    # PERMIT2_PERMIT_BATCH: owner, offset(PermitBatch), offset(signature)
    w = _words(body, 3, name)
    base = _uint(w[1])
    if base % 32 or base + 96 > len(body):
        raise CalldataError(f"{name} calldata has a bad PermitBatch offset")
    tuple_head = [body[base + i * 32 : base + (i + 1) * 32] for i in range(3)]
    details_at = base + _uint(tuple_head[0])
    spender = _address(tuple_head[1], name)
    if details_at % 32 or details_at + 32 > len(body):
        raise CalldataError(f"{name} calldata has a bad details offset")
    count = _uint(body[details_at : details_at + 32])
    if count == 0 or count > MAX_BATCH or details_at + 32 + count * 128 > len(body):
        raise CalldataError(f"{name} calldata has a bad details length ({count})")
    out = []
    for i in range(count):
        at = details_at + 32 + i * 128
        out.append(("token", _address(body[at : at + 32], name)))
    out.append(("spender", spender))
    return name, out
