# SPDX-License-Identifier: MIT
"""Writes vectors.json. Calldata was produced with `cast calldata` (Foundry); see the comments."""

import json
from pathlib import Path

T = "0x2222222222222222222222222222222222222222"   # token
S = "0x3333333333333333333333333333333333333333"   # spender / operator
O = "0x5555555555555555555555555555555555555555"   # owner
T2 = "0x6666666666666666666666666666666666666666"  # second token
R = "0x7777777777777777777777777777777777777777"   # router / plain call target
P2 = "0x000000000022D473030F116dDEE9F6B43aC78BA3"  # Permit2 deployment address

W = lambda h: h.lower().replace("0x", "").rjust(64, "0")  # noqa: E731

# cast calldata "swapExactTokensForTokens(uint256,uint256,address[],address,uint256)" 1 0 "[T,T2]" O 1765450600
SWAP = ("0x38ed1739" + W("1") + W("0") + W("a0") + W(O) + W("693aa368") + W("2") + W(T) + W(T2))
# cast calldata "approve(address,uint256)" S max
APPROVE = "0x095ea7b3" + W(S) + "f" * 64
# cast calldata "increaseAllowance(address,uint256)" S 1000000
INCREASE = "0x39509351" + W(S) + W("f4240")
# cast calldata "permit(address,address,uint256,uint256,uint8,bytes32,bytes32)" O S 1000 1765450600 27 0x..01 0x..01
PERMIT_2612 = "0xd505accf" + W(O) + W(S) + W("3e8") + W("693aa368") + W("1b") + W("1") + W("1")
# cast calldata "permit(address,address,uint256,uint256,bool,uint8,bytes32,bytes32)" O S 0 1765450600 true 27 0x..01 0x..01
PERMIT_DAI = "0x8fcbaf0c" + W(O) + W(S) + W("0") + W("693aa368") + W("1") + W("1b") + W("1") + W("1")
# cast calldata "setApprovalForAll(address,bool)" S true
SAFA = "0xa22cb465" + W(S) + W("1")
# cast calldata "approve(address,address,uint160,uint48)" T S 1000000 1765450600
P2_APPROVE = "0x87517c45" + W(T) + W(S) + W("f4240") + W("693aa368")
# cast calldata "permit(address,((address,uint160,uint48,uint48),address,uint256),bytes)" O "((T,1000000,1765450600,0),S,1765450600)" 0x1234
P2_SINGLE = ("0x2b67b570" + W(O) + W(T) + W("f4240") + W("693aa368") + W("0") + W(S) + W("693aa368")
             + W("100") + W("2") + "1234".ljust(64, "0"))
# cast calldata "permit(address,((address,uint160,uint48,uint48)[],address,uint256),bytes)" O "([(T,1000000,1765450600,0),(T2,5,1765450600,1)],S,1765450600)" 0x1234
P2_BATCH = ("0x2a2d80d1" + W(O) + W("60") + W("1e0") + W("60") + W(S) + W("693aa368") + W("2")
            + W(T) + W("f4240") + W("693aa368") + W("0")
            + W(T2) + W("5") + W("693aa368") + W("1")
            + W("2") + "1234".ljust(64, "0"))

NC = ["business logic and economic bugs (this is not an audit)",
      "phishing sites, stolen keys and plain transfers"]
NFF = {"answer": {"verdict": "no_flags_found", "reason": "no warning signal in the checks that ran", "not_checked": NC}}
CAU = {"answer": {"verdict": "caution", "reason": "upgrade authority is a single key", "not_checked": NC}}
STOP = {"answer": {"verdict": "stop", "reason": "code changed in the last 24 hours", "not_checked": NC}}


def tx(to, data="0x", value="0", chain_id=8453):
    return {"chain_id": chain_id, "to": to, "value": value, "data": data}


V = []


def v(id_, description, request, provider, decision, targets=None, policy=None, reason_contains=None,
      retry_after=None):
    expect = {"decision": decision}
    if targets is not None:
        expect["targets"] = [[r, a] for r, a in targets]
    if reason_contains:
        expect["reason_contains"] = reason_contains
    if retry_after is not None:
        expect["retry_after"] = retry_after
    item = {"id": id_, "description": description, "request": request,
            "provider": {k.lower(): val for k, val in provider.items()}, "expect": expect}
    if policy:
        item["policy"] = policy
    V.append(item)


v("v01_allow_plain_call", "Contract call that is not an approval; to has no flags and a not_checked list -> allow.",
  tx(R, SWAP), {R: NFF}, "allow", [("to", R)])
v("v02_stop_on_to", "stop on to -> block.", tx(R, SWAP), {R: STOP}, "block", [("to", R)], reason_contains=["stop"])
v("v03_caution_default", "caution -> ask_human under the default policy.", tx(R, SWAP), {R: CAU}, "ask_human",
  [("to", R)], reason_contains=["caution"], retry_after=False)
v("v04_caution_policy_block", "caution with on_caution=block -> block.", tx(R, SWAP), {R: CAU}, "block",
  policy={"on_caution": "block"})
v("v05_caution_policy_allow", "caution with on_caution=allow -> allow (the reason stays in the record).",
  tx(R, SWAP), {R: CAU}, "allow", policy={"on_caution": "allow"}, reason_contains=["caution"])
v("v06_timeout", "Provider times out -> ask_human with a retry hint, never allow.", tx(R, SWAP),
  {R: {"timeout": True}}, "ask_human", retry_after=True)
v("v07_provider_error", "Provider HTTP error -> ask_human.", tx(R, SWAP), {R: {"error": "http_error"}}, "ask_human")
v("v08_rate_limited", "Provider rate limit (HTTP 429) -> ask_human.", tx(R, SWAP), {R: {"error": "rate_limited"}},
  "ask_human", retry_after=True)
v("v09_partial_answer", "no_flags_found so far but complete=false / pending -> ask_human; retry hint from pending.",
  tx(R, SWAP), {R: {"answer": {"verdict": "no_flags_found", "reason": "initial answer", "not_checked": NC,
                                "complete": False, "pending": {"retry_after_s": 8}}}},
  "ask_human", reason_contains=["not complete"], retry_after=True)
v("v10_missing_not_checked", "no_flags_found without a not_checked list -> ask_human.", tx(R, SWAP),
  {R: {"answer": {"verdict": "no_flags_found", "reason": "x"}}}, "ask_human", reason_contains=["not_checked"])
v("v11_unknown_verdict", "A verdict outside no_flags_found/caution/stop (here 'safe') -> ask_human.", tx(R, SWAP),
  {R: {"answer": {"verdict": "safe", "reason": "x", "not_checked": NC}}}, "ask_human",
  reason_contains=["no usable verdict"])
v("v12_malformed_answer", "Answer is not an object -> ask_human.", tx(R, SWAP), {R: {"answer": "ok"}}, "ask_human")
v("v13_approve_spender_stop", "approve: the spender is decoded and checked; stop on the spender -> block.",
  tx(T, APPROVE), {T: NFF, S: STOP}, "block", [("to", T), ("spender", S)], reason_contains=["spender"])
v("v14_increase_allowance_spender_caution", "increaseAllowance: caution on the spender -> ask_human.",
  tx(T, INCREASE), {T: NFF, S: CAU}, "ask_human", [("to", T), ("spender", S)])
v("v15_permit_2612_spender", "EIP-2612 permit: spender is argument 2; stop -> block.",
  tx(T, PERMIT_2612), {T: NFF, S: STOP}, "block", [("to", T), ("spender", S)])
v("v16_permit_dai_spender", "DAI-style permit: spender is argument 2; all no flags -> allow.",
  tx(T, PERMIT_DAI), {T: NFF, S: NFF}, "allow", [("to", T), ("spender", S)])
v("v17_set_approval_for_all_operator", "setApprovalForAll: the operator is checked; stop -> block.",
  tx(T, SAFA), {T: NFF, S: STOP}, "block", [("to", T), ("operator", S)], reason_contains=["operator"])
v("v18_allowance_approve_token_spender", "Allowance approve with token and spender (selector 0x87517c45): both are checked; all no flags -> allow.",
  tx(P2, P2_APPROVE), {P2: NFF, T: NFF, S: NFF}, "allow", [("to", P2), ("token", T), ("spender", S)])
v("v19_signature_permit_single", "Signature-allowance permit, single form (selector 0x2b67b570): token and spender are decoded; stop on the spender -> block.",
  tx(P2, P2_SINGLE), {P2: NFF, T: NFF, S: STOP}, "block", [("to", P2), ("token", T), ("spender", S)])
v("v20_signature_permit_batch", "Signature-allowance permit, batch form (selector 0x2a2d80d1): every token and the spender are checked; caution on one token -> ask_human.",
  tx(P2, P2_BATCH), {P2: NFF, T: NFF, T2: CAU, S: NFF}, "ask_human",
  [("to", P2), ("token", T), ("token", T2), ("spender", S)])
v("v21_approval_calldata_truncated", "Known approval selector whose calldata does not decode -> ask_human (spender unknown).",
  tx(T, APPROVE[:40]), {T: NFF}, "ask_human", [("to", T)], reason_contains=["calldata not decoded"])
v("v22_truncated_but_to_stop", "Calldata does not decode, but to is stop -> block (a stop always wins).",
  tx(T, APPROVE[:40]), {T: STOP}, "block")
v("v23_headless_timeout", "Timeout with headless=true (nobody to ask) -> block with a retry hint.",
  tx(R, SWAP), {R: {"timeout": True}}, "block", policy={"headless": True}, reason_contains=["headless"],
  retry_after=True)
v("v24_stop_beats_error", "One address errors, another is stop -> block.", tx(T, APPROVE),
  {T: {"error": "network"}, S: STOP}, "block")
v("v25_contract_creation", "No to (contract creation) -> ask_human: nothing to check.",
  {"chain_id": 8453, "to": None, "value": "0", "data": "0x6080"}, {}, "ask_human", [])
v("v26_invalid_request", "chain_id is not a number -> ask_human, never allow.",
  {"chain_id": "base", "to": R, "value": "0", "data": "0x"}, {R: NFF}, "ask_human",
  reason_contains=["request not understood"])
v("v27_hex_value_plain_call", "value given as hex is accepted; no calldata -> only to is checked.",
  tx(R, "0x", "0x0de0b6b3a7640000"), {R: NFF}, "allow", [("to", R)])
v("v28_slow_provider_budget", "Provider slower than the guard's time budget -> ask_human (budget 0.2 s, provider 1 s).",
  tx(R, SWAP), {R: {"delay_ms": 1000, **NFF}}, "ask_human", policy={"timeout_s": 0.2}, retry_after=True)

doc = {
    "spec": "psch/0.1",
    "about": ("Conformance vectors for the pre-send check hook. Each vector gives a request, a stub "
              "provider table keyed by lower-case address, an optional policy and the expected decision. "
              "Stub entries: {answer}, {error: kind}, {timeout: true}, optional delay_ms before answering. "
              "An address missing from the table is a provider error."),
    "default_policy": {"on_caution": "ask_human", "headless": False, "timeout_s": 1.5},
    "vectors": V,
}
out = Path(__file__).with_name("vectors.json")
out.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
print(f"{len(V)} vectors -> {out}")
