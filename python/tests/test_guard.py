import asyncio
import json
import re

import pytest
from conftest import NC, VECTORS

from pre_send_guard import (
    AllowlistProvider,
    CalldataError,
    Guard,
    Policy,
    SafeToCallProvider,
    decode,
)
from pre_send_guard import calldata as cd
from pre_send_guard.testing import StubProvider

R = "0x7777777777777777777777777777777777777777"
S = "0x3333333333333333333333333333333333333333"
NFF = {"answer": {"verdict": "no_flags_found", "reason": "x", "not_checked": NC}}
STOP = {"answer": {"verdict": "stop", "reason": "code changed today", "not_checked": NC}}
CAU = {"answer": {"verdict": "caution", "reason": "single key", "not_checked": NC}}


def tx(to=R, data="0x"):
    return {"chain_id": 8453, "to": to, "value": "0", "data": data}


def test_selectors_are_the_cast_sig_values():
    # cast sig output, 2026-12-11
    assert cd.APPROVE == "095ea7b3"
    assert cd.INCREASE_ALLOWANCE == "39509351"
    assert cd.PERMIT_2612 == "d505accf"
    assert cd.PERMIT_DAI == "8fcbaf0c"
    assert cd.SET_APPROVAL_FOR_ALL == "a22cb465"
    assert cd.PERMIT2_APPROVE == "87517c45"
    assert cd.PERMIT2_PERMIT_SINGLE == "2b67b570"
    assert cd.PERMIT2_PERMIT_BATCH == "2a2d80d1"


def test_decode_rejects_dirty_address_word():
    data = "0x095ea7b3" + "ff" * 12 + "33" * 20 + "00" * 32
    with pytest.raises(CalldataError):
        decode(data)


def test_decode_unknown_selector_and_empty():
    assert decode("0x") == (None, [])
    assert decode(None) == (None, [])
    assert decode("0xdeadbeef") == (None, [])


def test_batch_with_bad_length_does_not_decode():
    batch = next(v for v in VECTORS["vectors"] if v["id"] == "v20_signature_permit_batch")["request"]["data"]
    # set the details length word (word 6 after the selector) to a huge number
    body = batch[10:]
    words = [body[i:i + 64] for i in range(0, len(body), 64)]
    words[6] = "ff".rjust(64, "0")
    with pytest.raises(CalldataError):
        decode("0x2a2d80d1" + "".join(words))


def test_providers_are_combined_with_and():
    a = StubProvider({R: NFF}, name="a")
    b = StubProvider({R: STOP}, name="b")
    d = Guard([a, b]).check(tx())
    assert d.decision == "block"
    assert {c.provider for c in d.checks} == {"a", "b"}
    d = Guard([a, StubProvider({R: CAU}, name="c")]).check(tx())
    assert d.decision == "ask_human"


def test_allowlist_provider_works_offline():
    g = Guard([AllowlistProvider([R])])
    assert g.check(tx()).decision == "allow"
    assert g.check(tx(to=S)).decision == "ask_human"
    assert Guard([AllowlistProvider([R], chain_ids=[1])]).check(tx()).decision == "ask_human"


def test_provider_exception_never_allows():
    class Broken:
        name = "broken"

        def check(self, *a):
            raise KeyError("bug")

    d = Guard([Broken()]).check(tx())
    assert d.decision == "ask_human"
    assert "KeyError" in d.checks[0].error


def test_headless_turns_every_ask_human_into_block():
    g = Guard([StubProvider({R: CAU})], Policy(headless=True))
    d = g.check(tx())
    assert d.decision == "block"
    assert d.reason.startswith("no human available (headless)")


def test_audit_record_is_json_and_keeps_raw_answers():
    d = Guard([StubProvider({R: STOP})]).check(tx())
    audit = json.loads(json.dumps(d.audit()))
    assert audit["spec"] == "psch/0.1"
    assert audit["checks"][0]["raw"]["verdict"] == "stop"
    assert audit["request"]["to"] == R
    assert "raw" not in d.to_dict()["checks"][0]


def test_no_reason_text_says_safe():
    for v in VECTORS["vectors"]:
        policy = Policy(**{**VECTORS["default_policy"], **v.get("policy", {})})
        d = Guard([StubProvider(v["provider"])], policy).check(v["request"])
        assert not re.search(r"\bsafe\b", d.reason.replace("'safe'", "")), d.reason


def test_default_provider_is_safetocall_mcp():
    g = Guard()
    assert isinstance(g.providers[0], SafeToCallProvider)
    assert g.providers[0].endpoint == "https://safetocall.xyz/mcp"
    assert g.policy.timeout_s == 1.5
    assert g.policy.on_caution == "ask_human"


def test_policy_rejects_unknown_on_caution():
    with pytest.raises(ValueError):
        Policy(on_caution="warn")


def test_acheck():
    d = asyncio.run(Guard([StubProvider({R: NFF})]).acheck(tx()))
    assert d.decision == "allow"


def test_precheck_polls_a_partial_answer_until_complete():
    class Warming:
        name = "warming"

        def __init__(self):
            self.n = 0

        def check(self, chain_id, address, timeout_s):
            self.n += 1
            if self.n < 3:
                return {"verdict": "caution", "reason": "running", "not_checked": NC, "complete": False,
                        "pending": {"retry_after_s": 0.01}}
            return {"verdict": "no_flags_found", "reason": "done", "not_checked": NC}

    w = Warming()
    out = Guard([w]).precheck(tx(), max_wait_s=2)
    assert out == {R: {"warming": "no_flags_found"}}
    assert w.n == 3


def test_precheck_reports_unfinished():
    class Never:
        name = "never"

        def check(self, *a):
            return {"verdict": "caution", "reason": "running", "not_checked": NC, "complete": False,
                    "pending": {"retry_after_s": 5}}

    assert Guard([Never()]).precheck([R], chain_id=8453, max_wait_s=0.5) == {R: {"never": "unfinished"}}


def test_request_from_tool_args():
    from pre_send_guard import request_from_args

    assert request_from_args({"to": R, "chain": "base", "data": "0x095ea7b3", "value": "1.5"}) == {
        "chain_id": 8453, "to": R, "value": "0", "data": "0x095ea7b3", "from": None}
    assert request_from_args('{"contract_address": "%s", "value": 7}' % R, default_chain_id=1)["chain_id"] == 1
    assert request_from_args({"contract_address": R, "value": 7})["value"] == "7"
    assert request_from_args({"amount": 1}) is None
    # no chain anywhere -> the guard cannot evaluate it -> ask_human
    d = Guard([StubProvider({R: NFF})]).check(request_from_args({"to": R}))
    assert d.decision == "ask_human"
