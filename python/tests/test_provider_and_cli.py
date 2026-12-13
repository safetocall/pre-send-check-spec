"""The SafeToCall provider and the safetocall-preflight CLI against a local fake MCP endpoint."""

import json
import os
import subprocess
import sys
from pathlib import Path

from conftest import NC

from pre_send_guard import Guard, Policy, SafeToCallProvider
from pre_send_guard.cli import parser, run

R = "0x7777777777777777777777777777777777777777"
T = "0x2222222222222222222222222222222222222222"
S = "0x3333333333333333333333333333333333333333"
NFF = {"verdict": "no_flags_found", "reason": "no warning signal in the checks that ran", "not_checked": NC}
STOP = {"verdict": "stop", "reason": "code changed in the last 24 hours", "not_checked": NC}
CAU = {"verdict": "caution", "reason": "upgrade authority is a single key", "not_checked": NC}
APPROVE = "0x095ea7b3" + S[2:].rjust(64, "0") + "f" * 64
PKG = Path(__file__).resolve().parents[1]


def tx(to=R, data="0x"):
    return {"chain_id": 8453, "to": to, "value": "0", "data": data}


def guard(fake, **policy):
    return Guard([SafeToCallProvider(fake.url)], Policy(**policy))


def test_mcp_request_shape(fake_mcp):
    fake_mcp.answer(R, NFF)
    assert guard(fake_mcp).check(tx()).decision == "allow"
    req = fake_mcp.requests[0]
    assert req["body"]["method"] == "tools/call"
    assert req["body"]["params"] == {"name": "check_contract_before_send",
                                     "arguments": {"chain_id": 8453, "address": R}}
    headers = {k.lower(): v for k, v in req["headers"].items()}
    assert "text/event-stream" in headers["accept"]
    assert headers["user-agent"].startswith("pre-send-guard/")


def test_sse_answer(fake_mcp):
    fake_mcp.answer(R, STOP, sse=True)
    assert guard(fake_mcp).check(tx()).decision == "block"


def test_http_429_is_ask_human(fake_mcp):
    fake_mcp.status(R, 429)
    d = guard(fake_mcp).check(tx())
    assert d.decision == "ask_human"
    assert d.checks[0].error.startswith("rate_limited")
    assert d.retry_after_s


def test_http_500_is_ask_human(fake_mcp):
    fake_mcp.status(R, 500)
    assert guard(fake_mcp).check(tx()).decision == "ask_human"


def test_is_error_is_ask_human(fake_mcp):
    fake_mcp.answer(R, {"error": "free limit reached"}, is_error=True)
    d = guard(fake_mcp).check(tx())
    assert d.decision == "ask_human"
    assert "refused" in d.checks[0].error


def test_slow_endpoint_hits_the_budget(fake_mcp):
    fake_mcp.answer(R, NFF, delay=1.0)
    d = guard(fake_mcp, timeout_s=0.2).check(tx())
    assert d.decision == "ask_human"
    assert d.checks[0].error.startswith("timeout")


def test_unreachable_endpoint_is_ask_human():
    d = Guard([SafeToCallProvider("http://127.0.0.1:9/mcp")]).check(tx())
    assert d.decision == "ask_human"


def test_condensed_free_answer_without_complete_field_is_accepted(fake_mcp):
    # The free answer (2026-12-11) has verdict, reason, not_checked, unknowns, query, note; no `complete`.
    fake_mcp.answer(R, {**NFF, "unknowns": [], "query": {"chain_id": 8453, "address": R}, "note": "condensed"})
    assert guard(fake_mcp).check(tx()).decision == "allow"


# ---------------------------------------------------------------- CLI


def cli(fake, stdin, *argv):
    args = parser().parse_args(["--endpoint", fake.url, *argv])
    return run(stdin if isinstance(stdin, str) else json.dumps(stdin), args)


def test_cli_allow(fake_mcp):
    fake_mcp.answer(R, NFF)
    code, out = cli(fake_mcp, tx())
    assert code == 0
    ans = json.loads(out)
    assert set(ans) == {"decision", "reason"}
    assert ans["decision"] == "allow"


def test_cli_block_on_spender(fake_mcp):
    fake_mcp.answer(T, NFF)
    fake_mcp.answer(S, STOP)
    code, out = cli(fake_mcp, tx(T, APPROVE))
    assert json.loads(out) == {"decision": "block", "reason": json.loads(out)["reason"]}
    assert "spender" in json.loads(out)["reason"]


def test_cli_caution_is_warn_by_default_and_block_on_request(fake_mcp):
    fake_mcp.answer(R, CAU)
    assert json.loads(cli(fake_mcp, tx())[1])["decision"] == "warn"
    assert json.loads(cli(fake_mcp, tx(), "--on-ask-human", "block")[1])["decision"] == "block"
    assert json.loads(cli(fake_mcp, tx(), "--on-caution", "block")[1])["decision"] == "block"


def test_cli_errors_never_allow(fake_mcp):
    fake_mcp.status(R, 429)
    ans = json.loads(cli(fake_mcp, tx())[1])
    assert ans["decision"] == "warn"
    assert ans["reason"].startswith("needs a human look")


def test_cli_wait_retries_unfinished(fake_mcp):
    calls = {"n": 0}
    partial = {**NFF, "complete": False, "pending": {"retry_after_s": 0.05}}
    fake_mcp.answer(R, partial)
    real = fake_mcp.requests

    class Swap(list):
        def append(self, item):
            super().append(item)
            calls["n"] += 1
            if calls["n"] == 2:
                fake_mcp.answer(R, NFF)

    fake_mcp.requests = Swap(real)
    ans = json.loads(cli(fake_mcp, tx(), "--wait", "2")[1])
    assert ans["decision"] == "allow"
    assert calls["n"] >= 2


def test_cli_evm_mcp_server_input_shape(fake_mcp):
    # what evm-mcp-server writes: {chain_id, to, data, value} with value a decimal wei string
    fake_mcp.answer(R, NFF)
    code, out = cli(fake_mcp, '{"chain_id":8453,"to":"%s","data":"0x","value":"1000000000000000000"}' % R)
    assert code == 0 and json.loads(out)["decision"] == "allow"


def test_cli_bad_input_exits_2():
    args = parser().parse_args([])
    assert run("not json", args)[0] == 2
    assert run('{"chain_id": 8453, "to": "0x12"}', args)[0] == 2
    assert run("x" * (64 * 1024 + 1), args)[0] == 2


def test_cli_audit_log(fake_mcp, tmp_path):
    fake_mcp.answer(R, STOP)
    log = tmp_path / "audit.jsonl"
    cli(fake_mcp, tx(), "--audit-log", str(log))
    rec = json.loads(log.read_text(encoding="utf-8").splitlines()[0])
    assert rec["decision"] == "block"
    assert rec["checks"][0]["raw"]["verdict"] == "stop"


def test_cli_as_a_process(fake_mcp):
    fake_mcp.answer(R, STOP)
    env = {**os.environ, "PYTHONPATH": str(PKG)}
    p = subprocess.run([sys.executable, "-m", "pre_send_guard.cli", "--endpoint", fake_mcp.url],
                       input=json.dumps(tx()).encode(), capture_output=True, env=env, timeout=30)
    assert p.returncode == 0, p.stderr
    assert json.loads(p.stdout)["decision"] == "block"
    p = subprocess.run([sys.executable, "-m", "pre_send_guard.cli"], input=b"{}", capture_output=True,
                       env=env, timeout=30)
    assert p.returncode == 2 and p.stdout == b""
