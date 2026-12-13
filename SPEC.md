# Pre-send check hook (PSCH) v0.1

Status: draft, 2026-12-11. Licence: MIT (this text and the reference code).

A small, vendor-neutral interface between whatever is about to sign an EVM transaction (an agent
framework, a wallet tool, an MCP server, a co-signer) and one or more check providers. The hook
answers one question before the signature: **allow**, **ask a human**, or **block**.

The spec does not name a required provider. Any service, or a local list, can implement the
provider side. The reference packages ship two: one that calls a public check service over MCP,
and an offline allowlist.

A contract check is not an audit. It does not cover plain transfers to a person, stolen keys,
phishing sites, or bugs in the logic of a contract. A hook that allows a transaction has only
found no flags in the checks its providers ran.

## 1. Words

- **host**: the program that is about to sign or send (framework, wallet tool, co-signer).
- **guard**: the code that runs this spec: it takes a request, asks providers, applies the policy
  and returns a decision.
- **provider**: answers what it found about one address on one chain.
- **answer**: what a provider returns for one address (section 3).
- **decision**: what the guard returns for one transaction (section 5).

## 2. Request

```json
{
  "chain_id": 8453,
  "from": "0x…",
  "to": "0x…",
  "value": "0",
  "data": "0x…"
}
```

| field | required | notes |
|---|---|---|
| `chain_id` | yes | positive integer (EIP-155). `chainId` is accepted. |
| `to` | yes, may be `null` | `null` means contract creation. |
| `value` | no, default `"0"` | wei as a decimal string; an integer or a `0x` hex string is accepted and normalised to decimal. |
| `data` | no, default `"0x"` | calldata, `0x` hex. `input` is accepted. |
| `from` | no | sender, `0x` address. |

A request that does not fit this table is not evaluated; the decision is `ask_human` (section 4).

### 2.1 Addresses checked

The guard always checks `to`. When `data` starts with one of these selectors, the guard also
decodes the addresses the call hands a permission to and checks each of them:

| selector | call | addresses added |
|---|---|---|
| `0x095ea7b3` | `approve(address,uint256)` | spender (arg 1) |
| `0x39509351` | `increaseAllowance(address,uint256)` | spender (arg 1) |
| `0xd505accf` | `permit(address,address,uint256,uint256,uint8,bytes32,bytes32)` (EIP-2612) | spender (arg 2) |
| `0x8fcbaf0c` | `permit(address,address,uint256,uint256,bool,uint8,bytes32,bytes32)` (DAI-style) | spender (arg 2) |
| `0xa22cb465` | `setApprovalForAll(address,bool)` | operator (arg 1) |
| `0x87517c45` | Permit2 `approve(address,address,uint160,uint48)` | token (arg 1), spender (arg 2) |
| `0x2b67b570` | Permit2 `permit(address,((address,uint160,uint48,uint48),address,uint256),bytes)` | token, spender |
| `0x2a2d80d1` | Permit2 `permit(address,((address,uint160,uint48,uint48)[],address,uint256),bytes)` | every token, spender |

- Each address is checked once (the first role wins in the record).
- An address word whose top 12 bytes are not zero, short calldata, or a bad offset or length in the
  batch form is a **decode failure**. The spender is then unknown, so the decision is at least
  `ask_human`; `to` is still checked, so a `stop` on `to` still blocks.
- Calldata with any other selector is not decoded; only `to` is checked.

## 3. Provider answer

A provider is asked `(chain_id, address, time budget)` and returns an object, or fails.

```json
{
  "verdict": "no_flags_found | caution | stop",
  "reason": "short text",
  "not_checked": ["what this answer did not look at", "…"],
  "complete": true,
  "pending": {"retry_after_s": 8}
}
```

- `verdict` must be one of the three words. Any other value (for example `"safe"`) is not a verdict.
- `not_checked` must be a non-empty list. An answer that cannot say what it skipped is not used as an allow.
- The answer is **partial** when `complete` is `false` or `pending` is present. A missing `complete`
  means complete.
- Other fields are kept in the audit record and otherwise ignored.

**Failures** a provider can report: timeout, rate limit (HTTP 429), HTTP error, network error,
protocol error (not JSON-RPC, no content), refused (MCP `isError`). A provider that throws anything
else counts as an error too.

### 3.1 Reference provider: an MCP check service

The default provider in the reference packages sends a JSON-RPC `tools/call` to
`https://safetocall.xyz/mcp` with tool `check_contract_before_send` and arguments
`{chain_id, address}`, accepts a JSON or SSE response, and reads the answer from the first `text`
content item (or `structuredContent`). Any provider with the same answer shape can replace it.

## 4. Rules

Each answer becomes an **outcome**; the outcomes of every (address, provider) pair are combined.

| answer | outcome |
|---|---|
| `verdict: stop` (even if partial) | `block` |
| `verdict` not one of the three words, or the answer is not an object | `ask_human` |
| `not_checked` missing or empty | `ask_human` |
| partial (`complete: false` or `pending`) | `ask_human` |
| `verdict: caution` | policy `on_caution`: `ask_human` (default), `block` or `allow` |
| `verdict: no_flags_found`, complete, non-empty `not_checked` | `allow` |
| timeout, rate limit, HTTP / network / protocol error, refused, provider exception | `ask_human` |
| the guard's own time budget ends before the answer | `ask_human` |

Combining:

1. Any `block` → **block**.
2. Else any `ask_human`, or a calldata decode failure, or a request that does not fit section 2,
   or a contract creation (`to: null`) → **ask_human**.
3. Else → **allow**. An allow needs at least one answer, and every answer must be an allow.

Several providers are combined the same way (AND): every provider is asked about every address.

**Never allow on a failure.** A timeout, an error, a rate limit or a partial answer can only give
`ask_human` or `block`. There is no "allow when unavailable" default. A host that wants one must
add it outside the guard and log it.

**Headless.** When the host has no human to ask (`headless: true`), `ask_human` becomes `block`, the
reasons are prefixed with `no human available (headless)`, and `retry_after_s` is kept.

**Time budget.** `timeout_s` bounds all checks of one transaction (default **1.5 s**); checks run
in parallel. To make the sign-time call meet a warm answer, call `precheck` earlier (at quote or
plan time). It asks every provider, and while an answer is partial it asks again after
`pending.retry_after_s`, up to its own longer budget. `precheck` decides nothing.

## 5. Decision

```json
{
  "decision": "allow | ask_human | block",
  "reason": "reasons joined with '; '",
  "reasons": ["safetocall on spender 0x…: stop: …"],
  "retry_after_s": 5,
  "checks": [
    {"provider": "safetocall", "role": "spender", "address": "0x…", "outcome": "block",
     "reason": "…", "verdict": "stop", "complete": true, "not_checked_count": 10,
     "error": null, "elapsed_ms": 412}
  ]
}
```

- `reasons` lists the reasons of the checks whose outcome equals the decision. For `ask_human`
  caused by a decode failure, that comes first.
- `retry_after_s` is present only for `ask_human` (or its headless `block`) caused by a timeout,
  rate limit, error or partial answer: the largest hint among those checks. A `stop` carries none.
- Wording: a reason never calls a transaction or contract safe. An allow reads "no flags found
  (N items not checked)".

### 5.1 Audit record

`audit()` returns the decision plus everything needed to replay it:

```json
{"spec": "psch/0.1", "at": "2026-12-11T19:00:00.000+00:00", "request": {…}, "decision": "block",
 "reasons": […], "retry_after_s": null, "policy": {"on_caution": "ask_human", "headless": false,
 "timeout_s": 1.5}, "call": "approve", "targets": [{"role": "to", "address": "0x…"}, …],
 "checks": [{…, "raw": {the provider's answer as received}}]}
```

Hosts should append it as one JSON line per decision.

## 6. Transports

The same request and decision go over any of:

- **in-process**: `Guard.check(request) -> Decision` (Python, TypeScript).
- **command**: a program that reads the request on stdin and writes one JSON line on stdout. For
  hosts with a three-word contract (`allow | warn | block`, for example evm-mcp-server's opt-in
  `preflight` command), `ask_human` is written as `warn` (the host shows the reason to its human),
  or as `block` when the command is told nobody reads warnings. Exit status 0 with an answer;
  non-zero with nothing on stdout when the input is not a request, so the host applies its own
  error rule.
- **HTTP POST** (optional): the request as the body, the decision as the response.

## 7. Conformance

`vectors/vectors.json` holds 28 vectors. Each gives a request, a stub provider table keyed by
lower-case address (`{answer}`, `{error: kind}`, `{timeout: true}`, optional `delay_ms`), an
optional policy, and the expected decision, targets, reason substrings and whether
`retry_after_s` is set. An implementation conforms when every vector gives the expected result.

They cover: allow, stop, caution under each policy, timeout, HTTP error, rate limit, partial
answer, missing `not_checked`, unknown verdict, non-object answer, approve / increaseAllowance /
EIP-2612 / DAI permit / setApprovalForAll / Permit2 approve / Permit2 permit single and batch
extraction, undecodable approval calldata (with and without a `stop` on `to`), headless, `stop`
beating an error, contract creation, an invalid request, a hex `value`, and a provider slower than
the budget.

## 8. Not covered in v0.1

- EIP-7702 authorization lists and typed-data signatures (`eth_signTypedData`): a v0.2 request
  would carry them; today a host should route them to a human.
- Signed, transaction-bound verdicts. A provider may add an `attestation` field to its answer; the
  guard keeps it in the audit record but does not verify it in v0.1.
- Contracts deeper in the call tree than `to` and the decoded permission holders.
