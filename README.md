# pre-send-check-spec

An open, vendor-neutral interface for a check that runs **before an EVM transaction is signed**,
with reference code, conformance vectors, and a standalone verifier for SafeToCall's
Bitcoin-timestamped daily records.

The hook answers one question before the signature: **allow**, **ask a human**, or **block**. It
asks one or more check providers about the contracts a transaction touches, applies fixed rules,
and returns the decision with the reasons and the raw answers for an audit log.

Licence: MIT. Spec version: `psch/0.1` (draft, 2026-12-11).

## What is in this repository

| path | what |
|---|---|
| `SPEC.md` | the pre-send check hook spec, psch/0.1 |
| `schema/psch-0.1.schema.json` | JSON schema for requests, answers and decisions |
| `vectors/vectors.json` | 28 conformance vectors (`vectors/make_vectors.py` regenerates them) |
| `python/` | reference guard in Python (no dependencies beyond the standard library), plus the `safetocall-preflight` command |
| `ts/` | reference guard in TypeScript, no dependencies (Node 22.18 or later) |
| `notary-verifier/` | `verify_notary.py`, a one-file verifier for the daily notary roots and key-exposure snapshots, with offline tests |

## What it is

- A small spec any host can implement: an agent framework, a wallet tool, an MCP server or a co-signer.
- A spec that names no required provider. The reference packages ship two providers: one that calls
  a public check service over MCP (SafeToCall's endpoint, the default), and an offline allowlist.
  Any service with the same answer shape can replace the default.
- Strict about failure: a timeout, an error, a rate limit or a partial answer gives `ask_human` or
  `block`, never `allow`.
- Testable: an implementation conforms when all 28 vectors give the expected result.

## What it is not

- **Not an audit.** An `allow` means the providers found no flags in the checks they ran. Every
  provider answer must list what it did not check (`not_checked`); an answer without that list is
  not used as an allow.
- It does not cover plain transfers to a person or wallet, stolen or leaked keys, a compromised
  machine, phishing sites or fake front-ends, bugs in a contract's business logic or economics, or
  contracts deeper in the call tree than `to` and the decoded spender, operator or token.
- It is not the SafeToCall check service. The service's engine is not in this repository; the
  default provider calls it over the network.
- It does not hold keys, sign, or send transactions.
- It makes no statement about any protocol or contract. The vectors use placeholder addresses such
  as `0x3333…3333`; the one real address in them, the public Permit2 deployment used as a call
  target in the allowance vectors, always gets a stub `no_flags_found` answer.
- The notary verifier checks hash-based proofs and Bitcoin timestamps. A timestamp shows that data
  existed by a given block; it does not show that the data is true or who wrote it.

## Run the tests

All tests are offline (stub provider, a fake MCP endpoint on 127.0.0.1, generated fixtures).

```
cd python && python -m pytest tests                  # Python guard: vectors, calldata, provider, CLI
cd ts && node --test "test/*.test.ts"                # TypeScript guard: the same set
python -m unittest discover -s notary-verifier/tests # notary verifier
```

Results on 2026-12-13 (Windows, Python 3.14.6, Node 24.19.0): see `TEST_RESULTS.md`.

## Use the guard

Python:

```python
from pre_send_guard import Guard

guard = Guard()                                   # default provider: SafeToCall public MCP endpoint
d = guard.check({"chain_id": 8453, "to": "0x…", "value": "0", "data": "0x095ea7b3…"})
d.decision        # "allow" | "ask_human" | "block"
d.reason          # text for the human
d.audit()         # dict with the raw answers; append it to your log
```

Offline, with your own list (no network):

```python
from pre_send_guard import AllowlistProvider, Guard
guard = Guard([AllowlistProvider(["0x…router", "0x…token"])])
```

TypeScript:

```ts
import { Guard } from "pre-send-guard";
const d = await new Guard().check({ chain_id: 8453, to: "0x…", value: "0", data: "0x…" });
```

Command (`safetocall-preflight`): reads `{"chain_id", "to", "value", "data"}` on stdin and writes
one line, `{"decision": "allow" | "warn" | "block", "reason": "…"}`. See `SPEC.md` section 6.
The command sends `chain_id` and each checked address to the provider. It sends nothing else from
the transaction.

No package has been released to PyPI or npm. Install from this repository.

## The notary verifier

`notary-verifier/verify_notary.py` is byte-identical to the file published at
https://safetocall.xyz/proofs/verify_notary.py (SHA-256 `62cff531…ce98a5`, compared on 2026-12-13).
It checks:

- the daily observation roots (notary/v1, salted leaves), published at https://safetocall.xyz/notary;
- the daily key-exposure snapshots (exposure/v1, public leaves), published at
  https://safetocall.xyz/quantum;
- each root's OpenTimestamps proof against Bitcoin block headers (with `--online`).

Details and limits: `notary-verifier/README.md`.

## How this was built

Most of the code and text in this repository was written with an AI coding assistant, directed and
reviewed by the maintainer. The conformance vectors and the tests are the acceptance bar for every
change. Contributions are welcome under the same bar; see `CONTRIBUTING.md`.

## Security

Please report vulnerabilities privately. See `SECURITY.md`.

## Licence

MIT. See `LICENSE`.
