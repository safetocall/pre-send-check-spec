# Contributing

Thank you for helping. Issues and pull requests are welcome.

## Ground rules

- **Spec changes start as an issue.** Describe the case, the decision you expect, and why. A spec
  change lands together with a conformance vector and with matching changes in both reference
  packages.
- **Every behaviour has a vector.** Add or change vectors in `vectors/make_vectors.py`, run it to
  regenerate `vectors/vectors.json`, and make both test suites pass.
- **Both packages stay in step.** Python (`python/`) and TypeScript (`ts/`) must give the same
  decision for every vector.
- **No dependencies in the core packages.** The Python guard uses the standard library; the
  TypeScript guard has no runtime dependencies. The notary verifier uses the standard library plus
  the optional `opentimestamps` package.
- **Never allow on a failure.** No change may turn a timeout, error, rate limit or partial answer
  into `allow`.

## Wording

Reasons and docs describe what a check found, not a judgement of the contract:

- an allow reads "no flags found (N items not checked)";
- never describe a contract or transaction as "safe", and never promise an outcome;
- do not name a real project next to a `caution` or `stop` example. Use placeholder addresses
  such as `0x3333…3333` in vectors and docs.

## Before you open a pull request

```
cd python && python -m pytest tests
cd ts && node --test "test/*.test.ts"
python -m unittest discover -s notary-verifier/tests
```

- Do not commit secrets, keys, salts, `.env` files, local paths or customer data.
- If you used an AI assistant, say so in the pull request description.

## Security issues

Do not open a public issue for a vulnerability. See `SECURITY.md`.

## Licence

By contributing you agree that your contribution is released under the MIT licence of this
repository.
