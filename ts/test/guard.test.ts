import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { CalldataError, decode, SELECTORS } from "../src/calldata.ts";
import { audit, Guard, makePolicy, toResponse } from "../src/core.ts";
import { AllowlistProvider, SafeToCallProvider, type Provider } from "../src/providers.ts";
import { StubProvider } from "../src/testing.ts";

const VECTORS = JSON.parse(readFileSync(new URL("../../vectors/vectors.json", import.meta.url), "utf8"));
const R = "0x7777777777777777777777777777777777777777";
const S = "0x3333333333333333333333333333333333333333";
const NC = ["business logic (not an audit)"];
const NFF = { answer: { verdict: "no_flags_found", reason: "x", not_checked: NC } };
const STOP = { answer: { verdict: "stop", reason: "code changed today", not_checked: NC } };
const CAU = { answer: { verdict: "caution", reason: "single key", not_checked: NC } };
const tx = (to = R, data = "0x") => ({ chain_id: 8453, to, value: "0", data });

test("selectors are the cast sig values", () => {
  assert.deepEqual(Object.keys(SELECTORS).sort(), ["095ea7b3", "2a2d80d1", "2b67b570", "39509351", "87517c45", "8fcbaf0c", "a22cb465", "d505accf"].sort());
});

test("decode rejects a dirty address word", () => {
  assert.throws(() => decode(`0x095ea7b3${"ff".repeat(12)}${"33".repeat(20)}${"00".repeat(32)}`), CalldataError);
});

test("decode leaves unknown and empty calldata alone", () => {
  assert.deepEqual(decode("0x"), [null, []]);
  assert.deepEqual(decode(null), [null, []]);
  assert.deepEqual(decode("0xdeadbeef"), [null, []]);
});

test("a batch with a bad length does not decode", () => {
  const batch: string = VECTORS.vectors.find((v: { id: string }) => v.id === "v20_signature_permit_batch").request.data;
  const words = batch.slice(10).match(/.{64}/g) as string[];
  words[6] = "ff".padStart(64, "0");
  assert.throws(() => decode(`0x2a2d80d1${words.join("")}`), CalldataError);
});

test("providers are combined with AND", async () => {
  const a = new StubProvider({ [R]: NFF }, "a");
  assert.equal((await new Guard({ providers: [a, new StubProvider({ [R]: STOP }, "b")] }).check(tx())).decision, "block");
  assert.equal((await new Guard({ providers: [a, new StubProvider({ [R]: CAU }, "c")] }).check(tx())).decision, "ask_human");
});

test("allowlist provider works offline", async () => {
  const g = new Guard({ providers: [new AllowlistProvider([R])] });
  assert.equal((await g.check(tx())).decision, "allow");
  assert.equal((await g.check(tx(S))).decision, "ask_human");
  assert.equal((await new Guard({ providers: [new AllowlistProvider([R], [1])] }).check(tx())).decision, "ask_human");
});

test("a provider that throws never allows", async () => {
  const broken: Provider = { name: "broken", check: async () => { throw new TypeError("bug"); } };
  const d = await new Guard({ providers: [broken] }).check(tx());
  assert.equal(d.decision, "ask_human");
  assert.match(d.checks[0].error ?? "", /TypeError/);
});

test("a provider that never settles hits the budget", async () => {
  const hang: Provider = { name: "hang", check: () => new Promise(() => {}) };
  const t0 = Date.now();
  const d = await new Guard({ providers: [hang], policy: { timeoutMs: 100 } }).check(tx());
  assert.equal(d.decision, "ask_human");
  assert.equal(d.checks[0].error, "timeout");
  assert.ok(Date.now() - t0 < 1000);
});

test("headless turns ask_human into block", async () => {
  const d = await new Guard({ providers: [new StubProvider({ [R]: CAU })], policy: { headless: true } }).check(tx());
  assert.equal(d.decision, "block");
  assert.match(d.reason, /^no human available \(headless\)/);
});

test("audit keeps raw answers; the response does not", async () => {
  const d = await new Guard({ providers: [new StubProvider({ [R]: STOP })] }).check(tx());
  const a = JSON.parse(JSON.stringify(audit(d)));
  assert.equal(a.spec, "psch/0.1");
  assert.equal(a.checks[0].raw.verdict, "stop");
  assert.ok(!("raw" in (toResponse(d).checks as Array<Record<string, unknown>>)[0]));
});

test("no reason text says safe", async () => {
  for (const v of VECTORS.vectors) {
    const p = { ...VECTORS.default_policy, ...(v.policy ?? {}) };
    const d = await new Guard({ providers: [new StubProvider(v.provider)], policy: { onCaution: p.on_caution, headless: p.headless, timeoutMs: p.timeout_s * 1000 } }).check(v.request);
    assert.doesNotMatch(d.reason.replace('"safe"', ""), /\bsafe\b/);
  }
});

test("defaults: SafeToCall MCP provider, 1.5 s, caution asks a human", () => {
  const g = new Guard();
  assert.ok(g.providers[0] instanceof SafeToCallProvider);
  assert.equal((g.providers[0] as SafeToCallProvider).endpoint, "https://safetocall.xyz/mcp");
  assert.equal(g.policy.timeoutMs, 1500);
  assert.equal(g.policy.onCaution, "ask_human");
  assert.throws(() => makePolicy({ onCaution: "warn" as never }));
});

test("precheck polls a partial answer until complete", async () => {
  let n = 0;
  const warming: Provider = {
    name: "warming",
    check: async () => (++n < 3
      ? { verdict: "caution", reason: "running", not_checked: NC, complete: false, pending: { retry_after_s: 0.01 } }
      : { verdict: "no_flags_found", reason: "done", not_checked: NC }),
  };
  assert.deepEqual(await new Guard({ providers: [warming] }).precheck(tx(), { maxWaitMs: 2000 }), { [R]: { warming: "no_flags_found" } });
  assert.equal(n, 3);
});

test("precheck reports unfinished", async () => {
  const never: Provider = { name: "never", check: async () => ({ verdict: "caution", reason: "r", not_checked: NC, complete: false, pending: { retry_after_s: 5 } }) };
  assert.deepEqual(await new Guard({ providers: [never] }).precheck([R], { chainId: 8453, maxWaitMs: 300 }), { [R]: { never: "unfinished" } });
});
