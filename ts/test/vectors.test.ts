import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { audit, Guard } from "../src/core.ts";
import { StubProvider } from "../src/testing.ts";

const VECTORS = JSON.parse(readFileSync(new URL("../../vectors/vectors.json", import.meta.url), "utf8"));
const DEFAULT = VECTORS.default_policy;

function policyOf(v: { policy?: Record<string, unknown> }) {
  const p = { ...DEFAULT, ...(v.policy ?? {}) };
  return { onCaution: p.on_caution, headless: p.headless, timeoutMs: p.timeout_s * 1000 };
}

test("at least twelve vectors, unique ids", () => {
  const ids = VECTORS.vectors.map((v: { id: string }) => v.id);
  assert.ok(ids.length >= 12);
  assert.equal(new Set(ids).size, ids.length);
});

for (const v of VECTORS.vectors) {
  test(`vector ${v.id}`, async () => {
    const stub = new StubProvider(v.provider);
    const d = await new Guard({ providers: [stub], policy: policyOf(v) }).check(v.request);
    const exp = v.expect;
    assert.equal(d.decision, exp.decision, d.reason);
    if (exp.targets) {
      assert.deepEqual(d.targets.map(([r, a]) => [r, a.toLowerCase()]), exp.targets.map(([r, a]: [string, string]) => [r, a.toLowerCase()]));
      assert.deepEqual([...new Set(stub.calls.map((c) => c[1]))].sort(), [...new Set(exp.targets.map(([, a]: [string, string]) => a.toLowerCase()))].sort());
    }
    for (const needle of exp.reason_contains ?? []) assert.ok(d.reason.includes(needle), d.reason);
    if (exp.retry_after === true) assert.ok(d.retry_after_s !== null && d.retry_after_s > 0);
    if (exp.retry_after === false) assert.equal(d.retry_after_s, null);
    if (d.decision === "allow") assert.ok(d.checks.length && d.checks.every((c) => c.outcome === "allow"));
    const record = JSON.parse(JSON.stringify(audit(d)));
    assert.equal(record.decision, d.decision);
    assert.equal(record.checks.length, d.checks.length);
  });
}
