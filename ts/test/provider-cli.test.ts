import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync } from "node:fs";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, test } from "node:test";
import { fileURLToPath } from "node:url";
import { Guard } from "../src/core.ts";
import { run } from "../src/cli.ts";
import { SafeToCallProvider } from "../src/providers.ts";

const R = "0x7777777777777777777777777777777777777777";
const T = "0x2222222222222222222222222222222222222222";
const S = "0x3333333333333333333333333333333333333333";
const NC = ["business logic (not an audit)"];
const NFF = { verdict: "no_flags_found", reason: "no warning signal in the checks that ran", not_checked: NC };
const STOP = { verdict: "stop", reason: "code changed in the last 24 hours", not_checked: NC };
const CAU = { verdict: "caution", reason: "upgrade authority is a single key", not_checked: NC };
const APPROVE = `0x095ea7b3${S.slice(2).padStart(64, "0")}${"f".repeat(64)}`;
const tx = (to = R, data = "0x") => ({ chain_id: 8453, to, value: "0", data });

type Route = { status: number; text: string; type: string; delayMs: number };
const routes = new Map<string, Route>();
const requests: Array<{ headers: Record<string, unknown>; body: any }> = [];
let server: Server;
let url = "";

const rpc = (answer: unknown, isError = false) => JSON.stringify({ jsonrpc: "2.0", id: 1, result: { content: [{ type: "text", text: JSON.stringify(answer) }], isError } });
function answer(address: string, a: unknown, opts: { sse?: boolean; isError?: boolean; delayMs?: number } = {}) {
  const text = rpc(a, opts.isError);
  routes.set(address.toLowerCase(), opts.sse
    ? { status: 200, text: `event: message\ndata: ${text}\n\n`, type: "text/event-stream", delayMs: opts.delayMs ?? 0 }
    : { status: 200, text, type: "application/json", delayMs: opts.delayMs ?? 0 });
}
const status = (address: string, code: number) => routes.set(address.toLowerCase(), { status: code, text: "{}", type: "application/json", delayMs: 0 });

before(async () => {
  server = createServer((req, res) => {
    let raw = "";
    req.on("data", (c) => (raw += c));
    req.on("end", () => {
      const body = JSON.parse(raw || "{}");
      requests.push({ headers: req.headers, body });
      const r = routes.get(String(body?.params?.arguments?.address ?? "").toLowerCase()) ?? { status: 500, text: "no route", type: "text/plain", delayMs: 0 };
      setTimeout(() => {
        if (res.destroyed) return;
        res.writeHead(r.status, { "content-type": r.type });
        res.end(r.text);
      }, r.delayMs);
    });
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  url = `http://127.0.0.1:${(server.address() as AddressInfo).port}/mcp`;
});
after(() => {
  server.closeAllConnections();
  server.close();
});

const guard = (timeoutMs = 1500) => new Guard({ providers: [new SafeToCallProvider({ endpoint: url })], policy: { timeoutMs } });

test("MCP request shape", async () => {
  answer(R, NFF);
  requests.length = 0;
  assert.equal((await guard().check(tx())).decision, "allow");
  assert.equal(requests[0].body.method, "tools/call");
  assert.deepEqual(requests[0].body.params, { name: "check_contract_before_send", arguments: { chain_id: 8453, address: R } });
  assert.match(String(requests[0].headers.accept), /text\/event-stream/);
  assert.match(String(requests[0].headers["user-agent"]), /^pre-send-guard\//);
});

test("SSE answer", async () => {
  answer(R, STOP, { sse: true });
  assert.equal((await guard().check(tx())).decision, "block");
});

test("HTTP 429 and 500 are ask_human", async () => {
  status(R, 429);
  const d = await guard().check(tx());
  assert.equal(d.decision, "ask_human");
  assert.match(d.checks[0].error ?? "", /^rate_limited/);
  assert.ok(d.retry_after_s);
  status(R, 500);
  assert.equal((await guard().check(tx())).decision, "ask_human");
});

test("isError is ask_human", async () => {
  answer(R, { error: "free limit reached" }, { isError: true });
  const d = await guard().check(tx());
  assert.equal(d.decision, "ask_human");
  assert.match(d.checks[0].error ?? "", /refused/);
});

test("slow endpoint hits the budget", async () => {
  answer(R, NFF, { delayMs: 1000 });
  const d = await guard(200).check(tx());
  assert.equal(d.decision, "ask_human");
  assert.match(d.checks[0].error ?? "", /timeout/);
});

test("unreachable endpoint is ask_human", async () => {
  const d = await new Guard({ providers: [new SafeToCallProvider({ endpoint: "http://127.0.0.1:9/mcp" })] }).check(tx());
  assert.equal(d.decision, "ask_human");
});

test("condensed free answer without a complete field is accepted", async () => {
  answer(R, { ...NFF, unknowns: [], query: { chain_id: 8453, address: R }, note: "condensed" });
  assert.equal((await guard().check(tx())).decision, "allow");
});

// ---------------------------------------------------------------- CLI

const cli = (stdin: unknown, opts: Record<string, unknown> = {}) =>
  run(typeof stdin === "string" ? stdin : JSON.stringify(stdin), { endpoint: url, ...opts });

test("cli: allow is {decision, reason} only", async () => {
  answer(R, NFF);
  const [code, out] = await cli(tx());
  assert.equal(code, 0);
  const a = JSON.parse(out);
  assert.deepEqual(Object.keys(a).sort(), ["decision", "reason"]);
  assert.equal(a.decision, "allow");
});

test("cli: stop on the approve spender blocks", async () => {
  answer(T, NFF);
  answer(S, STOP);
  const a = JSON.parse((await cli(tx(T, APPROVE)))[1]);
  assert.equal(a.decision, "block");
  assert.match(a.reason, /spender/);
});

test("cli: caution is warn by default, block on request", async () => {
  answer(R, CAU);
  assert.equal(JSON.parse((await cli(tx()))[1]).decision, "warn");
  assert.equal(JSON.parse((await cli(tx(), { onAskHuman: "block" }))[1]).decision, "block");
  assert.equal(JSON.parse((await cli(tx(), { onCaution: "block" }))[1]).decision, "block");
});

test("cli: errors never allow", async () => {
  status(R, 429);
  const a = JSON.parse((await cli(tx()))[1]);
  assert.equal(a.decision, "warn");
  assert.match(a.reason, /^needs a human look/);
});

test("cli: --wait retries an unfinished check", async () => {
  answer(R, { ...NFF, complete: false, pending: { retry_after_s: 0.05 } });
  setTimeout(() => answer(R, NFF), 20);
  assert.equal(JSON.parse((await cli(tx(), { waitS: 2 }))[1]).decision, "allow");
});

test("cli: evm-mcp-server input shape", async () => {
  answer(R, NFF);
  const [code, out] = await cli(`{"chain_id":8453,"to":"${R}","data":"0x","value":"1000000000000000000"}`);
  assert.equal(code, 0);
  assert.equal(JSON.parse(out).decision, "allow");
});

test("cli: bad input exits 2", async () => {
  assert.equal((await run("not json"))[0], 2);
  assert.equal((await run('{"chain_id":8453,"to":"0x12"}'))[0], 2);
  assert.equal((await run("x".repeat(64 * 1024 + 1)))[0], 2);
});

test("cli: audit log keeps the raw answer", async () => {
  answer(R, STOP);
  const log = join(mkdtempSync(join(tmpdir(), "psg-")), "audit.jsonl");
  await cli(tx(), { auditLog: log });
  const rec = JSON.parse(readFileSync(log, "utf8").split("\n")[0]);
  assert.equal(rec.decision, "block");
  assert.equal(rec.checks[0].raw.verdict, "stop");
});

test("cli: as a process", async () => {
  answer(R, STOP);
  const bin = fileURLToPath(new URL("../src/bin.ts", import.meta.url));
  // spawnSync would block this process's event loop and with it the fake server, so run async.
  const { spawn } = await import("node:child_process");
  const go = (input: string, args: string[]) => new Promise<{ code: number | null; out: string }>((resolve) => {
    const child = spawn(process.execPath, [bin, ...args], { stdio: ["pipe", "pipe", "pipe"] });
    let out = "";
    child.stdout.on("data", (c) => (out += c));
    child.on("close", (code) => resolve({ code, out }));
    child.stdin.end(input);
  });
  const ok = await go(JSON.stringify(tx()), ["--endpoint", url]);
  assert.equal(ok.code, 0);
  assert.equal(JSON.parse(ok.out).decision, "block");
  const bad = await go("{}", []);
  assert.equal(bad.code, 2);
  assert.equal(bad.out, "");
  assert.equal(spawnSync(process.execPath, [bin, "--on-ask-human", "maybe"], { input: "{}" }).status, 2);
});
