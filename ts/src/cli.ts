// SPDX-License-Identifier: MIT
/**
 * safetocall-preflight: the command transport of the pre-send check hook.
 *
 * stdin:  {"chain_id": 8453, "to": "0x...", "value": "0", "data": "0x..."}   (chainId, from, hex value accepted)
 * stdout: {"decision": "allow" | "warn" | "block", "reason": "..."}           (one line)
 *
 * The command contract of evm-mcp-server's opt-in preflight hook and similar hosts. ask_human is
 * written as `warn` (the host shows the reason to its human) unless `--on-ask-human block`.
 * Exit 0 with an answer; exit 2 when the input is not a transaction (nothing on stdout, so the host
 * applies its own on_error). Provider errors, timeouts and rate limits are answers, never allow.
 */
import { appendFileSync } from "node:fs";
import { parseArgs } from "node:util";
import { audit, Guard, normalizeRequest, toResponse, type Decision, type Outcome } from "./core.ts";
import { SAFETOCALL_MCP, SafeToCallProvider, type Provider } from "./providers.ts";

export const MAX_INPUT = 64 * 1024;
const MAX_REASON = 240;

export interface CliOptions {
  onAskHuman: "warn" | "block";
  onCaution: Outcome;
  timeoutS: number;
  waitS: number;
  endpoint: string;
  auditLog?: string;
  format: "command" | "full";
}

export const DEFAULT_CLI: CliOptions = {
  onAskHuman: "warn", onCaution: "ask_human", timeoutS: 1.5, waitS: 0, endpoint: SAFETOCALL_MCP, format: "command",
};

function short(reasons: string[]): string {
  if (!reasons.length) return "";
  const more = reasons.length > 1 ? ` (+${reasons.length - 1} more)` : "";
  let head = reasons[0];
  if (head.length + more.length > MAX_REASON) head = `${head.slice(0, MAX_REASON - more.length - 3)}...`;
  return head + more;
}

export function toCommandAnswer(d: Decision, onAskHuman: "warn" | "block"): { decision: "allow" | "warn" | "block"; reason: string } {
  if (d.decision === "allow") return { decision: "allow", reason: short(d.reasons) || `no flags found for ${d.targets.length} address(es)` };
  if (d.decision === "block") return { decision: "block", reason: short(d.reasons) };
  return { decision: onAskHuman, reason: `needs a human look: ${short(d.reasons)}` };
}

export async function run(stdinText: string, options: Partial<CliOptions> = {}, provider?: Provider): Promise<[number, string]> {
  const o = { ...DEFAULT_CLI, ...options };
  if (Buffer.byteLength(stdinText, "utf8") > MAX_INPUT) return [2, "input over 64 KiB"];
  let tx: unknown;
  try {
    tx = JSON.parse(stdinText);
  } catch {
    return [2, "input is not JSON"];
  }
  const [, problem] = normalizeRequest(tx);
  if (problem) return [2, `input is not a transaction: ${problem}`];
  const guard = new Guard({
    providers: [provider ?? new SafeToCallProvider({ endpoint: o.endpoint })],
    policy: { onCaution: o.onCaution, headless: false, timeoutMs: o.timeoutS * 1000 },
  });
  const t0 = Date.now();
  let d = await guard.check(tx);
  // Optional extra wait for an unfinished or unanswered check (never for a caution or stop).
  while (d.decision === "ask_human" && d.retry_after_s !== null) {
    const left = o.waitS * 1000 - (Date.now() - t0);
    if (left <= 0) break;
    await new Promise((r) => setTimeout(r, Math.min((d.retry_after_s as number) * 1000, left)));
    if (o.waitS * 1000 - (Date.now() - t0) < 200) break;
    d = await guard.check(tx);
  }
  if (o.auditLog) {
    try {
      appendFileSync(o.auditLog, `${JSON.stringify(audit(d))}\n`, "utf8");
    } catch (error) {
      process.stderr.write(`safetocall-preflight: audit log not written: ${(error as Error).message}\n`);
    }
  }
  const out = o.format === "full" ? toResponse(d) : toCommandAnswer(d, o.onAskHuman);
  return [0, JSON.stringify(out)];
}

export function parseCli(argv: string[]): CliOptions {
  const { values } = parseArgs({
    args: argv,
    options: {
      "on-ask-human": { type: "string", default: "warn" },
      "on-caution": { type: "string", default: "ask_human" },
      timeout: { type: "string", default: "1.5" },
      wait: { type: "string", default: "0" },
      endpoint: { type: "string", default: SAFETOCALL_MCP },
      "audit-log": { type: "string" },
      format: { type: "string", default: "command" },
    },
    strict: true,
  });
  const pick = <T extends string>(v: string, allowed: readonly T[], flag: string): T => {
    if (!(allowed as readonly string[]).includes(v)) throw new Error(`--${flag}: expected one of ${allowed.join(", ")}`);
    return v as T;
  };
  const num = (v: string, flag: string) => {
    const n = Number(v);
    if (!Number.isFinite(n) || n < 0) throw new Error(`--${flag}: expected a number of seconds`);
    return n;
  };
  return {
    onAskHuman: pick(values["on-ask-human"] as string, ["warn", "block"], "on-ask-human"),
    onCaution: pick(values["on-caution"] as string, ["ask_human", "block", "allow"], "on-caution"),
    timeoutS: num(values.timeout as string, "timeout"),
    waitS: num(values.wait as string, "wait"),
    endpoint: values.endpoint as string,
    auditLog: values["audit-log"] as string | undefined,
    format: pick(values.format as string, ["command", "full"], "format"),
  };
}

async function readStdin(): Promise<string> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of process.stdin) {
    chunks.push(chunk as Buffer);
    size += (chunk as Buffer).length;
    if (size > MAX_INPUT) break;
  }
  return Buffer.concat(chunks).toString("utf8");
}

export async function main(argv = process.argv.slice(2)): Promise<number> {
  let options: CliOptions;
  try {
    options = parseCli(argv);
  } catch (error) {
    process.stderr.write(`safetocall-preflight: ${(error as Error).message}\n`);
    return 2;
  }
  const [code, text] = await run(await readStdin(), options);
  if (code === 0) process.stdout.write(`${text}\n`);
  else process.stderr.write(`safetocall-preflight: ${text}\n`);
  return code;
}
