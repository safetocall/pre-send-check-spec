// SPDX-License-Identifier: MIT
/**
 * The guard: one transaction in, one decision out (allow / ask_human / block). Same rules as the
 * Python core and SPEC.md section 4:
 *
 * - any answer `stop`                                        -> block
 * - `caution`                                                -> ask_human (policy onCaution)
 * - `no_flags_found` with a non-empty not_checked, not partial -> allow
 * - timeout, error, rate limit, partial, unknown verdict,
 *   missing not_checked, calldata that does not decode       -> ask_human, never allow
 * - many addresses or providers: any block blocks, else any ask_human asks, else allow
 * - headless: ask_human becomes block, with retryAfterS
 */
import { ADDRESS_RE, CalldataError, decode, type Role } from "./calldata.ts";
import { ProviderError, ProviderTimeout, SafeToCallProvider, type Provider } from "./providers.ts";

export const SPEC_VERSION = "psch/0.1";
export type Outcome = "allow" | "ask_human" | "block";
export const DECISIONS: readonly Outcome[] = ["allow", "ask_human", "block"];
export const VERDICTS = ["no_flags_found", "caution", "stop"] as const;
const RANK: Record<Outcome, number> = { allow: 0, ask_human: 1, block: 2 };

export interface Policy {
  /** `ask_human` (default) | `block` | `allow`. */
  onCaution: Outcome;
  /** No human can be asked: ask_human becomes block. */
  headless: boolean;
  /** Time budget for all checks of one transaction, ms (default 1500). */
  timeoutMs: number;
  /** Suggested wait after a timeout, rate limit or error when the provider gave none, seconds. */
  retryAfterS: number;
}

export const DEFAULT_POLICY: Policy = { onCaution: "ask_human", headless: false, timeoutMs: 1500, retryAfterS: 5 };

export function makePolicy(p: Partial<Policy> = {}): Policy {
  const policy = { ...DEFAULT_POLICY, ...p };
  if (!DECISIONS.includes(policy.onCaution)) throw new Error(`onCaution: expected one of ${DECISIONS.join(", ")}`);
  if (!(policy.timeoutMs > 0 && policy.timeoutMs <= 60_000)) throw new Error("timeoutMs must be > 0 and <= 60000");
  return policy;
}

export interface Request {
  chain_id: number;
  from: string | null;
  to: string | null;
  /** Decimal wei string. */
  value: string;
  data: string;
}

export interface Check {
  provider: string;
  role: Role;
  address: string;
  outcome: Outcome;
  reason: string;
  verdict: string | null;
  complete: boolean | null;
  not_checked_count: number | null;
  error: string | null;
  elapsed_ms: number;
  retry_after_s: number | null;
  raw: unknown;
}

export interface Decision {
  decision: Outcome;
  reasons: string[];
  reason: string;
  request: Record<string, unknown>;
  targets: Array<[Role, string]>;
  checks: Check[];
  call: string | null;
  retry_after_s: number | null;
  at: string;
  policy: Policy;
}

/** Everything needed to replay a decision later, raw answers included. */
export function audit(d: Decision): Record<string, unknown> {
  return {
    spec: SPEC_VERSION,
    at: d.at,
    request: d.request,
    decision: d.decision,
    reasons: d.reasons,
    retry_after_s: d.retry_after_s,
    policy: { on_caution: d.policy.onCaution, headless: d.policy.headless, timeout_s: d.policy.timeoutMs / 1000 },
    call: d.call,
    targets: d.targets.map(([role, address]) => ({ role, address })),
    checks: d.checks,
  };
}

/** The spec's response object, without raw answers. */
export function toResponse(d: Decision): Record<string, unknown> {
  const out: Record<string, unknown> = { decision: d.decision, reason: d.reason, reasons: d.reasons };
  if (d.retry_after_s !== null) out.retry_after_s = d.retry_after_s;
  out.checks = d.checks.map(({ raw: _raw, ...rest }) => rest);
  return out;
}

// ------------------------------------------------------------------ request

function quantity(value: unknown): string | null {
  if (typeof value === "bigint") return value >= 0n ? value.toString() : null;
  if (typeof value === "number") return Number.isSafeInteger(value) && value >= 0 ? String(value) : null;
  if (typeof value === "string") {
    const v = value.trim();
    if (!/^(0x[0-9a-fA-F]+|\d+)$/.test(v)) return null;
    return BigInt(v).toString();
  }
  return null;
}

/** Canonical request (`chain_id, from, to, value, data`) and a problem, if any. */
export function normalizeRequest(tx: unknown): [Record<string, unknown>, string | null] {
  if (!tx || typeof tx !== "object" || Array.isArray(tx)) return [{}, "request is not an object"];
  const t = tx as Record<string, unknown>;
  let chain = t.chain_id ?? t.chainId;
  if (typeof chain === "string" && /^\d+$/.test(chain.trim())) chain = Number(chain.trim());
  let data = t.data ?? t.input;
  if (data === null || data === undefined || data === "") data = "0x";
  const value = quantity(t.value ?? 0);
  const req: Record<string, unknown> = { chain_id: chain, from: t.from ?? null, to: t.to ?? null, value: value ?? t.value, data };
  if (typeof chain !== "number" || !Number.isSafeInteger(chain) || chain <= 0) return [req, "chain_id is not a positive integer"];
  if (req.to !== null && (typeof req.to !== "string" || !ADDRESS_RE.test(req.to))) return [req, "to is not a 0x address"];
  if (req.from !== null && (typeof req.from !== "string" || !ADDRESS_RE.test(req.from))) return [req, "from is not a 0x address"];
  if (value === null) return [req, "value is not a non-negative integer"];
  if (typeof data !== "string" || !/^0x/i.test(data)) return [req, "data is not a 0x hex string"];
  return [req, null];
}

/** `[call name, targets, calldata problem]`; `to` first, duplicates removed. */
export function targetsOf(req: Record<string, unknown>): [string | null, Array<[Role, string]>, string | null] {
  const out: Array<[Role, string]> = [];
  if (typeof req.to === "string") out.push(["to", req.to]);
  let call: string | null = null;
  let extra: Array<[Role, string]> = [];
  let problem: string | null = null;
  try {
    [call, extra] = decode(req.data as string);
  } catch (error) {
    if (!(error instanceof CalldataError)) throw error;
    problem = error.message;
  }
  const seen = new Set(out.map(([, a]) => a.toLowerCase()));
  for (const [role, a] of extra) {
    if (!seen.has(a.toLowerCase())) {
      seen.add(a.toLowerCase());
      out.push([role, a]);
    }
  }
  return [call, out, problem];
}

// ------------------------------------------------------------------ answers

export interface Classified {
  outcome: Outcome;
  reason: string;
  verdict: string | null;
  complete: boolean;
  notCheckedCount: number | null;
  retryAfterS: number | null;
}

export function classify(answer: unknown, policy: Policy): Classified {
  if (!answer || typeof answer !== "object" || Array.isArray(answer)) {
    return { outcome: "ask_human", reason: "answer is not an object", verdict: null, complete: false, notCheckedCount: null, retryAfterS: null };
  }
  const a = answer as Record<string, unknown>;
  const verdict = a.verdict;
  const text = String(a.reason ?? "").trim();
  const nc = Array.isArray(a.not_checked) ? a.not_checked.length : null;
  const pending = a.pending;
  const partial = a.complete === false || Boolean(pending);
  const complete = !partial;
  let retry: number | null = null;
  if (pending && typeof pending === "object") {
    const r = Number((pending as Record<string, unknown>).retry_after_s);
    retry = Number.isFinite(r) ? r : null;
  }
  const base = { complete, notCheckedCount: nc, retryAfterS: retry };
  if (typeof verdict !== "string" || !(VERDICTS as readonly string[]).includes(verdict)) {
    return { ...base, outcome: "ask_human", reason: `no usable verdict (got ${JSON.stringify(verdict ?? null).slice(0, 40)})`, verdict: null };
  }
  if (verdict === "stop") return { ...base, outcome: "block", reason: `stop: ${text || "no reason given"}`, verdict };
  if (!nc) return { ...base, outcome: "ask_human", reason: `${verdict} but the answer lists nothing under not_checked`, verdict };
  if (partial) return { ...base, outcome: "ask_human", reason: `answer not complete yet (${verdict} so far)`, verdict };
  if (verdict === "caution") return { ...base, outcome: policy.onCaution, reason: `caution: ${text || "no reason given"}`, verdict };
  return { ...base, outcome: "allow", reason: `no flags found (${nc} items not checked)`, verdict };
}

async function askCheck(provider: Provider, chainId: number, role: Role, address: string, policy: Policy, signal: AbortSignal): Promise<Check> {
  const name = provider.name ?? "provider";
  const t0 = performance.now();
  const ms = () => Math.round(performance.now() - t0);
  const failed = (reason: string, error: string, retry: number | null): Check => ({
    provider: name, role, address, outcome: "ask_human", reason, verdict: null, complete: null,
    not_checked_count: null, error: error.slice(0, 200), elapsed_ms: ms(), retry_after_s: retry, raw: null,
  });
  let answer: unknown;
  try {
    answer = await provider.check(chainId, address, { timeoutMs: policy.timeoutMs, signal });
  } catch (error) {
    if (error instanceof ProviderTimeout || (error as { name?: string })?.name === "TimeoutError") {
      return failed(`${name}: no answer for ${role} ${address} within the time budget`, `timeout: ${(error as Error).message}`, policy.retryAfterS);
    }
    if (error instanceof ProviderError) {
      const retry = ["rate_limited", "network", "http_error"].includes(error.kind) ? policy.retryAfterS : null;
      return failed(`${name}: check of ${role} ${address} failed (${error.kind})`, error.message, retry);
    }
    // A provider bug must not become an allow.
    return failed(`${name}: check of ${role} ${address} failed`, `${(error as Error)?.name ?? "Error"}: ${(error as Error)?.message ?? error}`, null);
  }
  const c = classify(answer, policy);
  let retry = c.retryAfterS;
  if (c.outcome === "ask_human" && c.verdict !== "caution" && retry === null) retry = policy.retryAfterS;
  return {
    provider: name, role, address, outcome: c.outcome, reason: `${name} on ${role} ${address}: ${c.reason}`, verdict: c.verdict,
    complete: c.complete, not_checked_count: c.notCheckedCount, error: null, elapsed_ms: ms(), retry_after_s: retry, raw: answer,
  };
}

// ------------------------------------------------------------------ guard

export class Guard {
  readonly providers: Provider[];
  readonly policy: Policy;

  constructor(options: { providers?: Provider[]; policy?: Partial<Policy> } = {}) {
    this.providers = options.providers ?? [new SafeToCallProvider()];
    if (this.providers.length === 0) throw new Error("at least one provider is needed");
    this.policy = makePolicy(options.policy);
  }

  private final(d: Decision): Decision {
    if (d.decision === "ask_human" && this.policy.headless) {
      d.decision = "block";
      d.reasons = d.reasons.length ? d.reasons.map((r) => `no human available (headless): ${r}`) : ["no human available (headless)"];
    }
    if (d.decision === "allow") d.retry_after_s = null;
    d.reason = d.reasons.join("; ");
    return d;
  }

  /** Decide one transaction. Never throws for provider problems; never allows on them. */
  async check(tx: unknown): Promise<Decision> {
    const [req, problem] = normalizeRequest(tx);
    const d: Decision = {
      decision: "ask_human", reasons: [], reason: "", request: req, targets: [], checks: [], call: null,
      retry_after_s: null, at: new Date().toISOString(), policy: this.policy,
    };
    if (problem) {
      d.reasons = [`request not understood: ${problem}`];
      return this.final(d);
    }
    if (!req.to) {
      d.reasons = ["contract creation (no to address): nothing to check"];
      return this.final(d);
    }
    const [call, targets, cdProblem] = targetsOf(req);
    d.call = call;
    d.targets = targets;

    const controller = new AbortController();
    const budget = this.policy.timeoutMs;
    const jobs = targets.flatMap(([role, address]) => this.providers.map((p) => ({ p, role, address })));
    let timer: ReturnType<typeof setTimeout> | undefined;
    const deadline = new Promise<"deadline">((resolve) => {
      timer = setTimeout(() => resolve("deadline"), budget + 50);
    });
    const results: Array<Check | null> = jobs.map(() => null);
    const running = jobs.map(({ p, role, address }, i) =>
      askCheck(p, req.chain_id as number, role, address, this.policy, controller.signal).then((c) => {
        results[i] = c;
      }),
    );
    await Promise.race([Promise.all(running), deadline]);
    clearTimeout(timer);
    controller.abort();
    d.checks = results.map((c, i) => c ?? {
      provider: jobs[i].p.name ?? "provider", role: jobs[i].role, address: jobs[i].address, outcome: "ask_human" as Outcome,
      reason: `${jobs[i].p.name ?? "provider"}: no answer for ${jobs[i].role} ${jobs[i].address} within ${budget / 1000} s`,
      verdict: null, complete: null, not_checked_count: null, error: "timeout", elapsed_ms: budget,
      retry_after_s: this.policy.retryAfterS, raw: null,
    });

    let worst = Math.max(...d.checks.map((c) => RANK[c.outcome]), cdProblem ? RANK.ask_human : 0);
    if (!d.checks.length) worst = RANK.ask_human;
    d.decision = DECISIONS[worst];
    d.reasons = d.checks.filter((c) => c.outcome === d.decision).map((c) => c.reason);
    if (cdProblem && d.decision === "ask_human") d.reasons.unshift(`calldata not decoded: ${cdProblem}`);
    if (d.decision === "ask_human") {
      // A stop is final; only an unanswered or unfinished check is worth retrying.
      const retries = d.checks.filter((c) => c.outcome === "ask_human" && c.retry_after_s !== null).map((c) => c.retry_after_s as number);
      d.retry_after_s = retries.length ? Math.max(...retries) : null;
    }
    return this.final(d);
  }

  /**
   * Warm the providers before sign time (at quote or plan time). Asks again while an answer is
   * partial, up to maxWaitMs per address. Returns {address: {provider: verdict | "unfinished" |
   * "error: ..."}}. It decides nothing.
   */
  async precheck(txOrAddresses: unknown, options: { chainId?: number; maxWaitMs?: number; callTimeoutMs?: number } = {}): Promise<Record<string, Record<string, string>>> {
    const maxWait = options.maxWaitMs ?? 30_000;
    const callTimeout = options.callTimeoutMs ?? 10_000;
    let chainId = options.chainId;
    let addresses: string[];
    if (Array.isArray(txOrAddresses)) {
      if (chainId === undefined) throw new Error("chainId is needed with a list of addresses");
      addresses = [...new Set(txOrAddresses as string[])];
    } else {
      const [req, problem] = normalizeRequest(txOrAddresses);
      if (problem) throw new Error(problem);
      chainId = req.chain_id as number;
      addresses = targetsOf(req)[1].map(([, a]) => a);
    }
    const out: Record<string, Record<string, string>> = {};
    for (const address of addresses) {
      out[address] = {};
      for (const provider of this.providers) {
        const t0 = Date.now();
        for (;;) {
          const left = maxWait - (Date.now() - t0);
          if (left <= 0) {
            out[address][provider.name] = "unfinished";
            break;
          }
          let answer: unknown;
          try {
            answer = await provider.check(chainId, address, { timeoutMs: Math.min(callTimeout, left) });
          } catch (error) {
            out[address][provider.name] = `error: ${(error as Error)?.name}: ${(error as Error)?.message}`.slice(0, 200);
            break;
          }
          const c = classify(answer, this.policy);
          if (c.complete) {
            out[address][provider.name] = c.verdict ?? "no usable verdict";
            break;
          }
          const wait = (c.retryAfterS ?? 3) * 1000;
          if (Date.now() - t0 + wait >= maxWait) {
            out[address][provider.name] = "unfinished";
            break;
          }
          await new Promise((r) => setTimeout(r, wait));
        }
      }
    }
    return out;
  }
}
