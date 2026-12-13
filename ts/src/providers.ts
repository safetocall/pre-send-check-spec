// SPDX-License-Identifier: MIT
/**
 * Check providers. A provider answers one question: what does it say about one address on one
 * chain. It resolves to an answer object (`verdict`, `reason`, `not_checked`, optional `complete` /
 * `pending`) or rejects with ProviderError / ProviderTimeout. The guard, not the provider, turns
 * answers into allow / ask_human / block.
 */

export const SAFETOCALL_MCP = "https://safetocall.xyz/mcp";
export const MCP_TOOL = "check_contract_before_send";
export const MCP_PROTOCOL_VERSION = "2025-06-18";
export const USER_AGENT = "pre-send-guard/0.1";
const MAX_BODY = 2 * 1024 * 1024;

export type ProviderErrorKind = "rate_limited" | "http_error" | "network" | "protocol" | "refused";

export class ProviderError extends Error {
  readonly kind: ProviderErrorKind;
  readonly detail: string;
  constructor(kind: ProviderErrorKind, detail = "") {
    super(detail ? `${kind}: ${detail}` : kind);
    this.name = "ProviderError";
    this.kind = kind;
    this.detail = detail;
  }
}

export class ProviderTimeout extends Error {
  constructor(message = "no answer within the time budget") {
    super(message);
    this.name = "ProviderTimeout";
  }
}

export interface CheckOptions {
  timeoutMs: number;
  signal?: AbortSignal;
}

export interface Provider {
  readonly name: string;
  check(chainId: number, address: string, options: CheckOptions): Promise<unknown>;
}

/** The tool answer from a JSON-RPC `tools/call` response (plain JSON or SSE). */
export function parseMcpBody(text: string): Record<string, unknown> {
  const stripped = text.trim();
  const candidates = stripped.startsWith("{")
    ? [stripped]
    : stripped.split(/\r?\n/).filter((l) => l.startsWith("data:")).map((l) => l.slice(5).trim()).reverse();
  let message: Record<string, unknown> | undefined;
  for (const c of candidates) {
    try {
      const parsed = JSON.parse(c);
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        message = parsed;
        break;
      }
    } catch {
      /* next */
    }
  }
  if (!message) throw new ProviderError("protocol", "answer was not JSON-RPC");
  if ("error" in message) throw new ProviderError("protocol", `JSON-RPC error ${JSON.stringify(message.error).slice(0, 200)}`);
  const result = message.result as Record<string, unknown> | undefined;
  if (!result || typeof result !== "object") throw new ProviderError("protocol", "JSON-RPC answer has no result");
  let data: unknown;
  for (const item of (Array.isArray(result.content) ? result.content : []) as Array<Record<string, unknown>>) {
    if (item && item.type === "text") {
      try {
        data = JSON.parse(String(item.text ?? ""));
      } catch {
        data = undefined;
      }
      break;
    }
  }
  const isObj = (v: unknown): v is Record<string, unknown> => !!v && typeof v === "object" && !Array.isArray(v);
  if (!isObj(data) && isObj(result.structuredContent)) data = result.structuredContent;
  if (result.isError) {
    const detail = isObj(data) && data.error ? String(data.error) : "tool returned isError";
    throw new ProviderError("refused", detail.slice(0, 200));
  }
  if (!isObj(data)) throw new ProviderError("protocol", "tool answer had no JSON content");
  return data;
}

/** SafeToCall over its public MCP endpoint (free tier, no key, rate-limited). */
export class SafeToCallProvider implements Provider {
  readonly name = "safetocall";
  readonly endpoint: string;
  readonly headers: Record<string, string>;
  private readonly fetchImpl: typeof fetch;

  constructor(options: { endpoint?: string; headers?: Record<string, string>; fetch?: typeof fetch } = {}) {
    this.endpoint = options.endpoint ?? SAFETOCALL_MCP;
    this.headers = { ...(options.headers ?? {}) };
    this.fetchImpl = options.fetch ?? globalThis.fetch;
  }

  async check(chainId: number, address: string, options: CheckOptions): Promise<unknown> {
    const timeout = AbortSignal.timeout(Math.max(1, Math.floor(options.timeoutMs)));
    const signal = options.signal ? AbortSignal.any([timeout, options.signal]) : timeout;
    let response: Response;
    let text: string;
    try {
      response = await this.fetchImpl(this.endpoint, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          accept: "application/json, text/event-stream",
          "mcp-protocol-version": MCP_PROTOCOL_VERSION,
          "user-agent": USER_AGENT,
          ...this.headers,
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "tools/call",
          params: { name: MCP_TOOL, arguments: { chain_id: chainId, address } },
        }),
        redirect: "error",
        signal,
      });
      if (response.status === 429) throw new ProviderError("rate_limited", "HTTP 429");
      if (response.status < 200 || response.status >= 300) throw new ProviderError("http_error", `HTTP ${response.status}`);
      text = await response.text();
    } catch (error) {
      if (error instanceof ProviderError) throw error;
      const name = (error as { name?: string })?.name;
      if (name === "TimeoutError" || name === "AbortError" || timeout.aborted) {
        throw new ProviderTimeout(`no answer within ${options.timeoutMs} ms`);
      }
      throw new ProviderError("network", String((error as Error)?.message ?? error).slice(0, 200));
    }
    if (text.length > MAX_BODY) throw new ProviderError("protocol", "answer too large");
    return parseMcpBody(text);
  }
}

/** Offline provider: listed addresses get `no_flags_found`, others `caution`. */
export class AllowlistProvider implements Provider {
  readonly name = "allowlist";
  private readonly addresses: Set<string>;
  private readonly chainIds?: Set<number>;

  constructor(addresses: Iterable<string>, chainIds?: Iterable<number>) {
    this.addresses = new Set([...addresses].map((a) => a.toLowerCase()));
    this.chainIds = chainIds ? new Set(chainIds) : undefined;
  }

  async check(chainId: number, address: string): Promise<unknown> {
    const listed = this.addresses.has(address.toLowerCase()) && (!this.chainIds || this.chainIds.has(chainId));
    return {
      verdict: listed ? "no_flags_found" : "caution",
      reason: listed ? "address is on the local allowlist" : "address is not on the local allowlist",
      not_checked: ["everything except membership of the local allowlist (no onchain data is read)"],
    };
  }
}
