// SPDX-License-Identifier: MIT
/** A stub provider for offline tests and the conformance vectors (vectors/vectors.json). */
import { ProviderError, ProviderTimeout, type CheckOptions, type Provider, type ProviderErrorKind } from "./providers.ts";

export interface StubEntry {
  answer?: unknown;
  error?: ProviderErrorKind;
  timeout?: boolean;
  delay_ms?: number;
}

export class StubProvider implements Provider {
  readonly name: string;
  readonly table: Map<string, StubEntry>;
  readonly calls: Array<[number, string, number]> = [];

  constructor(table: Record<string, StubEntry>, name = "stub") {
    this.name = name;
    this.table = new Map(Object.entries(table).map(([k, v]) => [k.toLowerCase(), v]));
  }

  async check(chainId: number, address: string, options: CheckOptions): Promise<unknown> {
    this.calls.push([chainId, address.toLowerCase(), options.timeoutMs]);
    const entry = this.table.get(address.toLowerCase());
    if (!entry) throw new ProviderError("protocol", `${address} not stubbed`);
    if (entry.delay_ms) await new Promise((r) => setTimeout(r, entry.delay_ms));
    if (entry.timeout) throw new ProviderTimeout("stub timeout");
    if (entry.error) throw new ProviderError(entry.error, "stub error");
    const a = entry.answer;
    return a && typeof a === "object" && !Array.isArray(a) ? { ...(a as object) } : a;
  }
}
