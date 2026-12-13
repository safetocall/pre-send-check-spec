// SPDX-License-Identifier: MIT
/**
 * pre-send-guard: an open pre-send check hook for agent wallets (spec psch/0.1).
 * Not an audit. A contract check does not cover plain transfers, stolen keys or phishing sites.
 */
export { ADDRESS_RE, CalldataError, decode, SELECTORS, type Role, type Target } from "./calldata.ts";
export {
  audit, classify, DECISIONS, DEFAULT_POLICY, Guard, makePolicy, normalizeRequest, SPEC_VERSION, targetsOf, toResponse,
  type Check, type Decision, type Outcome, type Policy,
} from "./core.ts";
export {
  AllowlistProvider, MCP_TOOL, parseMcpBody, ProviderError, ProviderTimeout, SAFETOCALL_MCP, SafeToCallProvider,
  type CheckOptions, type Provider,
} from "./providers.ts";
export { run as runPreflight, toCommandAnswer } from "./cli.ts";
