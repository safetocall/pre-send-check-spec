// SPDX-License-Identifier: MIT
/**
 * Addresses a transaction hands a permission to, read from its calldata.
 *
 * Only approval-style calls are decoded; for them the guard also checks the spender, operator or
 * token. Any other calldata is left alone and only `to` is checked. No ABI library: every call
 * below has a fixed layout and the selectors are constants (`cast sig`).
 */

export const ADDRESS_RE = /^0x[0-9a-fA-F]{40}$/;

export const SELECTORS: Record<string, string> = {
  "095ea7b3": "approve", // approve(address,uint256)
  "39509351": "increaseAllowance", // increaseAllowance(address,uint256)
  d505accf: "permit (EIP-2612)", // permit(address,address,uint256,uint256,uint8,bytes32,bytes32)
  "8fcbaf0c": "permit (DAI-style)", // permit(address,address,uint256,uint256,bool,uint8,bytes32,bytes32)
  a22cb465: "setApprovalForAll", // setApprovalForAll(address,bool)
  "87517c45": "Permit2 approve", // approve(address,address,uint160,uint48)
  "2b67b570": "Permit2 permit (single)", // permit(address,((address,uint160,uint48,uint48),address,uint256),bytes)
  "2a2d80d1": "Permit2 permit (batch)", // permit(address,((address,uint160,uint48,uint48)[],address,uint256),bytes)
};

const MAX_BATCH = 64;

export class CalldataError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "CalldataError";
  }
}

export type Role = "to" | "spender" | "operator" | "token";
export type Target = [Role, string];

function word(hex: string, index: number, name: string): string {
  const w = hex.slice(index * 64, index * 64 + 64);
  if (w.length !== 64) throw new CalldataError(`${name} calldata is too short`);
  return w;
}

function wordAt(hex: string, byteOffset: number, name: string): string {
  const w = hex.slice(byteOffset * 2, byteOffset * 2 + 64);
  if (w.length !== 64) throw new CalldataError(`${name} calldata is too short`);
  return w;
}

function address(w: string, name: string): string {
  if (!/^0{24}/.test(w)) throw new CalldataError(`${name} calldata has a malformed address word`);
  return `0x${w.slice(24)}`;
}

function uint(w: string): bigint {
  return BigInt(`0x${w}`);
}

/**
 * `[call name, targets]`; `[null, []]` for empty calldata or a selector that is not an approval
 * call. Throws CalldataError when a known approval selector does not decode.
 */
export function decode(data: string | null | undefined): [string | null, Target[]] {
  if (data === null || data === undefined) return [null, []];
  if (typeof data !== "string" || !/^0x/i.test(data)) throw new CalldataError("data is not a 0x-prefixed hex string");
  const hex = data.slice(2).toLowerCase();
  if (hex.length % 2 !== 0) throw new CalldataError("data has an odd number of hex digits");
  if (!/^[0-9a-f]*$/.test(hex)) throw new CalldataError("data is not hex");
  if (hex.length < 8) return [null, []];
  const selector = hex.slice(0, 8);
  const name = SELECTORS[selector];
  if (!name) return [null, []];
  const body = hex.slice(8);
  const need = (n: number) => {
    if (body.length < n * 64) throw new CalldataError(`${name} calldata is too short (${body.length / 2} bytes after the selector)`);
  };

  switch (selector) {
    case "095ea7b3":
    case "39509351":
      need(2);
      return [name, [["spender", address(word(body, 0, name), name)]]];
    case "d505accf":
      need(7);
      return [name, [["spender", address(word(body, 1, name), name)]]];
    case "8fcbaf0c":
      need(8);
      return [name, [["spender", address(word(body, 1, name), name)]]];
    case "a22cb465":
      need(2);
      return [name, [["operator", address(word(body, 0, name), name)]]];
    case "87517c45":
      need(4);
      return [name, [["token", address(word(body, 0, name), name)], ["spender", address(word(body, 1, name), name)]]];
    case "2b67b570":
      // owner, (token, amount, expiration, nonce), spender, sigDeadline, offset(signature)
      need(8);
      return [name, [["token", address(word(body, 1, name), name)], ["spender", address(word(body, 5, name), name)]]];
    default: {
      // 2a2d80d1: owner, offset(PermitBatch), offset(signature)
      need(3);
      const bytes = body.length / 2;
      const base = uint(word(body, 1, name));
      if (base % 32n !== 0n || base + 96n > BigInt(bytes)) throw new CalldataError(`${name} calldata has a bad PermitBatch offset`);
      const b = Number(base);
      const detailsAt = base + uint(wordAt(body, b, name));
      const spender = address(wordAt(body, b + 32, name), name);
      if (detailsAt % 32n !== 0n || detailsAt + 32n > BigInt(bytes)) throw new CalldataError(`${name} calldata has a bad details offset`);
      const d = Number(detailsAt);
      const count = uint(wordAt(body, d, name));
      if (count === 0n || count > BigInt(MAX_BATCH) || detailsAt + 32n + count * 128n > BigInt(bytes)) {
        throw new CalldataError(`${name} calldata has a bad details length (${count})`);
      }
      const out: Target[] = [];
      for (let i = 0; i < Number(count); i++) out.push(["token", address(wordAt(body, d + 32 + i * 128, name), name)]);
      out.push(["spender", spender]);
      return [name, out];
    }
  }
}
