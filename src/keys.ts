import { HexPackError } from "./errors.js";
import type { KeyInput } from "./types.js";

export const MAX_UINT64 = 0xffff_ffff_ffff_ffffn;

const HEX_KEY_RE = /^(?:0x)?([0-9a-f]{1,16})$/i;

/**
 * Normalize a `bigint`, safe non-negative `number`, or 1-16 character hex string
 * (including canonical 15-character H3 indexes) into a canonical `uint64` `bigint`.
 */
export function parseKey(input: KeyInput): bigint {
  if (typeof input === "bigint") {
    if (input < 0n || input > MAX_UINT64) {
      throw new HexPackError("INVALID_ARGUMENT", `Key out of uint64 range: ${input}`);
    }
    return input;
  }
  if (typeof input === "number") {
    if (!Number.isSafeInteger(input) || input < 0) {
      throw new HexPackError(
        "INVALID_ARGUMENT",
        `Numeric key must be a non-negative safe integer, got ${input}`,
      );
    }
    return BigInt(input);
  }
  if (typeof input === "string") {
    const trimmed = input.trim();
    const match = HEX_KEY_RE.exec(trimmed);
    if (!match || !match[1]) {
      throw new HexPackError("INVALID_ARGUMENT", `Invalid hex key string: "${input}"`);
    }
    const parsed = BigInt(`0x${match[1]}`);
    if (parsed > MAX_UINT64) {
      throw new HexPackError("INVALID_ARGUMENT", `Key out of uint64 range: "${input}"`);
    }
    return parsed;
  }
  throw new HexPackError("INVALID_ARGUMENT", `Unsupported key type: ${typeof input}`);
}

/**
 * Format a `uint64` key as a lowercase hexadecimal string (defaults to canonical 15-char H3 width).
 */
export function formatKeyHex(key: bigint, minWidth = 15): string {
  if (key < 0n || key > MAX_UINT64) {
    throw new HexPackError("INVALID_ARGUMENT", `Key out of uint64 range: ${key}`);
  }
  const hex = key.toString(16);
  return minWidth > 0 ? hex.padStart(minWidth, "0") : hex;
}
