import { fail, selectInto } from "./common.js";
/** @internal Deterministic inputs are deliberately absent from the public entry point. */
export interface RandomSource {
  bytes(label: string, length: number): Uint8Array;
  multiplier(index: number, maxBE: Uint8Array): Uint8Array;
}
export function lessOrEqualBE(a: Uint8Array, b: Uint8Array): number {
  let borrow = 0;
  for (let i = a.length - 1; i >= 0; i--)
    borrow = ((b[i] - a[i] - borrow) >> 31) & 1;
  return 1 - borrow;
}
export const systemRandom: RandomSource = Object.freeze({
  bytes(_label: string, length: number): Uint8Array {
    const out = new Uint8Array(length);
    if (typeof globalThis.crypto?.getRandomValues !== "function")
      fail("ERR_RANDOM", "secure random source is unavailable");
    try {
      globalThis.crypto.getRandomValues(out);
    } catch {
      out.fill(0);
      fail("ERR_RANDOM", "secure random source failed");
    }
    return out;
  },
  multiplier(_index: number, maxBE: Uint8Array): Uint8Array {
    const draws = systemRandom.bytes("kemeleon_m", 256 * 17),
      out = new Uint8Array(17);
    let found = 0;
    try {
      // Uniform conditional on success, using a fixed batch. Failure < 2^-256.
      for (let i = 0; i < 256; i++) {
        const candidate = draws.subarray(i * 17, (i + 1) * 17);
        candidate[0] &= 31;
        const valid = lessOrEqualBE(candidate, maxBE);
        selectInto(out, candidate, valid & (1 - found));
        found |= valid;
      }
      if (found !== 1) fail("ERR_RANDOM", "exhausted Kemeleon sampling batch");
      return out;
    } finally {
      draws.fill(0);
    }
  },
});
