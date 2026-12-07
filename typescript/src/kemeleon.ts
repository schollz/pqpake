import { fail, assertBytes } from "./common.js";
import type { RandomSource } from "./random.js";
import { lessOrEqualBE } from "./random.js";

// All BigInt calculations in this module concern PUBLIC constants only.
// Encoded secret coefficients and random multipliers use fixed byte arithmetic.
const QN = 3329n ** 256n,
  MAX = (1n << 3128n) - 1n;
function publicLE(n: bigint, length: number): Uint8Array {
  const out = new Uint8Array(length);
  for (let i = 0; i < length; i++) {
    out[i] = Number(n & 255n);
    n >>= 8n;
  }
  return out;
}
const qPowerLE = publicLE(QN, 391);
const quotientLE = publicLE(MAX / QN, 17);
const remainderLE = publicLE(MAX % QN, 391);

/** @internal EncodeEk with t=132, draft §4.2.1. */
export function encodeKemeleon(
  ek: Uint8Array,
  k: 3 | 4,
  random: RandomSource,
): Uint8Array {
  assertBytes(ek);
  if ((k !== 3 && k !== 4) || ek.length !== k * 384 + 32)
    fail("ERR_MESSAGE", "invalid ML-KEM public key length");
  const out = new Uint8Array(k * 391 + 32);
  for (let index = 0; index < k; index++) {
    const coefficients = new Uint16Array(256),
      packed = ek.subarray(index * 384, (index + 1) * 384);
    const acc = new Uint8Array(391),
      maxLE = new Uint8Array(17),
      product = new Uint32Array(408);
    let multiplier: Uint8Array | undefined;
    try {
      for (let i = 0; i < 128; i++) {
        coefficients[i * 2] = packed[i * 3] | ((packed[i * 3 + 1] & 15) << 8);
        coefficients[i * 2 + 1] =
          (packed[i * 3 + 1] >>> 4) | (packed[i * 3 + 2] << 4);
      }
      for (let i = 255; i >= 0; i--) {
        let carry = coefficients[i];
        for (let j = 0; j < 391; j++) {
          const v = acc[j] * 3329 + carry;
          acc[j] = v & 255;
          carry = v >>> 8;
        }
      }
      // floor((MAX-acc)/q^256) is the public quotient or one less.
      let borrow = 0;
      for (let j = 0; j < 391; j++)
        borrow = ((remainderLE[j] - acc[j] - borrow) >> 31) & 1;
      for (let j = 0; j < 17; j++) {
        const v = quotientLE[j] - borrow;
        maxLE[j] = v & 255;
        borrow = (v >> 31) & 1;
      }
      const maxBE = maxLE.slice().reverse();
      multiplier = random.multiplier(index, maxBE);
      assertBytes(multiplier, "Kemeleon randomness");
      if (multiplier.length !== 17 || !lessOrEqualBE(multiplier, maxBE))
        fail("ERR_RANDOM", "invalid Kemeleon randomness");
      for (let i = 0; i < 391; i++) {
        product[i] += acc[i];
        for (let j = 0; j < 17; j++)
          product[i + j] += qPowerLE[i] * multiplier[16 - j];
      }
      for (let i = 0; i < 407; i++) {
        product[i + 1] += product[i] >>> 8;
        product[i] &= 255;
      }
      for (let i = 0; i < 391; i++) out[index * 391 + i] = product[i];
    } finally {
      coefficients.fill(0);
      acc.fill(0);
      maxLE.fill(0);
      product.fill(0);
      multiplier?.fill(0);
    }
  }
  out.set(ek.subarray(k * 384), k * 391);
  return out;
}
/** @internal Every byte string of the specified length decodes to a valid key. */
export function decodeKemeleon(upk: Uint8Array, k: 3 | 4): Uint8Array {
  assertBytes(upk);
  if ((k !== 3 && k !== 4) || upk.length !== k * 391 + 32)
    fail("ERR_MESSAGE", "invalid uniform public key length");
  const out = new Uint8Array(k * 384 + 32);
  for (let index = 0; index < k; index++) {
    const r = new Uint8Array(upk.subarray(index * 391, (index + 1) * 391)),
      a = new Uint16Array(256);
    try {
      for (let i = 0; i < 256; i++) {
        let rem = 0;
        for (let j = 390; j >= 0; j--) {
          const v = rem * 256 + r[j];
          r[j] = Math.floor(v / 3329);
          rem = v % 3329;
        }
        a[i] = rem;
      }
      for (let i = 0; i < 128; i++) {
        const v = a[2 * i],
          w = a[2 * i + 1],
          offset = index * 384 + i * 3;
        out[offset] = v & 255;
        out[offset + 1] = (v >>> 8) | ((w & 15) << 4);
        out[offset + 2] = w >>> 4;
      }
    } finally {
      r.fill(0);
      a.fill(0);
    }
  }
  out.set(upk.subarray(k * 391), k * 384);
  return out;
}
