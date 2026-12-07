import { x25519 } from "@noble/curves/ed25519.js";
import { p384, p384_hasher } from "@noble/curves/nist.js";
import { mod, pow } from "@noble/curves/abstract/modular.js";
import {
  bytesToNumberBE,
  bytesToNumberLE,
  numberToBytesLE,
} from "@noble/curves/utils.js";
import { sha384, sha512 } from "@noble/hashes/sha2.js";
import { concat, utf8, fail, transcriptHash } from "./common.js";
import type { Config } from "./common.js";
import type { RandomSource } from "./random.js";

export function leb(bytes: Uint8Array): Uint8Array {
  let n = bytes.length;
  const out: number[] = [];
  do {
    out.push((n % 128) | (n >= 128 ? 128 : 0));
    n = Math.floor(n / 128);
  } while (n);
  return concat(Uint8Array.from(out), bytes);
}
export const lvcat = (...fields: Uint8Array[]): Uint8Array =>
  concat(...fields.map(leb));
export const dsi = (c: Config): Uint8Array =>
  utf8(c.pointSize === 32 ? "CPace255" : "CPaceP384_XMD:SHA-384_SSWU_NU_");
export function generatorString(
  c: Config,
  p: Uint8Array,
  pub: Uint8Array,
  sec: Uint8Array,
): Uint8Array {
  const id = dsi(c),
    pad = Math.max(0, 128 - 1 - leb(p).length - leb(id).length);
  return lvcat(id, p, new Uint8Array(pad), sec, pub);
}
const P25519 = (1n << 255n) - 19n,
  A = 486662n;
const P384_ORDER =
  0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973n;
export function generator(
  c: Config,
  p: Uint8Array,
  pub: Uint8Array,
  sec: Uint8Array,
): Uint8Array {
  const str = generatorString(c, p, pub, sec);
  try {
    if (c.pointSize === 97)
      return p384_hasher
        .encodeToCurve(str, { DST: concat(dsi(c), utf8("_DST")) })
        .toBytes(false);
    const digest = sha512(str);
    try {
      digest[31] &= 127;
      const u = bytesToNumberLE(digest.subarray(0, 32));
      // Elligator 2 (CPace §8.2). Exponents are public and fixed. JS BigInt
      // arithmetic, like the Noble curve backend, is NOT guaranteed constant time.
      const v = mod(
        -A * pow(mod(1n + 2n * u * u, P25519), P25519 - 2n, P25519),
        P25519,
      );
      const gx = mod(v * v * v + A * v * v + v, P25519);
      const epsilon = pow(gx, (P25519 - 1n) / 2n, P25519);
      return numberToBytesLE(
        mod(epsilon * v - (1n - epsilon) * A * ((P25519 + 1n) / 2n), P25519),
        32,
      );
    } finally {
      digest.fill(0);
    }
  } finally {
    str.fill(0);
  }
}
export function multiply(
  c: Config,
  scalar: Uint8Array,
  point: Uint8Array,
  shared: boolean,
): Uint8Array {
  try {
    if (c.pointSize === 32) return x25519.getSharedSecret(scalar, point);
    if (point.length !== 97 || point[0] !== 4)
      fail("ERR_POINT", "invalid CPace point");
    const n = bytesToNumberBE(scalar);
    if (scalar.length !== 48 || n === 0n || n >= P384_ORDER)
      fail("ERR_POINT", "invalid CPace scalar");
    const result = p384.Point.fromBytes(point).multiply(n).toBytes(false);
    return shared ? result.slice(1, 49) : result;
  } catch {
    return fail("ERR_POINT", "invalid CPace point or scalar");
  }
}
export function cpaceInit(
  c: Config,
  p: Uint8Array,
  pub: Uint8Array,
  sec: Uint8Array,
  random: RandomSource,
  label: string,
): { scalar: Uint8Array; point: Uint8Array } {
  const g = generator(c, p, pub, sec);
  try {
    for (;;) {
      const scalar = random.bytes(label, c.pointSize === 32 ? 32 : 48);
      if (c.pointSize === 97) {
        const n = bytesToNumberBE(scalar);
        if (n === 0n || n >= P384_ORDER) {
          scalar.fill(0);
          continue;
        }
      }
      try {
        return { scalar, point: multiply(c, scalar, g, false) };
      } catch (error) {
        scalar.fill(0);
        throw error;
      }
    }
  } finally {
    g.fill(0);
  }
}
export function cpaceFinish(
  c: Config,
  scalar: Uint8Array,
  peer: Uint8Array,
  ya: Uint8Array,
  yb: Uint8Array,
  pub: Uint8Array,
): { key: Uint8Array; th: Uint8Array } {
  const k = multiply(c, scalar, peer, true);
  const input = concat(
    lvcat(concat(dsi(c), utf8("_ISK")), pub, k),
    lvcat(ya, new Uint8Array()),
    lvcat(yb, new Uint8Array()),
  );
  try {
    return {
      key: (c.pointSize === 32 ? sha512 : sha384)(input),
      th: transcriptHash(c, "CPace", pub, ya, yb),
    };
  } finally {
    k.fill(0);
    input.fill(0);
  }
}
