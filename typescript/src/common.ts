import { hmac } from "@noble/hashes/hmac.js";
import { expand as hkdf_expand } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { ml_kem768, ml_kem1024 } from "@noble/post-quantum/ml-kem.js";

export type Bytes = Uint8Array<ArrayBuffer>;

export const REVISION = "draft-vos-cfrg-pqpake-04" as const;
export enum Suite {
  OQUAKE1024 = 1,
  OQUAKE768,
  CPaceOQUAKEX25519MLKEM1024,
  CPaceOQUAKEX25519MLKEM768,
  CPaceOQUAKEP384MLKEM1024,
}
export type ErrorCode =
  | "ERR_SUITE"
  | "ERR_MESSAGE"
  | "ERR_CONTEXT"
  | "ERR_POINT"
  | "ERR_STATE"
  | "ERR_RANDOM"
  | "ERR_INPUT";
export class PakeError extends Error {
  readonly code: ErrorCode;
  constructor(code: ErrorCode, message: string) {
    super(`pqpake: ${message}`);
    this.name = "PakeError";
    this.code = code;
  }
}
export function fail(code: ErrorCode, message: string): never {
  throw new PakeError(code, message);
}
export function assertBytes(value: Uint8Array, label = "input"): void {
  if (!(value instanceof Uint8Array))
    fail("ERR_INPUT", `${label} must be a Uint8Array`);
  if (
    typeof SharedArrayBuffer !== "undefined" &&
    value.buffer instanceof SharedArrayBuffer
  )
    fail("ERR_INPUT", `${label} must not use shared memory`);
}
export const empty = (): Bytes => new Uint8Array();
export const utf8 = (s: string): Bytes => new TextEncoder().encode(s);
export function concat(...fields: readonly Uint8Array[]): Bytes {
  const out = new Uint8Array(fields.reduce((n, field) => n + field.length, 0));
  let offset = 0;
  for (const field of fields) {
    out.set(field, offset);
    offset += field.length;
  }
  return out;
}
export function hex(s: string): Bytes {
  if (s.length % 2 || !/^[a-fA-F0-9]*$/.test(s))
    throw new Error("Invalid hex constant");
  return Uint8Array.from(s.match(/../g) ?? [], (part) =>
    Number.parseInt(part, 16),
  );
}
export function xor(a: Uint8Array, b: Uint8Array): Bytes {
  if (a.length !== b.length) throw new Error("Internal XOR length mismatch");
  const out = new Uint8Array(a.length);
  for (let i = 0; i < a.length; i++) out[i] = a[i] ^ b[i];
  return out;
}
/** Fixed-length comparison; this is not a JavaScript/JIT constant-time guarantee. */
export function equal(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let different = 0;
  for (let i = 0; i < a.length; i++) different |= a[i] ^ b[i];
  return different === 0;
}
export function selectInto(
  out: Uint8Array,
  a: Uint8Array,
  choice: number,
): void {
  const mask = -choice;
  for (let i = 0; i < out.length; i++) out[i] ^= (out[i] ^ a[i]) & mask;
}
export function lv(bytes: Uint8Array): Bytes {
  if (bytes.length > 65535) fail("ERR_CONTEXT", "field exceeds 65535 bytes");
  return concat(Uint8Array.of(bytes.length >>> 8, bytes.length & 255), bytes);
}
export function extract(salt: Uint8Array, ...fields: Uint8Array[]): Bytes {
  const h = hmac.create(sha256, salt);
  for (const field of fields) h.update(field);
  return h.digest();
}
export const expand = (
  prk: Uint8Array,
  info: Uint8Array,
  length: number,
): Bytes => hkdf_expand(sha256, prk, info, length);
export type Config = Readonly<{
  suite: Suite;
  name: string;
  dst: Uint8Array;
  k: 3 | 4;
  pointSize: 0 | 32 | 97;
  kem: typeof ml_kem768;
  ctSize: number;
}>;
export function config(suite: Suite): Config {
  let name: string, dst: string;
  let k: 3 | 4 = 4,
    pointSize: 0 | 32 | 97 = 0;
  switch (suite) {
    case Suite.OQUAKE1024:
      name = "oquake-mlbuaskem1024";
      dst = "601ed384c5775ddd3021f51a4660fff24bf4eaa7845a958b2cade75289d184cd";
      break;
    case Suite.OQUAKE768:
      name = "oquake-mlbuaskem768";
      k = 3;
      dst = "ca45261d9fe329b856389ebbf7f37ffa76c0034d8fc356454e1291d7d23e2045";
      break;
    case Suite.CPaceOQUAKEX25519MLKEM1024:
      name = "cpaceoquake-x25519-mlbuaskem1024";
      pointSize = 32;
      dst = "443e3089985f0f8dddfb20cc5e8618f447bdcfe6dd39abb23911cd784c075120";
      break;
    case Suite.CPaceOQUAKEX25519MLKEM768:
      name = "cpaceoquake-x25519-mlbuaskem768";
      pointSize = 32;
      k = 3;
      dst = "c2ef9d7f73324735ec5614f331fa49c86c05be3430996c46816fca59d778380b";
      break;
    case Suite.CPaceOQUAKEP384MLKEM1024:
      name = "cpaceoquake-p384-mlbuaskem1024";
      pointSize = 97;
      dst = "1c8604e01071bc2bee8e4132399ded88a9f83c23ed8ab7130d2d2e0b597c0fb5";
      break;
    default:
      return fail("ERR_SUITE", "unsupported suite");
  }
  return Object.freeze({
    suite,
    name,
    dst: hex(dst),
    k,
    pointSize,
    kem: k === 3 ? ml_kem768 : ml_kem1024,
    ctSize: k === 3 ? 1088 : 1568,
  });
}
export const label = (c: Config, text: string): Bytes =>
  concat(c.dst, utf8(text));
export const transcriptHash = (
  c: Config,
  text: string,
  ...fields: Uint8Array[]
): Bytes => extract(label(c, "TH-" + text), ...fields.map(lv));
export interface Result {
  /** Provisional final session key. Mutual confirmation is required before use. */
  key: Bytes;
  /** Public transcript binding, not a proof of authentication. */
  transcriptHash: Bytes;
}
export function validateInputs(
  password: Uint8Array,
  pub: Uint8Array,
  sec: Uint8Array,
): void {
  assertBytes(password, "password");
  assertBytes(pub, "public context");
  assertBytes(sec, "secret context");
  if (pub.length > 65535 || sec.length > 65535)
    fail("ERR_CONTEXT", "context exceeds 65535 bytes");
}
/** Appendix C.1: four-byte big-endian lengths, consistent initiator/responder order. */
export function encodePublicContext(
  sessionID: Uint8Array = empty(),
  initiatorID: Uint8Array = empty(),
  responderID: Uint8Array = empty(),
): Bytes {
  const fields = [sessionID, initiatorID, responderID];
  for (const f of fields) assertBytes(f, "context field");
  if (fields.reduce((n, f) => n + f.length, 12) > 65535)
    fail("ERR_CONTEXT", "encoded context exceeds 65535 bytes");
  return concat(
    ...fields.flatMap((f) => [
      Uint8Array.of(
        f.length >>> 24,
        f.length >>> 16,
        f.length >>> 8,
        f.length & 255,
      ),
      f,
    ]),
  );
}
export function suiteName(suite: Suite): string {
  return config(suite).name;
}
export function messageSizes(suite: Suite): readonly [number, number, number] {
  const c = config(suite),
    init = 64 + c.k * 391 + 32,
    response = c.ctSize + 32;
  return c.pointSize === 0
    ? [init, response, 0]
    : [c.pointSize + 2, c.pointSize + 2 + init, response];
}
