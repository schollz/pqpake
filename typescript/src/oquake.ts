import {
  concat,
  xor,
  lv,
  label,
  extract,
  expand,
  transcriptHash,
  fail,
  equal,
  selectInto,
} from "./common.js";
import type { Config, Result, Bytes } from "./common.js";
import type { RandomSource } from "./random.js";
import { encodeKemeleon, decodeKemeleon } from "./kemeleon.js";

export interface OquakeState {
  effective: Uint8Array;
  secretKey: Uint8Array;
  pk: Uint8Array;
  message: Uint8Array;
  pub: Uint8Array;
}
export function destroyOquake(s: OquakeState): void {
  s.effective.fill(0);
  s.secretKey.fill(0);
  s.pk.fill(0);
  s.message.fill(0);
  s.pub.fill(0);
}
function effective(
  c: Config,
  p: Uint8Array,
  pub: Uint8Array,
  sec: Uint8Array,
): Uint8Array {
  const prk = extract(p, label(c, "OQUAKE-context"), lv(pub), lv(sec));
  try {
    return expand(prk, label(c, "effective_PRS"), 32);
  } finally {
    prk.fill(0);
  }
}
function pad(
  c: Config,
  eff: Uint8Array,
  rho: Uint8Array,
  input: Uint8Array,
  name: string,
  size: number,
): Uint8Array {
  const prk = extract(eff, label(c, "OQUAKE"), rho, input);
  try {
    return expand(prk, label(c, name), size);
  } finally {
    prk.fill(0);
  }
}
export function oquakeInit(
  c: Config,
  p: Uint8Array,
  pub: Uint8Array,
  sec: Uint8Array,
  random: RandomSource,
): { state: OquakeState; message: Bytes } {
  const eff = effective(c, p, pub, sec);
  let seed: Uint8Array | undefined;
  let secretKey: Uint8Array | undefined,
    raw: Uint8Array | undefined,
    pk: Uint8Array | undefined,
    r: Uint8Array | undefined;
  let succeeded = false;
  try {
    seed = random.bytes("keygen_seed", 64);
    const keys = c.kem.keygen(seed);
    secretKey = keys.secretKey;
    raw = keys.publicKey;
    pk = encodeKemeleon(raw, c.k, random);
    const ut = pk.subarray(0, c.k * 391),
      rho = pk.subarray(c.k * 391);
    r = random.bytes("oquake_r", 64);
    const tPad = pad(c, eff, rho, r, "T_pad", ut.length),
      t = xor(ut, tPad);
    tPad.fill(0);
    const sPad = pad(c, eff, rho, t, "s_pad", 64),
      s = xor(r, sPad);
    sPad.fill(0);
    const message = concat(s, t, rho);
    const state = {
      effective: eff,
      secretKey,
      pk,
      message: message.slice(),
      pub: new Uint8Array(pub),
    };
    succeeded = true;
    return { state, message };
  } finally {
    seed?.fill(0);
    raw?.fill(0);
    r?.fill(0);
    if (!succeeded) {
      eff.fill(0);
      secretKey?.fill(0);
      pk?.fill(0);
    }
  }
}
export function oquakeRespond(
  c: Config,
  p: Uint8Array,
  pub: Uint8Array,
  sec: Uint8Array,
  message: Uint8Array,
  random: RandomSource,
): { message: Bytes; result: Result } {
  if (message.length !== 64 + c.k * 391 + 32)
    fail("ERR_MESSAGE", "invalid OQUAKE initiator message length");
  const s = message.subarray(0, 64),
    t = message.subarray(64, 64 + c.k * 391),
    rho = message.subarray(64 + c.k * 391);
  const eff = effective(c, p, pub, sec);
  let r: Uint8Array | undefined,
    ut: Uint8Array | undefined,
    pk: Uint8Array | undefined,
    raw: Uint8Array | undefined,
    seed: Uint8Array | undefined,
    k: Uint8Array | undefined,
    prk: Uint8Array | undefined;
  try {
    const sPad = pad(c, eff, rho, t, "s_pad", 64);
    r = xor(s, sPad);
    sPad.fill(0);
    const tPad = pad(c, eff, rho, r, "T_pad", t.length);
    ut = xor(t, tPad);
    tPad.fill(0);
    pk = concat(ut, rho);
    raw = decodeKemeleon(pk, c.k);
    seed = random.bytes("encaps_m", 32);
    const encapsulated = c.kem.encapsulate(raw, seed),
      ct = encapsulated.cipherText;
    k = encapsulated.sharedSecret;
    prk = extract(eff, label(c, "OQUAKE"), s, t, rho, pk, ct, k);
    const h = expand(prk, label(c, "confirm"), 32);
    return {
      message: concat(ct, h),
      result: {
        key: expand(prk, label(c, "key"), 32),
        transcriptHash: transcriptHash(c, "OQUAKE", pub, s, t, rho, ct, h),
      },
    };
  } finally {
    for (const b of [eff, r, ut, pk, raw, seed, k, prk]) b?.fill(0);
  }
}
export function oquakeFinish(
  c: Config,
  state: OquakeState,
  message: Uint8Array,
  random: RandomSource,
): Result {
  if (message.length !== c.ctSize + 32)
    fail("ERR_MESSAGE", "invalid OQUAKE responder message length");
  const ct = message.subarray(0, c.ctSize),
    h = message.subarray(c.ctSize);
  const s = state.message.subarray(0, 64),
    t = state.message.subarray(64, 64 + c.k * 391),
    rho = state.message.subarray(64 + c.k * 391);
  const th = transcriptHash(c, "OQUAKE", state.pub, s, t, rho, ct, h);
  // Draw the fallback on both success and failure. A mismatched password or
  // correct-length forged confirmation is not exposed as an exception (§6.3).
  const fallback = random.bytes("random_key", 32);
  let k: Uint8Array | undefined,
    prk: Uint8Array | undefined,
    want: Uint8Array | undefined;
  try {
    try {
      k = c.kem.decapsulate(ct, state.secretKey);
    } catch {
      return { key: new Uint8Array(fallback), transcriptHash: th };
    }
    prk = extract(
      state.effective,
      label(c, "OQUAKE"),
      s,
      t,
      rho,
      state.pk,
      ct,
      k,
    );
    want = expand(prk, label(c, "confirm"), 32);
    const key = expand(prk, label(c, "key"), 32);
    selectInto(key, fallback, Number(!equal(h, want)));
    return { key, transcriptHash: th };
  } finally {
    fallback.fill(0);
    k?.fill(0);
    prk?.fill(0);
    want?.fill(0);
  }
}
