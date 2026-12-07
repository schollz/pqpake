import {
  config,
  fail,
  assertBytes,
  empty,
  validateInputs,
  lv,
  concat,
  label,
  extract,
  expand,
} from "./common.js";
import type { Config, Result, Suite, Bytes } from "./common.js";
import { systemRandom } from "./random.js";
import type { RandomSource } from "./random.js";
import { cpaceInit, cpaceFinish } from "./cpace.js";
import {
  oquakeInit,
  oquakeRespond,
  oquakeFinish,
  destroyOquake,
} from "./oquake.js";
import type { OquakeState } from "./oquake.js";

interface InitiatorData {
  c: Config;
  password: Uint8Array;
  pub: Uint8Array;
  random: RandomSource;
  scalar?: Uint8Array;
  point?: Uint8Array;
  oq?: OquakeState;
}
interface ResponderData {
  c: Config;
  random: RandomSource;
  oq?: OquakeState;
  key1?: Uint8Array;
  standalone?: Result;
}
function clearInitiator(d: InitiatorData): void {
  d.password.fill(0);
  d.pub.fill(0);
  d.scalar?.fill(0);
  d.point?.fill(0);
  if (d.oq) destroyOquake(d.oq);
}
function clearResponder(d: ResponderData): void {
  d.key1?.fill(0);
  d.standalone?.key.fill(0);
  if (d.oq) destroyOquake(d.oq);
}
function combine(c: Config, key1: Uint8Array, result: Result): Result {
  const prk = extract(
    result.key,
    label(c, "CPaceOQUAKE"),
    result.transcriptHash,
    key1,
  );
  try {
    return {
      key: expand(prk, label(c, "key"), 32),
      transcriptHash: result.transcriptHash,
    };
  } finally {
    prk.fill(0);
    result.key.fill(0);
  }
}
function pointLength(message: Uint8Array): number {
  return message.length < 2 ? -1 : (message[0] << 8) | message[1];
}

/** Single-use state. Finish consumes it even on malformed input; destroy cancels it. */
export class Initiator {
  #data: InitiatorData | undefined;
  /** @internal Obtain states through start(), not this constructor. */
  constructor(data: InitiatorData) {
    this.#data = data;
  }
  /** A successful return is provisional; confirm the FINAL key before releasing data. */
  finish(message2: Uint8Array): { result: Result; message: Bytes } {
    const d = this.#data;
    if (!d) fail("ERR_STATE", "state already consumed or destroyed");
    this.#data = undefined;
    try {
      assertBytes(message2, "message 2");
      const c = d.c;
      const expected = c.pointSize
        ? c.pointSize + 2 + 64 + c.k * 391 + 32
        : c.ctSize + 32;
      if (message2.length !== expected)
        fail("ERR_MESSAGE", "invalid responder message length");
      const msg = new Uint8Array(message2);
      if (!c.pointSize)
        return {
          result: oquakeFinish(c, d.oq!, msg, d.random),
          message: empty(),
        };
      const n = c.pointSize + 2;
      if (
        msg.length !== n + 64 + c.k * 391 + 32 ||
        pointLength(msg) !== c.pointSize
      )
        fail("ERR_MESSAGE", "invalid hybrid responder message");
      const { key: key1, th: th1 } = cpaceFinish(
        c,
        d.scalar!,
        msg.subarray(2, n),
        d.point!,
        msg.subarray(2, n),
        d.pub,
      );
      try {
        const response = oquakeRespond(
          c,
          d.password,
          th1,
          key1,
          msg.subarray(n),
          d.random,
        );
        return {
          result: combine(c, key1, response.result),
          message: response.message,
        };
      } finally {
        key1.fill(0);
      }
    } finally {
      clearInitiator(d);
    }
  }
  /** Idempotent, best-effort erasure. JS engines can retain inaccessible copies. */
  destroy(): void {
    const d = this.#data;
    this.#data = undefined;
    if (d) clearInitiator(d);
  }
}
/** Single-use responder. Call finish(empty) for standalone OQUAKE. */
export class Responder {
  #data: ResponderData | undefined;
  /** @internal Obtain states through respond(), not this constructor. */
  constructor(data: ResponderData) {
    this.#data = data;
  }
  /** Wrong passwords yield unrelated keys, not an authentication exception. */
  finish(message3: Uint8Array = empty()): Result {
    const d = this.#data;
    if (!d) fail("ERR_STATE", "state already consumed or destroyed");
    this.#data = undefined;
    try {
      assertBytes(message3, "message 3");
      if (message3.length !== (d.standalone ? 0 : d.c.ctSize + 32))
        fail("ERR_MESSAGE", "invalid final message length");
      if (d.standalone) {
        if (message3.length !== 0)
          fail("ERR_MESSAGE", "standalone OQUAKE has no third message");
        return {
          key: new Uint8Array(d.standalone.key),
          transcriptHash: new Uint8Array(d.standalone.transcriptHash),
        };
      }
      return combine(
        d.c,
        d.key1!,
        oquakeFinish(d.c, d.oq!, new Uint8Array(message3), d.random),
      );
    } finally {
      clearResponder(d);
    }
  }
  /** Idempotent, best-effort erasure. */
  destroy(): void {
    const d = this.#data;
    this.#data = undefined;
    if (d) clearResponder(d);
  }
}
/** Initiate a fresh exchange. Empty contexts and passwords are protocol-valid; apply application policy separately. */
export function start(
  suite: Suite,
  password: Uint8Array,
  publicContext: Uint8Array = empty(),
  secretContext: Uint8Array = empty(),
): { state: Initiator; message: Bytes } {
  return startWithRandom(
    suite,
    password,
    publicContext,
    secretContext,
    systemRandom,
  );
}
/** Process message 1. Suite selection must already be authenticated or fixed out of band. */
export function respond(
  suite: Suite,
  password: Uint8Array,
  publicContext: Uint8Array,
  secretContext: Uint8Array,
  message1: Uint8Array,
): { state: Responder; message: Bytes } {
  return respondWithRandom(
    suite,
    password,
    publicContext,
    secretContext,
    message1,
    systemRandom,
  );
}
/** @internal Test-only deterministic randomness, excluded from public exports. */
export function startWithRandom(
  suite: Suite,
  password: Uint8Array,
  pub: Uint8Array,
  sec: Uint8Array,
  random: RandomSource,
): { state: Initiator; message: Bytes } {
  const c = config(suite);
  validateInputs(password, pub, sec);
  const d: InitiatorData = {
      c,
      random,
      password: new Uint8Array(password),
      pub: new Uint8Array(pub),
    },
    secret = new Uint8Array(sec);
  let success = false;
  try {
    if (!c.pointSize) {
      const init = oquakeInit(c, d.password, d.pub, secret, random);
      d.oq = init.state;
      success = true;
      return { state: new Initiator(d), message: init.message };
    }
    const first = cpaceInit(c, d.password, d.pub, secret, random, "cpace_ya");
    d.scalar = first.scalar;
    d.point = first.point;
    success = true;
    return { state: new Initiator(d), message: lv(d.point) };
  } finally {
    secret.fill(0);
    if (!success) clearInitiator(d);
  }
}
/** @internal Test-only deterministic randomness, excluded from public exports. */
export function respondWithRandom(
  suite: Suite,
  password: Uint8Array,
  pub: Uint8Array,
  sec: Uint8Array,
  message1: Uint8Array,
  random: RandomSource,
): { state: Responder; message: Bytes } {
  const c = config(suite);
  validateInputs(password, pub, sec);
  assertBytes(message1, "message 1");
  const expected = c.pointSize ? c.pointSize + 2 : 64 + c.k * 391 + 32;
  if (message1.length !== expected)
    fail("ERR_MESSAGE", "invalid initiator message length");
  const p = new Uint8Array(password),
    context = new Uint8Array(pub),
    secret = new Uint8Array(sec),
    msg = new Uint8Array(message1);
  const d: ResponderData = { c, random };
  let success = false;
  try {
    if (!c.pointSize) {
      const response = oquakeRespond(c, p, context, secret, msg, random);
      d.standalone = response.result;
      success = true;
      return { state: new Responder(d), message: response.message };
    }
    if (msg.length !== c.pointSize + 2 || pointLength(msg) !== c.pointSize)
      fail("ERR_MESSAGE", "invalid hybrid initiator message");
    const first = cpaceInit(c, p, context, secret, random, "cpace_yb");
    try {
      const { key: key1, th } = cpaceFinish(
        c,
        first.scalar,
        msg.subarray(2),
        msg.subarray(2),
        first.point,
        context,
      );
      d.key1 = key1;
      const oq = oquakeInit(c, p, th, key1, random);
      d.oq = oq.state;
      success = true;
      return {
        state: new Responder(d),
        message: concat(lv(first.point), oq.message),
      };
    } finally {
      first.scalar.fill(0);
      first.point.fill(0);
    }
  } finally {
    p.fill(0);
    context.fill(0);
    secret.fill(0);
    if (!success) clearResponder(d);
  }
}
