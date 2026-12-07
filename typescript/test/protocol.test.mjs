import { test } from "node:test";
import assert from "node:assert/strict";
import {
  Suite,
  start,
  respond,
  messageSizes,
  encodePublicContext,
  PakeError,
  REVISION,
} from "../dist/index.js";
import { config, equal } from "../dist/common.js";
import { decodeKemeleon, encodeKemeleon } from "../dist/kemeleon.js";
import { multiply } from "../dist/cpace.js";
import { startWithRandom, respondWithRandom } from "../dist/protocol.js";
import { systemRandom } from "../dist/random.js";
import { fixture, text, suites, fromHex } from "./helpers.mjs";

const empty = () => new Uint8Array();
const hasCode = (code) => (error) =>
  error instanceof PakeError && error.code === code;
function exchange(
  suite,
  pa = text("shared code"),
  pb = pa,
  pubA = text("session"),
  pubB = pubA,
  secA = text("secret"),
  secB = secA,
) {
  const a = start(suite, pa, pubA, secA),
    b = respond(suite, pb, pubB, secB, a.message);
  const finalA = a.state.finish(b.message),
    finalB = b.state.finish(finalA.message);
  assert.deepEqual(
    [a.message.length, b.message.length, finalA.message.length],
    messageSizes(suite),
  );
  return [finalA.result, finalB];
}
for (const suite of suites) {
  test(`suite ${suite}: agreement, context/password binding, empty inputs`, () => {
    assert.deepEqual(...exchange(suite));
    assert.deepEqual(
      ...exchange(suite, empty(), empty(), empty(), empty(), empty(), empty()),
    );
    const cases = [
      [text("password"), text("different password")],
      [
        text("password"),
        text("password"),
        text("session A"),
        text("session B"),
      ],
      [
        text("password"),
        text("password"),
        text("session"),
        text("session"),
        text("secret A"),
        text("secret B"),
      ],
    ];
    for (const params of cases) {
      const [a, b] = exchange(suite, ...params);
      assert.ok(!equal(a.key, b.key));
    }
  });
  test(`suite ${suite}: malformed messages consume state`, () => {
    const a = start(suite, text("password")),
      msg1 = a.message;
    a.state.destroy();
    for (const bad of [
      empty(),
      msg1.subarray(0, msg1.length - 1),
      new Uint8Array([...msg1, 0]),
    ])
      assert.throws(
        () => respond(suite, text("password"), empty(), empty(), bad),
        hasCode("ERR_MESSAGE"),
      );
    for (const delta of [-1, 1]) {
      const a = start(suite, text("password")),
        b = respond(suite, text("password"), empty(), empty(), a.message);
      const bad =
        delta < 0
          ? b.message.subarray(0, b.message.length - 1)
          : new Uint8Array([...b.message, 0]);
      assert.throws(() => a.state.finish(bad), hasCode("ERR_MESSAGE"));
      assert.throws(() => a.state.finish(b.message), hasCode("ERR_STATE"));
      b.state.destroy();
    }
    const i = start(suite, text("password")),
      r = respond(suite, text("password"), empty(), empty(), i.message),
      last = i.state.finish(r.message);
    assert.throws(
      () => r.state.finish(new Uint8Array([...last.message, 0])),
      hasCode("ERR_MESSAGE"),
    );
    assert.throws(() => r.state.finish(last.message), hasCode("ERR_STATE"));
  });
  test(`suite ${suite}: forged OQUAKE confirmation gives unrelated key without an oracle`, () => {
    const a = start(suite, text("password")),
      b = respond(suite, text("password"), empty(), empty(), a.message);
    if (suite <= 2) b.message[b.message.length - 1] ^= 1;
    const last = a.state.finish(b.message);
    if (suite > 2) last.message[last.message.length - 1] ^= 1;
    const result = b.state.finish(last.message);
    assert.ok(!equal(last.result.key, result.key));
  });
  test(`suite ${suite}: input ownership, cancellation and state reuse`, () => {
    const password = text("password"),
      pub = text("public context"),
      sec = text("secret context");
    const a = start(suite, password, pub, sec);
    password.fill(0);
    pub.fill(0);
    sec.fill(0);
    const b = respond(
      suite,
      text("password"),
      text("public context"),
      text("secret context"),
      a.message,
    );
    const last = a.state.finish(b.message),
      result = b.state.finish(last.message);
    assert.deepEqual(last.result, result);
    assert.throws(() => a.state.finish(b.message), hasCode("ERR_STATE"));
    assert.throws(() => b.state.finish(last.message), hasCode("ERR_STATE"));
    a.state.destroy();
    a.state.destroy();
    b.state.destroy();
    b.state.destroy();
    assert.ok(
      last.result.key.some((byte) => byte !== 0),
      "destroy must not wipe returned results",
    );
    const cancelled = start(suite, text("password"));
    cancelled.state.destroy();
    assert.throws(() => cancelled.state.finish(empty()), hasCode("ERR_STATE"));
  });
}
test("revision, suite/type validation and context boundaries", () => {
  assert.equal(REVISION, "draft-vos-cfrg-pqpake-04");
  for (const suite of [0, 6, undefined, "1"])
    assert.throws(() => start(suite, empty()), hasCode("ERR_SUITE"));
  assert.throws(() => start(1, "password"), hasCode("ERR_INPUT"));
  for (const suite of suites) {
    assert.throws(
      () => start(suite, empty(), new Uint8Array(65536)),
      hasCode("ERR_CONTEXT"),
    );
    assert.throws(
      () => respond(suite, empty(), empty(), new Uint8Array(65536), empty()),
      hasCode("ERR_CONTEXT"),
    );
    const i = start(suite, empty());
    assert.throws(() => i.state.finish("bad input"), hasCode("ERR_INPUT"));
    assert.throws(() => i.state.finish(empty()), hasCode("ERR_STATE"));
  }
  assert.equal(encodePublicContext(new Uint8Array(65523)).length, 65535);
  assert.throws(
    () => encodePublicContext(new Uint8Array(65524)),
    hasCode("ERR_CONTEXT"),
  );
  if (typeof SharedArrayBuffer !== "undefined")
    assert.throws(
      () => start(1, new Uint8Array(new SharedArrayBuffer(8))),
      hasCode("ERR_INPUT"),
    );
});
test("secure randomness unavailable or failing is fatal; no insecure fallback", () => {
  const descriptor = Object.getOwnPropertyDescriptor(globalThis, "crypto");
  try {
    for (const value of [
      undefined,
      {
        getRandomValues() {
          throw new Error("entropy failed");
        },
      },
    ]) {
      Object.defineProperty(globalThis, "crypto", {
        configurable: true,
        value,
      });
      assert.throws(() => start(1, text("password")), hasCode("ERR_RANDOM"));
    }
  } finally {
    Object.defineProperty(globalThis, "crypto", descriptor);
  }
});
test("entropy failures at every labeled draw consume state and do not return a key", () => {
  for (const suite of suites) {
    const c = config(suite);
    const failing = (label) => ({
      bytes(name, length) {
        if (name === label)
          throw new PakeError("ERR_RANDOM", "injected failure");
        return systemRandom.bytes(name, length);
      },
      multiplier(index, max) {
        if (label === "kemeleon_m")
          throw new PakeError("ERR_RANDOM", "injected failure");
        return systemRandom.multiplier(index, max);
      },
    });
    for (const label of c.pointSize
      ? ["cpace_ya"]
      : ["keygen_seed", "kemeleon_m", "oquake_r"])
      assert.throws(
        () => startWithRandom(suite, empty(), empty(), empty(), failing(label)),
        hasCode("ERR_RANDOM"),
      );
    const initial = start(suite, empty());
    for (const label of c.pointSize
      ? ["cpace_yb", "keygen_seed", "kemeleon_m", "oquake_r"]
      : ["encaps_m"])
      assert.throws(
        () =>
          respondWithRandom(
            suite,
            empty(),
            empty(),
            empty(),
            initial.message,
            failing(label),
          ),
        hasCode("ERR_RANDOM"),
      );
    initial.state.destroy();
    const i = startWithRandom(
      suite,
      empty(),
      empty(),
      empty(),
      failing(c.pointSize ? "encaps_m" : "random_key"),
    );
    const r = respond(suite, empty(), empty(), empty(), i.message);
    assert.throws(() => i.state.finish(r.message), hasCode("ERR_RANDOM"));
    assert.throws(() => i.state.finish(r.message), hasCode("ERR_STATE"));
    r.state.destroy();
  }
});
test("independent published low-order X25519 and invalid P-384 points", async () => {
  const data = await fixture("cpace.json");
  for (const suite of [3, 5]) {
    const c = config(suite),
      points = data[suite === 3 ? "X25519_points" : "G_NistP384_points"];
    const scalar = fromHex(
      suite === 3
        ? "af46e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449aff"
        : data.G_NistP384.ya,
    );
    for (const [name, point] of Object.entries(points)) {
      if (name === "Valid") {
        assert.equal(
          Buffer.from(
            multiply(c, fromHex(point.s), fromHex(point.X), true),
          ).toString("hex"),
          point["G.scalar_mult_vfy(s,X) (only X-coordinate)"].toLowerCase(),
        );
        continue;
      }
      const accepted =
        suite === 3 &&
        [
          "Invalid Y6",
          "Invalid Y8",
          "Invalid Y9",
          "Invalid Y10",
          "Invalid Y11",
        ].includes(name);
      if (accepted)
        assert.equal(multiply(c, scalar, fromHex(point), true).length, 32);
      else
        assert.throws(
          () => multiply(c, scalar, fromHex(point), true),
          hasCode("ERR_POINT"),
        );
    }
  }
});
test("Kemeleon zero/max multipliers round-trip; arbitrary encodings decode canonically", () => {
  for (const suite of [1, 2]) {
    const c = config(suite);
    for (let n = 0; n < 8; n++) {
      const keys = c.kem.keygen(systemRandom.bytes("seed", 64));
      for (const max of [false, true]) {
        const encoded = encodeKemeleon(keys.publicKey, c.k, {
          ...systemRandom,
          multiplier(_i, bound) {
            return max ? bound.slice() : new Uint8Array(17);
          },
        });
        assert.deepEqual(decodeKemeleon(encoded, c.k), keys.publicKey);
      }
      const encoded = systemRandom.bytes("encoding", c.k * 391 + 32),
        decoded = decodeKemeleon(encoded, c.k);
      assert.doesNotThrow(() =>
        c.kem.encapsulate(decoded, systemRandom.bytes("seed", 32)),
      );
      // Independent unbounded-integer conversion, confined to the test oracle.
      for (let j = 0; j < c.k; j++) {
        let integer = BigInt(
          "0x" +
            Buffer.from(
              encoded.slice(j * 391, (j + 1) * 391).reverse(),
            ).toString("hex"),
        );
        const a = [];
        for (let i = 0; i < 256; i++) {
          a.push(Number(integer % 3329n));
          integer /= 3329n;
        }
        const packed = [];
        for (let i = 0; i < 128; i++) {
          const v = a[i * 2],
            w = a[i * 2 + 1];
          packed.push(v & 255, ((v >>> 8) | (w << 4)) & 255, w >>> 4);
        }
        assert.deepEqual(
          decoded.slice(j * 384, (j + 1) * 384),
          Uint8Array.from(packed),
        );
      }
    }
  }
});
test("Node Buffer inputs are copied rather than retained or wiped through Buffer.slice views", () => {
  for (const suite of suites) {
    const password = Buffer.from("buffer password"),
      pub = Buffer.from("buffer context"),
      sec = Buffer.from("buffer secret");
    const a = start(suite, password, pub, sec);
    password.fill(0);
    pub.fill(0);
    sec.fill(0);
    const b = respond(
      suite,
      Buffer.from("buffer password"),
      Buffer.from("buffer context"),
      Buffer.from("buffer secret"),
      Buffer.from(a.message),
    );
    const final = a.state.finish(Buffer.from(b.message));
    assert.deepEqual(final.result, b.state.finish(Buffer.from(final.message)));
    const original = Buffer.from("do not erase caller memory");
    const cancelled = start(suite, original);
    cancelled.state.destroy();
    assert.equal(original.toString(), "do not erase caller memory");
  }
});
