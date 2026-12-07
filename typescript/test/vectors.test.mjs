import { test } from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { Suite, encodePublicContext } from "../dist/index.js";
import { config } from "../dist/common.js";
import { startWithRandom, respondWithRandom } from "../dist/protocol.js";
import { encodeKemeleon, decodeKemeleon } from "../dist/kemeleon.js";
import { generator, multiply, cpaceFinish, lvcat, dsi } from "../dist/cpace.js";
import {
  oquakeRespond,
  oquakeInit,
  oquakeFinish,
  destroyOquake,
} from "../dist/oquake.js";
import { concat } from "../dist/common.js";
import { sha384, sha512 } from "@noble/hashes/sha2.js";
import {
  fixture,
  fromHex,
  toHex,
  VectorRandom,
  root,
  suites,
} from "./helpers.mjs";

const eq = (got, want, label) =>
  assert.equal(toHex(got), want.toLowerCase(), label);
test("draft-04 ML-BUA-sKEM published vectors, both parameter sets", async () => {
  for (const v of await fixture("ml-bua-skem.json")) {
    const c = config(
        v.name.endsWith("768") ? Suite.OQUAKE768 : Suite.OQUAKE1024,
      ),
      rng = new VectorRandom(v.randomness);
    const keys = c.kem.keygen(rng.bytes("keygen_seed", 64));
    const upk = encodeKemeleon(keys.publicKey, c.k, rng);
    eq(upk, v.outputs.upk, "uniform public key");
    const pk = decodeKemeleon(upk, c.k);
    assert.deepEqual(pk, keys.publicKey);
    const enc = c.kem.encapsulate(pk, rng.bytes("encaps_m", 32));
    eq(enc.cipherText, v.outputs.ct, "ciphertext");
    eq(enc.sharedSecret, v.outputs.k, "KEM secret");
    eq(
      c.kem.decapsulate(enc.cipherText, keys.secretKey),
      v.outputs.k,
      "decapsulation",
    );
  }
});
for (const [file, suite] of [
  ["oquake-mlbuaskem1024.json", Suite.OQUAKE1024],
  ["cpaceoquake-x25519-mlbuaskem1024.json", Suite.CPaceOQUAKEX25519MLKEM1024],
]) {
  test(`draft-04 published protocol messages, intermediates and keys: ${file}`, async () => {
    for (const v of (await fixture(file)).vectors) {
      const c = config(suite),
        rng = new VectorRandom(v.randomness),
        input = v.inputs;
      const p = fromHex(input.PRS),
        pub = fromHex(input.public_context),
        sec = fromHex(input.secret_context);
      eq(
        encodePublicContext(
          fromHex(input.sid),
          fromHex(input.U),
          fromHex(input.S),
        ),
        input.public_context,
        "public context",
      );
      const i = startWithRandom(suite, p, pub, sec, rng),
        r = respondWithRandom(suite, p, pub, sec, i.message, rng);
      const a = i.state.finish(r.message),
        b = r.state.finish(a.message);
      eq(i.message, v.messages[c.pointSize ? "msg1" : "init_msg"], "message 1");
      eq(r.message, v.messages[c.pointSize ? "msg2" : "resp_msg"], "message 2");
      if (c.pointSize) eq(a.message, v.messages.msg3, "message 3");
      for (const result of [a.result, b]) {
        eq(result.key, v.outputs.key, "final key");
        eq(result.transcriptHash, v.outputs.th, "final transcript");
      }
      let oq;
      if (c.pointSize) {
        const ya = i.message.subarray(2),
          yb = r.message.subarray(2, 34);
        const first = cpaceFinish(
          c,
          fromHex(v.randomness.cpace_ya),
          yb,
          ya,
          yb,
          pub,
        );
        eq(first.key, v.intermediate.cpace_ISK, "CPace key");
        eq(first.th, v.intermediate.cpace_th, "CPace transcript");
        oq = oquakeInit(c, p, first.th, first.key, rng);
        const second = oquakeRespond(
          c,
          p,
          first.th,
          first.key,
          oq.message,
          rng,
        );
        eq(second.result.key, v.intermediate.oquake_key, "OQUAKE key");
        eq(
          c.kem.decapsulate(
            a.message.subarray(0, c.ctSize),
            oq.state.secretKey,
          ),
          v.intermediate.oquake_k,
          "OQUAKE KEM key",
        );
      } else {
        oq = oquakeInit(c, p, pub, sec, rng);
        eq(
          c.kem.decapsulate(
            r.message.subarray(0, c.ctSize),
            oq.state.secretKey,
          ),
          v.intermediate.oquake_k,
          "OQUAKE KEM key",
        );
      }
      eq(oq.state.pk, v.intermediate.oquake_upk, "uniform key");
      destroyOquake(oq.state);
    }
  });
}
test("independent CPace published generator, points, shared coordinates and ISK", async () => {
  const data = await fixture("cpace.json");
  for (const [name, suite] of [
    ["G_25519", Suite.CPaceOQUAKEX25519MLKEM1024],
    ["G_NistP384", Suite.CPaceOQUAKEP384MLKEM1024],
  ]) {
    const v = data[name],
      c = config(suite);
    const g = generator(c, fromHex(v.PRS), fromHex(v.sid), fromHex(v.CI));
    eq(g, v.g, "generator");
    const a = multiply(c, fromHex(v.ya), g, false),
      b = multiply(c, fromHex(v.yb), g, false);
    eq(a, v.Ya, "Ya");
    eq(b, v.Yb, "Yb");
    const k = multiply(c, fromHex(v.ya), b, true);
    eq(k, v.K, "K");
    eq(multiply(c, fromHex(v.yb), a, true), v.K, "K responder");
    eq(
      (c.pointSize === 32 ? sha512 : sha384)(
        concat(
          lvcat(
            concat(dsi(c), new TextEncoder().encode("_ISK")),
            fromHex(v.sid),
            k,
          ),
          lvcat(a, fromHex(v.ADa)),
          lvcat(b, fromHex(v.ADb)),
        ),
      ),
      v.ISK_IR,
      "CPace ISK",
    );
  }
});
test("every TypeScript suite identifier and DST is pinned to archived draft-04", async () => {
  const doc = await readFile(
    new URL("spec/draft-vos-cfrg-pqpake-04.txt", `file://${root}/`),
    "utf8",
  );
  const tags = new Map(
    doc
      .split("*  Identifier: ")
      .slice(1)
      .map((section) => [
        section.split(/\s/)[0],
        /DST:\s*([0-9a-f]{64})/.exec(section)?.[1],
      ]),
  );
  for (const suite of suites) {
    const c = config(suite);
    assert.equal(toHex(c.dst), tags.get(c.name));
  }
});
