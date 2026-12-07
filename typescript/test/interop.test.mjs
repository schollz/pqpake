import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { start, respond, encodePublicContext } from "../dist/index.js";
import { createOracle, text, fromHex, toHex, suites } from "./helpers.mjs";
let oracle;
before(async () => {
  oracle = await createOracle();
});
after(async () => {
  await oracle?.close();
});
function ok(response) {
  assert.equal(response.error, undefined, response.error);
  return response;
}
const p = text("test shared password");
const pub = encodePublicContext(
  text("session ID"),
  text("receiver"),
  text("sender"),
);
const sec = text("optional confidential context");
for (const suite of suites) {
  for (const direction of ["Go initiator", "TypeScript initiator"]) {
    for (const mismatch of ["none", "password", "public", "secret"]) {
      test(`Go ↔ TypeScript suite ${suite}, ${direction}, mismatch: ${mismatch}`, async () => {
        const p2 = mismatch === "password" ? text("other password") : p;
        const pub2 = mismatch === "public" ? text("other context") : pub;
        const sec2 = mismatch === "secret" ? text("other secret") : sec;
        let tsResult, goResult;
        if (direction === "Go initiator") {
          const go = ok(
            await oracle.request({
              op: "start",
              suite,
              password: toHex(p),
              public: toHex(pub),
              secret: toHex(sec),
            }),
          );
          const ts = respond(suite, p2, pub2, sec2, fromHex(go.message));
          goResult = ok(
            await oracle.request({
              op: "finish-initiator",
              handle: go.handle,
              message: toHex(ts.message),
            }),
          );
          tsResult = ts.state.finish(fromHex(goResult.message ?? ""));
        } else {
          const ts = start(suite, p, pub, sec);
          const go = ok(
            await oracle.request({
              op: "respond",
              suite,
              password: toHex(p2),
              public: toHex(pub2),
              secret: toHex(sec2),
              message: toHex(ts.message),
            }),
          );
          const last = ts.state.finish(fromHex(go.message));
          tsResult = last.result;
          goResult = ok(
            await oracle.request({
              op: "finish-responder",
              handle: go.handle,
              message: toHex(last.message),
            }),
          );
        }
        if (mismatch === "none") {
          assert.equal(toHex(tsResult.key), goResult.key);
          assert.equal(toHex(tsResult.transcriptHash), goResult.transcript);
        } else assert.notEqual(toHex(tsResult.key), goResult.key);
      });
    }
  }
}
test("large contexts interoperate without Web Crypto HKDF info truncation", async () => {
  const context = new Uint8Array(65535).fill(0x71),
    secret = new Uint8Array(65535).fill(0x42);
  const ts = start(5, p, context, secret);
  const go = ok(
    await oracle.request({
      op: "respond",
      suite: 5,
      password: toHex(p),
      public: toHex(context),
      secret: toHex(secret),
      message: toHex(ts.message),
    }),
  );
  const final = ts.state.finish(fromHex(go.message));
  const result = ok(
    await oracle.request({
      op: "finish-responder",
      handle: go.handle,
      message: toHex(final.message),
    }),
  );
  assert.equal(toHex(final.result.key), result.key);
  assert.equal(toHex(final.result.transcriptHash), result.transcript);
});
