import { test } from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { spawnSync } from "node:child_process";
import * as api from "@schollz/pqpake";
import * as bundled from "@schollz/pqpake/browser";

test("public ESM and browser entries expose only the supported nondeterministic API", async () => {
  const expected = [
    "REVISION",
    "Suite",
    "PakeError",
    "encodePublicContext",
    "suiteName",
    "messageSizes",
    "start",
    "respond",
  ].sort();
  assert.deepEqual(Object.keys(api).sort(), expected);
  assert.deepEqual(Object.keys(bundled).sort(), expected);
  await assert.rejects(import("@schollz/pqpake/protocol"), {
    code: "ERR_PACKAGE_PATH_NOT_EXPORTED",
  });
  const meta = JSON.parse(
    await readFile(
      new URL("../dist/browser.meta.json", import.meta.url),
      "utf8",
    ),
  );
  assert.deepEqual(meta.outputs["dist/browser.js"].imports, []);
  assert.ok(
    Object.keys(meta.inputs).every(
      (path) => !path.startsWith("node:") && !path.endsWith(".wasm"),
    ),
  );
  for (const name of ["LICENSE", "NOTICE"])
    assert.equal(
      await readFile(new URL("../dist/" + name, import.meta.url), "utf8"),
      await readFile(new URL("../" + name, import.meta.url), "utf8"),
    );
});
test("executable TypeScript example confirms final keys without printing secrets", () => {
  const run = spawnSync(
    process.execPath,
    ["--experimental-strip-types", "typescript/examples/exchange.ts"],
    { encoding: "utf8" },
  );
  assert.equal(run.status, 0, run.stderr);
  assert.equal(
    run.stdout,
    "Messages: 99 / 1759 / 1600 bytes\nFinal keys mutually confirmed\n",
  );
});
