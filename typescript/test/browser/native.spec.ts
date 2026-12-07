import { test, expect } from "@playwright/test";
import { createServer } from "node:http";
import { readFile } from "node:fs/promises";
import path from "node:path";
// @ts-ignore JavaScript test infrastructure shared with node:test.
import { createOracle, root } from "../helpers.mjs";

let server: ReturnType<typeof createServer>,
  url: string,
  oracle: Awaited<ReturnType<typeof createOracle>>;
test.beforeAll(async () => {
  oracle = await createOracle();
  server = createServer(async (req, res) => {
    try {
      if (req.url === "/oracle" && req.method === "POST") {
        const chunks = [];
        for await (const chunk of req) chunks.push(chunk);
        const result = await oracle.request(
          JSON.parse(Buffer.concat(chunks).toString()),
        );
        res.setHeader("Content-Type", "application/json");
        res.end(JSON.stringify(result));
        return;
      }
      const files: Record<string, string> = {
        "/browser.js": "dist/browser.js",
        "/runtime.mjs": "test/browser/runtime.mjs",
        "/worker.mjs": "test/browser/worker.mjs",
      };
      if (req.url && files[req.url]) {
        res.setHeader("Content-Type", "text/javascript");
        res.end(await readFile(path.join(root, "typescript", files[req.url])));
        return;
      }
      if (req.url === "/") {
        res.setHeader("Content-Type", "text/html");
        res.end("<!doctype html><title>PQ-PAKE tests</title>");
        return;
      }
      res.statusCode = 404;
      res.end();
    } catch (e) {
      res.statusCode = 500;
      res.end(String(e));
    }
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  if (!address || typeof address === "string")
    throw new Error("No server address");
  url = `http://127.0.0.1:${address.port}`;
});
test.afterAll(async () => {
  if (server)
    await new Promise<void>((resolve, reject) =>
      server.close((e) => (e ? reject(e) : resolve())),
    );
  await oracle?.close();
});
for (const mode of ["page", "worker"]) {
  test(`native ${mode}: all five suites interoperate with Go, with WebAssembly disabled`, async ({
    page,
  }) => {
    const wasmRequests: string[] = [];
    await page.route(/\.wasm(?:\?|$)/, (route) => {
      wasmRequests.push(route.request().url());
      return route.abort();
    });
    await page.addInitScript(() => {
      Object.defineProperty(globalThis, "WebAssembly", {
        value: undefined,
        configurable: true,
      });
    });
    await page.goto(url);
    const result = await page.evaluate(async (mode) => {
      if (mode === "page") {
        // @ts-ignore Served native ESM test harness.
        return (await import("/runtime.mjs")).run();
      }
      const worker = new Worker("/worker.mjs", { type: "module" });
      try {
        return await new Promise((resolve, reject) => {
          worker.onmessage = (event) =>
            event.data.error
              ? reject(new Error(event.data.error))
              : resolve(event.data.result);
          worker.onerror = (event) => reject(new Error(event.message));
        });
      } finally {
        worker.terminate();
      }
    }, mode);
    expect(result).toEqual({
      revision: "draft-vos-cfrg-pqpake-04",
      exchanges: 25,
      wasm: "undefined",
    });
    expect(wasmRequests).toEqual([]);
  });
}
