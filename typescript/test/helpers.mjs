import { readFile, mkdir, rm } from "node:fs/promises";
import { spawn, spawnSync } from "node:child_process";
import { createInterface } from "node:readline";
import path from "node:path";
import { fileURLToPath } from "node:url";

export const root = fileURLToPath(new URL("../../", import.meta.url));
export const fromHex = (text) => Uint8Array.from(Buffer.from(text, "hex"));
export const toHex = (bytes) => Buffer.from(bytes).toString("hex");
export const text = (string) => new TextEncoder().encode(string);
export const fixture = async (file) =>
  JSON.parse(await readFile(path.join(root, "testdata", file), "utf8"));
export const suites = [1, 2, 3, 4, 5];
export class VectorRandom {
  constructor(values) {
    this.values = values;
  }
  bytes(label, size) {
    if (label === "random_key") return new Uint8Array(size).fill(0xa5);
    const hex = this.values[label];
    if (typeof hex !== "string" || hex.length !== size * 2)
      throw new Error(`Missing vector randomness ${label}`);
    return fromHex(hex);
  }
  multiplier(index, maxBE) {
    const m = BigInt(this.values.kemeleon_m[index]);
    if (m < 0n || m > BigInt("0x" + toHex(maxBE)))
      throw new Error("Invalid vector multiplier");
    return fromHex(m.toString(16).padStart(34, "0"));
  }
}
export async function createOracle() {
  const cache = path.join(root, "typescript", "test", ".cache");
  await mkdir(cache, { recursive: true });
  const binary = path.join(cache, `oracle-${process.pid}`);
  const build = spawnSync(
    "go",
    ["build", "-o", binary, "./internal/tsoracle"],
    { cwd: root, encoding: "utf8" },
  );
  if (build.status !== 0)
    throw new Error(build.stderr || "Go oracle build failed");
  const child = spawn(binary, [], { stdio: ["pipe", "pipe", "pipe"] });
  let next = 0,
    stderr = "",
    closed = false;
  const pending = new Map();
  child.stderr.on("data", (data) => {
    stderr += data;
  });
  const lines = createInterface({ input: child.stdout });
  lines.on("line", (line) => {
    let response;
    try {
      response = JSON.parse(line);
    } catch (e) {
      for (const p of pending.values()) p.reject(e);
      pending.clear();
      return;
    }
    const waiter = pending.get(response.id);
    if (waiter) {
      clearTimeout(waiter.timer);
      pending.delete(response.id);
      waiter.resolve(response);
    }
  });
  function fail(error) {
    for (const p of pending.values()) {
      clearTimeout(p.timer);
      p.reject(error);
    }
    pending.clear();
  }
  child.on("error", fail);
  child.on("exit", (code) => {
    closed = true;
    fail(new Error(`Go oracle exited ${code}: ${stderr}`));
  });
  return {
    request(fields) {
      if (closed) return Promise.reject(new Error("Oracle is closed"));
      return new Promise((resolve, reject) => {
        const id = ++next,
          timer = setTimeout(() => {
            pending.delete(id);
            reject(new Error("Go oracle request timed out"));
          }, 15000);
        pending.set(id, { resolve, reject, timer });
        child.stdin.write(JSON.stringify({ ...fields, id }) + "\n");
      });
    },
    async close() {
      lines.close();
      child.stdin.end();
      if (!closed) await new Promise((resolve) => child.once("exit", resolve));
      await rm(binary, { force: true });
    },
  };
}
