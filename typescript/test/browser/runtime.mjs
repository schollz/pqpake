// This test harness runs unchanged in a browser page and an ES module Worker.
Object.defineProperty(globalThis, "WebAssembly", {
  value: undefined,
  configurable: true,
});
const pq = await import("/browser.js");
const hex = (bytes) =>
  Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
const bytes = (s) =>
  Uint8Array.from(s.match(/../g) ?? [], (x) => Number.parseInt(x, 16));
const text = (s) => new TextEncoder().encode(s);
const empty = new Uint8Array();
function require(value, message) {
  if (!value) throw new Error(message);
}
async function oracle(op) {
  const response = await fetch(new URL("/oracle", import.meta.url), {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(op),
  });
  const result = await response.json();
  if (result.error) throw new Error("Go oracle: " + result.error);
  return result;
}
async function cross(suite, direction, mismatch = false) {
  const p = text("shared browser password"),
    pub = pq.encodePublicContext(
      text("browser session"),
      text("receiver"),
      text("sender"),
    ),
    sec = text("secret context");
  const other = mismatch ? text("incorrect password") : p;
  let browserResult, goResult;
  if (direction === "go-initiator") {
    const go = await oracle({
      op: "start",
      suite,
      password: hex(p),
      public: hex(pub),
      secret: hex(sec),
    });
    const browser = pq.respond(suite, other, pub, sec, bytes(go.message));
    try {
      goResult = await oracle({
        op: "finish-initiator",
        handle: go.handle,
        message: hex(browser.message),
      });
      browserResult = browser.state.finish(bytes(goResult.message ?? ""));
    } finally {
      browser.state.destroy();
    }
  } else {
    const browser = pq.start(suite, p, pub, sec);
    try {
      const go = await oracle({
        op: "respond",
        suite,
        password: hex(other),
        public: hex(pub),
        secret: hex(sec),
        message: hex(browser.message),
      });
      const last = browser.state.finish(bytes(go.message));
      browserResult = last.result;
      goResult = await oracle({
        op: "finish-responder",
        handle: go.handle,
        message: hex(last.message),
      });
    } finally {
      browser.state.destroy();
    }
  }
  require((hex(browserResult.key) === goResult.key) !==
    mismatch, "Go/browser key agreement or password rejection failed");
  if (!mismatch)
    require(hex(browserResult.transcriptHash) ===
      goResult.transcript, "Go/browser transcript mismatch");
}
export async function run() {
  require(globalThis.WebAssembly === undefined, "WebAssembly must be disabled");
  require(!("Buffer" in globalThis) &&
    !("process" in globalThis), "Node shims must not be present");
  let exchanges = 0;
  for (const suite of [1, 2, 3, 4, 5]) {
    for (const direction of ["go-initiator", "browser-initiator"]) {
      await cross(suite, direction);
      exchanges++;
      await cross(suite, direction, true);
      exchanges++;
    }
    const p = text("local browser code"),
      pub = pq.encodePublicContext(
        text("another session"),
        text("Alice"),
        text("Bob"),
      );
    const a = pq.start(suite, p, pub),
      b = pq.respond(suite, p, pub, empty, a.message),
      last = a.state.finish(b.message),
      result = b.state.finish(last.message);
    require(hex(last.result.key) ===
      hex(result.key), "browser/browser keys differ");
    exchanges++;
    // Show the matching results are usable by the browser's native AES-GCM.
    const aKey = await crypto.subtle.importKey(
      "raw",
      last.result.key,
      "AES-GCM",
      false,
      ["encrypt"],
    );
    const bKey = await crypto.subtle.importKey(
      "raw",
      result.key,
      "AES-GCM",
      false,
      ["decrypt"],
    );
    const iv = crypto.getRandomValues(new Uint8Array(12)),
      plain = text("payload protected by a test session");
    const encrypted = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv },
      aKey,
      plain,
    );
    const decrypted = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv },
      bKey,
      encrypted,
    );
    require(hex(new Uint8Array(decrypted)) ===
      hex(plain), "Web Crypto interoperability failed");
    // Data above is synthetic. Real integrations must mutually confirm first.
    const cancelled = pq.start(suite, p);
    cancelled.state.destroy();
    try {
      cancelled.state.finish(empty);
      throw new Error("cancelled state accepted");
    } catch (e) {
      require(e.code === "ERR_STATE", "incorrect cancellation error");
    }
    const malformed = pq.start(suite, p);
    try {
      malformed.state.finish(empty);
      throw new Error("malformed message accepted");
    } catch (e) {
      require(e.code === "ERR_MESSAGE", "incorrect malformed-message error");
    }
    try {
      malformed.state.finish(empty);
      throw new Error("consumed state accepted");
    } catch (e) {
      require(e.code === "ERR_STATE", "incorrect state consumption");
    }
  }
  return {
    revision: pq.REVISION,
    exchanges,
    wasm: typeof globalThis.WebAssembly,
  };
}
