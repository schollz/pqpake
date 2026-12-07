import { run } from "./runtime.mjs";
run().then(
  (result) => postMessage({ result }),
  (error) => postMessage({ error: String(error) }),
);
